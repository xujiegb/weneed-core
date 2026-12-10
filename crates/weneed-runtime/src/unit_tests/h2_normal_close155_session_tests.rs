// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session controls use the existing real IPv4/Reality/H2 direct fixture.
use super::*;
use crate::vless_xhttp_client::PacketPayloadNotSubmitted;
use crate::{VlessPayloadDisposition, VlessPayloadWriteFailure};
use std::future::{Future, poll_fn};
use std::task::Poll;

pub(super) struct Ready155 {
    pub(super) reader: VlessXhttpH2AsyncReadHalf,
    pub(super) writer: VlessXhttpH2AsyncPacketWriteHalf,
    pub(super) caller: CancellationToken,
    pub(super) session: Arc<SessionShared>,
    pub(super) deadline: Instant,
    pub(super) consumed: Option<oneshot::Receiver<Instant>>,
}

pub(super) trait SessionControl155: std::fmt::Debug {
    fn target_reply(&self) -> bool { true }
    fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> impl Future<Output = io::Result<()>> + Send + 'a;
    fn verify_server(&self, report: &fixture::FixtureReport) -> io::Result<()> {
        super::verify_server(report, Case::Normal)
    }
}

async fn ready155(endpoint: &VlessXhttpH2AsyncClientEndpoint, fixture: &Fixture, deadline: Instant, consumed: oneshot::Receiver<Instant>) -> io::Result<Ready155> {
    let caller = CancellationToken::new();
    let opened = endpoint.begin(&fixture.destination(), deadline, &caller).await.map_err(fail)?;
    let opened = opened.wait_response().await.map_err(fail)?;
    let UploadReadyVlessXhttpH2AsyncSession::Packet { mut reader, writer } = opened else {
        return Err(fail("155 requires actual packet session"));
    };
    exact_read(&mut reader, BANNER, &mut Vec::new()).await?;
    let before = writer.packet_counters();
    require(before.exact_acked > 0 && before.attempts == before.exact_acked && before.active_operations == 0 && before.retries == 0 && before.failed_operations == 0, "155 bootstrap exact ACK missing")?;
    let session = Arc::clone(&writer.session);
    Ok(Ready155 { reader, writer, caller, session, deadline, consumed: Some(consumed) })
}

pub(super) async fn complete_application155(ready: &mut Ready155) -> io::Result<()> {
    require(ready.writer.write(&PAYLOAD).await? == PAYLOAD.len(), "155 original write length changed")?;
    exact_read(&mut ready.reader, REPLY, &mut Vec::new()).await?;
    require(progress(&ready.writer) == [64, 64, 0], "155 application lacked exact ACK")?;
    loop {
        let read = ready.session.read_changed.notified();
        let write = ready.session.write_changed.notified();
        tokio::pin!(read, write);
        read.as_mut().enable(); write.as_mut().enable();
        if !ready.session.read.lock().unwrap().busy && !*ready.session.write.lock().unwrap() { break; }
        tokio::select! { () = read => (), () = write => () }
    }
    require(!ready.session.cancellation.is_cancelled(), "155 normal setup cancelled")
}

pub(super) fn run_control155<C: SessionControl155>(mut control: C) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", address)?;
    let mut driver = Fixture::driver()?;
    let endpoint = fixture.endpoint(&driver)?;
    let deadline = Instant::now() + IO;
    let (consumed, observation) = oneshot::channel();
    let (mut target, finished) = Target::start_with_observation(listener, deadline, &PAYLOAD, control.target_reply(), Some(consumed));
    let business = driver.block_on(async {
        tokio::time::timeout_at(deadline.into(), async {
            let mut ready = ready155(&endpoint, &fixture, deadline, observation).await?;
            control.control(&mut ready).await?;
            ready.writer.close_write().await?;
            finished.await.map_err(fail)?;
            eprintln!("SESSION155_TERMINAL|control={control:?}|jobs={:?}|caller_cancelled={}|local_cancelled={}|packet={:?}|progress={:?}", ready.session.test_close_jobs(), ready.caller.is_cancelled(), ready.session.local.is_cancelled(), ready.writer.packet_counters(), progress(&ready.writer));
            Ok::<_, io::Error>(())
        }).await.map_err(fail)?
    });
    if business.is_err() { target.stop.cancel(); }
    let target_result = target.join();
    let natural = business.is_ok() && target_result.as_ref().is_ok_and(|(facts, result)| result.is_ok() && facts.eof && !facts.cancelled);
    let endpoint_report = driver.block_on(endpoint.shutdown());
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = fixture.finish();
    eprintln!("SESSION155_RAW|control={control:?}|business={business:?}|target={target_result:?}|natural_before_shutdown={natural}|endpoint={endpoint_report:?}|driver={driver_report:?}|server={server_report:?}");
    business?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(natural && target_facts.bytes == PAYLOAD && target_facts.local == Some(address), "155 original target bytes/natural EOF missing")?;
    require(endpoint_clean(&endpoint_report) && endpoint_report.sessions_aborted == 0, "155 endpoint owners not clean")?;
    require(driver_clean(&driver_report?), "155 driver owners not clean")?;
    control.verify_server(&server_report?)?;
    drop(TcpListener::bind(address)?);
    Ok(())
}

#[derive(Debug)]
struct Normal155 { late_abort: bool }
impl SessionControl155 for Normal155 {
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        complete_application155(ready).await?;
        let before = ready.writer.packet_counters();
        let (entered, release) = ready.session.test_hold_close_job();
        ready.session.retire_normally();
        let normal = entered.await.map_err(fail)?;
        eprintln!("SESSION155_FENCE|normal={normal}|jobs={:?}|local={}|combined={}", ready.session.test_close_jobs(), ready.session.local.is_cancelled(), ready.session.cancellation.is_cancelled());
        require(normal && !ready.session.local.is_cancelled() && !ready.session.cancellation.is_cancelled(), "155 normal fence used hard cancellation")?;
        let read = ready.reader.read(&mut [0_u8; 1]).await;
        let write = ready.writer.write(&[0x42]).await;
        eprintln!("SESSION155_REJECT|read={read:?}|write={write:?}|before={before:?}|after={:?}", ready.writer.packet_counters());
        require(read.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionAborted), "155 fenced nonempty read admitted")?;
        require(write.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionAborted && e.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<PacketPayloadNotSubmitted>)), "155 fenced write lost original NotSubmitted type")?;
        require(ready.writer.packet_counters() == before, "155 fenced write created packet attempt")?;
        if self.late_abort {
            ready.writer.abort();
            require(ready.session.local.is_cancelled() && ready.session.logical.as_ref().is_some_and(|s| s.cancellation().is_cancelled()), "155 late abort lost original local/logical authority")?;
        }
        require(!ready.caller.is_cancelled() && ready.session.test_close_jobs() == (1, 1), "155 late abort spawned a second close job or cancelled caller")?;
        let _ = release.send(());
        ready.writer.close_write().await?;
        require(ready.session.test_close_jobs() == (1, 1), "155 close completion duplicated owner")
    }
}

#[derive(Debug)]
struct ReadBusy155;
impl SessionControl155 for ReadBusy155 {
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        complete_application155(ready).await?;
        let session = Arc::clone(&ready.session);
        let (entered, release) = session.test_hold_close_job();
        let mut bytes = [0_u8; 1];
        let read = ready.reader.read(&mut bytes);
        tokio::pin!(read);
        let pending = poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx).is_pending())).await;
        require(pending && session.read.lock().unwrap().busy, "155 did not hold original pending read owner")?;
        session.retire_normally();
        let normal = entered.await.map_err(fail)?;
        eprintln!("SESSION155_READ_BUSY|normal={normal}|local={}|jobs={:?}", session.local.is_cancelled(), session.test_close_jobs());
        require(!normal && session.local.is_cancelled() && session.test_close_jobs() == (1, 0), "155 busy read entered normal grace")?;
        let outcome = read.await;
        require(outcome.is_err(), "155 cancelled original pending read claimed success")?;
        let _ = release.send(());
        Ok(())
    }
}

#[derive(Debug, Default)]
struct PostBusy155 { script: Option<Arc<Script>> }
impl SessionControl155 for PostBusy155 {
    fn target_reply(&self) -> bool { false }
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        let registration = Registration::unknown_ack_cancel(ready.writer.session_id(), &PAYLOAD)?;
        self.script = Some(Arc::clone(&registration.script));
        let session = Arc::clone(&ready.session);
        let consumed = ready.consumed.take().ok_or_else(|| fail("155 consumed signal missing"))?;
        let (entered, release) = session.test_hold_close_job();
        let cancel = async {
            let consumed = consumed.await.map_err(fail)?;
            while !registration.script.unknown_ready()? { tokio::time::sleep(fixture::POLL).await; }
            require(*session.write.lock().unwrap(), "155 did not hold original POST writer owner")?;
            registration.script.mark_unknown_cancel(consumed)?;
            session.retire_normally();
            let normal = entered.await.map_err(fail)?;
            eprintln!("SESSION155_POST_BUSY|normal={normal}|local={}|jobs={:?}", session.local.is_cancelled(), session.test_close_jobs());
            require(!normal && session.local.is_cancelled() && session.test_close_jobs() == (1, 0), "155 busy POST entered normal grace")?;
            let _ = release.send(());
            Ok::<_, io::Error>(())
        };
        let (write, cancelled) = tokio::join!(ready.writer.write(&PAYLOAD), cancel);
        cancelled?;
        let error = write.err().ok_or_else(|| fail("155 unknown POST reported success"))?;
        let failure = error.get_ref().and_then(|e| e.downcast_ref::<VlessPayloadWriteFailure>()).copied();
        eprintln!("SESSION155_POST_RESULT|error={error:?}|typed={failure:?}|progress={:?}|packet={:?}", progress(&ready.writer), ready.writer.packet_counters());
        require(failure.is_some_and(|f| f.kind() == io::ErrorKind::ConnectionAborted && f.offered() == PAYLOAD.len() && f.unsubmitted() == 0 && f.disposition() == VlessPayloadDisposition::Uncertain && f.progress().uncertain() == PAYLOAD.len()) && progress(&ready.writer) == [0, 0, 64], "155 hard close lost original unknown POST accounting")?;
        ready.writer.close_write().await?;
        require(!ready.caller.is_cancelled(), "155 local hard close modified caller token")?;
        packet_probe::verify(&registration.script.snapshot())
    }
    fn verify_server(&self, report: &fixture::FixtureReport) -> io::Result<()> {
        let packet = self.script.as_ref().ok_or_else(|| fail("155 POST snapshot missing"))?.snapshot();
        super::unknown::verify_unknown_server(report, &packet)
    }
}

#[derive(Debug)]
struct NativeMark155;
impl SessionControl155 for NativeMark155 {
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        complete_application155(ready).await?;
        // Read-only observation of the actual NativeDownlinkTransport mark.
        // Waiting changes the test's close timing; this is not a claim that
        // the original immediate close sees a pending or pre-accept header.
        let identity = loop {
            let observed = {
                let read = ready.session.read.lock().unwrap();
                read.state.as_ref().and_then(|state| match &state.reader {
                    H2ReadTransport::Packet(reader) => reader.test_normal_ack_header_stage(),
                    H2ReadTransport::Streaming(_) => None,
                })
            };
            if let Some(identity) = observed { break identity; }
            require(Instant::now() < ready.deadline, "155 Native mark exceeded original fixture deadline")?;
            tokio::time::sleep(fixture::POLL).await;
        };
        eprintln!("SESSION155_NATIVE_MARK|identity={identity:?}|registered_receipts={}", ready.session.receipts.lock().unwrap().len());
        require(identity.token > 0 && identity.offset > 0, "155 mark did not identify the actual nonzero ACK stage")?;
        let (entered, release) = ready.session.test_hold_close_job();
        ready.session.retire_normally();
        require(entered.await.map_err(fail)?, "155 actual-mark case did not enter normal close")?;
        let _ = release.send(());
        ready.writer.close_write().await?;
        require(ready.session.receipts.lock().unwrap().is_empty() && ready.session.test_close_jobs() == (1, 1), "155 actual Native marked stage did not reach original receipt join")
    }
}

#[test]
fn normal_h2_packet_fence_rejects_new_io_after_real_business() -> io::Result<()> {
    run_control155(Normal155 { late_abort: false })
}
#[test]
fn late_abort_cancels_normal_h2_packet_close_without_second_job() -> io::Result<()> {
    run_control155(Normal155 { late_abort: true })
}
#[test]
fn original_busy_h2_packet_read_uses_immediate_hard_close() -> io::Result<()> {
    run_control155(ReadBusy155)
}
#[test]
fn original_busy_unknown_h2_post_uses_immediate_hard_close() -> io::Result<()> {
    run_control155(PostBusy155::default())
}
#[test]
fn real_native_h2_ack_header_stage_mark_precedes_normal_close() -> io::Result<()> {
    run_control155(NativeMark155)
}
