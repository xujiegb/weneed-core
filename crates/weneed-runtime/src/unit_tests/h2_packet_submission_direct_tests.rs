// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real direct packet qualification: normal, admitted-response RST, or command64 preflight.
use super::*;
use crate::h2_packet_submission_test_probe::{self as packet_probe, Registration, Script};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread::JoinHandle;

const BANNER: &[u8] = b"R09-ready";
const REPLY: &[u8] = b"R09-consumed";
const PAYLOAD: [u8; 64] = [0x69; 64];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Case {
    #[default]
    Normal,
    Duplicate,
    FreshPreflight,
}

#[derive(Debug, Default)]
struct TargetFacts {
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    events: Vec<&'static str>,
    bytes: Vec<u8>,
    eof: bool,
    eof_at: Option<Instant>,
    cancelled: bool,
    stage: &'static str,
}

struct Target {
    stop: CancellationToken,
    owner: Option<JoinHandle<(TargetFacts, io::Result<()>)>>,
}
impl Target {
    fn start(listener: TcpListener, deadline: Instant) -> (Self, oneshot::Receiver<()>) {
        Self::start_with_payload(listener, deadline, &PAYLOAD)
    }
    fn start_with_payload(
        listener: TcpListener,
        deadline: Instant,
        payload: &'static [u8],
    ) -> (Self, oneshot::Receiver<()>) {
        Self::start_with_reply(listener, deadline, payload, true)
    }
    fn start_without_reply(
        listener: TcpListener,
        deadline: Instant,
        payload: &'static [u8],
    ) -> (Self, oneshot::Receiver<()>) {
        Self::start_with_reply(listener, deadline, payload, false)
    }
    fn start_with_reply(
        listener: TcpListener,
        deadline: Instant,
        payload: &'static [u8],
        reply: bool,
    ) -> (Self, oneshot::Receiver<()>) {
        Self::start_with_observation(listener, deadline, payload, reply, None)
    }
    fn start_observed(
        listener: TcpListener,
        deadline: Instant,
        payload: &'static [u8],
    ) -> (Self, oneshot::Receiver<()>, oneshot::Receiver<Instant>) {
        let (consumed, observation) = oneshot::channel();
        let (target, finished) = Self::start_with_observation(listener, deadline, payload, false, Some(consumed));
        (target, finished, observation)
    }
    fn start_with_observation(
        listener: TcpListener,
        deadline: Instant,
        payload: &'static [u8],
        reply: bool,
        consumed: Option<oneshot::Sender<Instant>>,
    ) -> (Self, oneshot::Receiver<()>) {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let (finished, observed) = oneshot::channel();
        let owner = thread::spawn(move || {
            let mut facts = TargetFacts::default();
            let result = target_exchange(
                &listener,
                deadline,
                &worker_stop,
                &mut facts,
                payload,
                reply,
                consumed,
            );
            facts.cancelled = worker_stop.is_cancelled();
            let _ = finished.send(());
            (facts, result)
        });
        (
            Self {
                stop,
                owner: Some(owner),
            },
            observed,
        )
    }
    fn join(&mut self) -> io::Result<(TargetFacts, io::Result<()>)> {
        self.owner
            .take()
            .expect("one original target owner")
            .join()
            .map_err(|_| fail("target thread panicked"))
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            self.stop.cancel();
            let _ = owner.join();
        }
    }
}

fn target_context(deadline: Instant, stop: &CancellationToken) -> io::Result<()> {
    require(!stop.is_cancelled(), "target cleanup cancellation")?;
    require(Instant::now() < deadline, "target original IO deadline")
}
fn accept_target(
    listener: &TcpListener,
    deadline: Instant,
    stop: &CancellationToken,
) -> io::Result<TcpStream> {
    loop {
        target_context(deadline, stop)?;
        match listener.accept() {
            Ok((socket, _)) => return Ok(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(
                    fixture::POLL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(error) => return Err(error),
        }
    }
}
fn target_read(
    socket: &mut TcpStream,
    bytes: &mut [u8],
    deadline: Instant,
    stop: &CancellationToken,
) -> io::Result<usize> {
    loop {
        target_context(deadline, stop)?;
        match socket.read(bytes) {
            Ok(n) => return Ok(n),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
}
fn target_write(
    socket: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
    stop: &CancellationToken,
) -> io::Result<()> {
    target_context(deadline, stop)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    require(!remaining.is_zero(), "target write deadline exhausted")?;
    socket.set_write_timeout(Some(remaining))?;
    socket.write_all(bytes)
}
fn target_exchange(
    listener: &TcpListener,
    deadline: Instant,
    stop: &CancellationToken,
    facts: &mut TargetFacts,
    payload: &[u8],
    reply: bool,
    consumed: Option<oneshot::Sender<Instant>>,
) -> io::Result<()> {
    require(
        matches!(payload.len(), 1 | 64),
        "registered nonzero target payload required",
    )?;
    facts.stage = "accept";
    let mut socket = accept_target(listener, deadline, stop)?;
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(fixture::POLL))?;
    facts.local = Some(socket.local_addr()?);
    facts.peer = Some(socket.peer_addr()?);
    facts.events.push("target_accepted");
    facts.stage = "banner";
    target_write(&mut socket, BANNER, deadline, stop)?;
    facts.events.push("banner_written");
    facts.stage = "application_read";
    let mut bytes = [0; 64];
    while facts.bytes.len() < payload.len() {
        let remaining = payload.len() - facts.bytes.len();
        let n = target_read(&mut socket, &mut bytes[..remaining], deadline, stop)?;
        require(n > 0, "target premature application EOF")?;
        facts.bytes.extend_from_slice(&bytes[..n]);
    }
    require(
        facts.bytes.as_slice() == payload,
        "target application bytes differ",
    )?;
    facts.events.push("application_consumed_once");
    if let Some(consumed) = consumed {
        let _ = consumed.send(Instant::now());
    }
    if reply {
        facts.stage = "reply";
        target_write(&mut socket, REPLY, deadline, stop)?;
        facts.events.push("reply_written");
    }
    // No release receiver, local proof, or target half-close. Keep the original
    // socket open and wait for the real peer EOF caused by the original Close.
    facts.stage = "peer_eof";
    let n = target_read(&mut socket, &mut bytes, deadline, stop)?;
    facts.bytes.extend_from_slice(&bytes[..n]);
    require(
        n == 0,
        "target received duplicate or excess application bytes",
    )?;
    facts.eof = true;
    facts.eof_at = Some(Instant::now());
    facts.events.push("target_tcp_eof");
    facts.stage = "single_accept_check";
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
        Err(error) => return Err(error),
        Ok(_) => return Err(fail("unexpected second target connection")),
    }
    facts.stage = "finished";
    Ok(())
}

#[derive(Debug, Default)]
struct ClientFacts {
    case: Case,
    probe: Option<Arc<Script>>,
    protocol: String,
    events: Vec<&'static str>,
    before: Option<VlessXhttpH2AsyncPacketCounters>,
    after: Option<VlessXhttpH2AsyncPacketCounters>,
    progress_before: [usize; 3],
    progress_after: [usize; 3],
    banner: Vec<u8>,
    reply: Vec<u8>,
    returned: Option<usize>,
}
async fn exact_read(
    reader: &mut VlessXhttpH2AsyncReadHalf,
    expected: &[u8],
    actual: &mut Vec<u8>,
) -> io::Result<()> {
    let mut bytes = [0; 64];
    while actual.len() < expected.len() {
        let n = reader
            .read(&mut bytes[..expected.len() - actual.len()])
            .await?;
        require(n > 0, "premature direct response EOF")?;
        actual.extend_from_slice(&bytes[..n]);
    }
    require(
        actual.as_slice() == expected,
        "direct response bytes differ",
    )
}
fn progress(writer: &VlessXhttpH2AsyncPacketWriteHalf) -> [usize; 3] {
    let p = writer.progress();
    [p.submitted(), p.acknowledged(), p.uncertain()]
}
async fn client_exchange(
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    fixture: &Fixture,
    deadline: Instant,
    finished: oneshot::Receiver<()>,
    facts: &mut ClientFacts,
) -> io::Result<()> {
    let caller = CancellationToken::new();
    let session = endpoint
        .begin(&fixture.destination(), deadline, &caller)
        .await
        .map_err(fail)?;
    let session = session.wait_response().await.map_err(fail)?;
    let UploadReadyVlessXhttpH2AsyncSession::Packet {
        mut reader,
        mut writer,
    } = session
    else {
        return Err(fail("real packet-up session required"));
    };
    facts.protocol = writer.session_id().to_owned();
    facts.events.push("original_vless_response_ready");
    exact_read(&mut reader, BANNER, &mut facts.banner).await?;
    facts.events.push("target_banner_received");
    let before = writer.packet_counters();
    facts.before = Some(before);
    facts.progress_before = progress(&writer);
    require(
        before.exact_acked > 0
            && before.retries == 0
            && before.failed_operations == 0
            && before.unconfirmed_deliveries == 0
            && before.active_operations == 0,
        "bootstrap did not establish real exact ACK evidence",
    )?;
    facts.events.push("bootstrap_exact_ack");
    // Registration happens only after the original bootstrap ACK and target
    // banner. It never changes capability or constructs another packet.
    let registration = match facts.case {
        Case::Normal => None,
        Case::Duplicate => Some(Registration::new(&facts.protocol, &PAYLOAD)?),
        Case::FreshPreflight => Some(Registration::fresh_preflight(&facts.protocol, &PAYLOAD)?),
    };
    facts.probe = registration
        .as_ref()
        .map(|registration| Arc::clone(&registration.script));
    facts.returned = Some(writer.write(&PAYLOAD).await?);
    facts.after = Some(writer.packet_counters());
    facts.progress_after = progress(&writer);
    facts.events.push("application_write_returned");
    exact_read(&mut reader, REPLY, &mut facts.reply).await?;
    facts.events.push("target_reply_received");
    // Packet close is whole logical session close. Do not await downstream EOF
    // before submitting it: the target deliberately waits for the peer EOF.
    writer.close_write().await?;
    facts.events.push("original_close_returned");
    finished.await.map_err(fail)?;
    facts.events.push("target_owner_reported_terminal");
    require(!caller.is_cancelled(), "normal direct caller was cancelled")?;
    drop(reader);
    drop(writer);
    drop(registration);
    Ok(())
}
fn verify_business(
    client: &ClientFacts,
    target: &TargetFacts,
    target_address: SocketAddr,
) -> io::Result<()> {
    let before = client
        .before
        .ok_or_else(|| fail("missing bootstrap counters"))?;
    let after = client
        .after
        .ok_or_else(|| fail("missing application counters"))?;
    require(
        client.returned == Some(PAYLOAD.len()) && !client.protocol.is_empty(),
        "original write result changed",
    )?;
    require(
        after.attempts == before.attempts + 1 + u64::from(client.case != Case::Normal)
            && after.retries == before.retries + u64::from(client.case != Case::Normal)
            && after.exact_acked == before.exact_acked + 1
            && after.failed_operations == 0
            && after.unconfirmed_deliveries == 0
            && after.active_operations == 0,
        "normal application POST counter difference changed",
    )?;
    require(
        client.progress_before == [0, 0, 0]
            && client.progress_after == [PAYLOAD.len(), PAYLOAD.len(), 0],
        "original application ACK/submission/uncertain accounting changed",
    )?;
    require(
        target.eof
            && !target.cancelled
            && target.bytes == PAYLOAD
            && target.local == Some(target_address)
            && target
                .peer
                .is_some_and(|p| p.is_ipv4() && p.ip().is_loopback()),
        "independent target natural EOF/identity/body failed",
    )?;
    require(
        target.events
            == [
                "target_accepted",
                "banner_written",
                "application_consumed_once",
                "reply_written",
                "target_tcp_eof",
            ],
        "target event order changed",
    )
}
fn verify_server(report: &fixture::FixtureReport, case: Case) -> io::Result<()> {
    verify_server_owners(report, usize::from(case == Case::Duplicate))?;
    if case == Case::Duplicate {
        require(report.server.h2().last_request_failure().is_some_and(|message| {
            message.contains("R09 injected packet response reset before ACK")
        }), "expected typed one-request fault absent from original server statistics")?;
    }
    Ok(())
}
fn verify_server_owners(report: &fixture::FixtureReport, route_failures: usize) -> io::Result<()> {
    let h2 = report.server.h2();
    require(
        report.targets == 0 && report.observations > 0,
        "external fixture identity changed",
    )?;
    require(
        h2.accepted_requests() > 0
            && h2.accepted_requests() == h2.completed_requests()
            && h2.parents_failed() == 0
            && h2.route_failures() == route_failures
            && h2.legacy_failures() == 0
            && h2.application_dispatch_failures() == 0
            && h2.request_panics() == 0
            && h2.requests_aborted() == 0
            && h2.drain_timeouts() == 0,
        "server original H2 request owners not clean",
    )?;
    require(
        report.server.server().is_some_and(|s| {
            s.handshake_failures() == 0
                && s.authenticated_failed() == 0
                && s.fallback_started() == 0
                && s.worker_panics() == 0
        }),
        "Reality server authentication/owners failed",
    )?;
    require(
        report.server.endpoint().is_some_and(|e| {
            e.applications_started() == 1
                && e.application_failures() == 0
                && e.application_panics() == 0
                && e.application_cleanup_failures() == 0
                && e.applications_aborted_on_shutdown() == 0
                && !e.shutdown_timed_out()
        }),
        "server application owner failed",
    )
}

fn run(case: Case) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", address)?;
    let mut driver = Fixture::driver()?;
    let endpoint = fixture.endpoint(&driver)?;
    let deadline = Instant::now() + IO;
    let (mut target, finished) = Target::start(listener, deadline);
    let mut client = ClientFacts {
        case,
        ..ClientFacts::default()
    };
    let business = driver.block_on(async {
        tokio::time::timeout_at(
            deadline.into(),
            client_exchange(&endpoint, &fixture, deadline, finished, &mut client),
        )
        .await
        .map_err(fail)?
    });
    if business.is_err() {
        target.stop.cancel();
    }
    // On success, the target itself has already finished before this join and
    // before any endpoint/driver/server shutdown. Failure cleanup stays FAIL.
    let target_result = target.join();
    let natural = business.is_ok()
        && target_result
            .as_ref()
            .is_ok_and(|(facts, result)| result.is_ok() && facts.eof && !facts.cancelled);
    let endpoint_report = driver.block_on(endpoint.shutdown());
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = fixture.finish();
    let packet_facts = client.probe.as_ref().map(|probe| probe.snapshot());
    eprintln!(
        "R09_DIRECT_RAW|case={case:?}|business={business:?}|client={client:?}|packet_facts={packet_facts:?}|target={target_result:?}|natural_before_shutdown={natural}|endpoint={endpoint_report:?}|driver={driver_report:?}|server={server_report:?}"
    );
    for line in crate::h2_diag_observe::report_lines() {
        eprintln!("R09_DIRECT_DIAG|case={case:?}|{line}");
    }
    business?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(natural, "target EOF was not established before shutdown")?;
    verify_business(&client, &target_facts, address)?;
    require(
        endpoint_clean(&endpoint_report) && endpoint_report.sessions_aborted == 0,
        "direct endpoint cleanup failed",
    )?;
    require(
        driver_clean(&driver_report?),
        "direct driver cleanup failed",
    )?;
    let server_report = server_report?;
    verify_server(&server_report, case)?;
    if case == Case::Normal {
        require(
            packet_facts.is_none(),
            "normal fixture unexpectedly armed a fault",
        )?;
    } else {
        packet_probe::verify(
            packet_facts
                .as_ref()
                .ok_or_else(|| fail("missing original packet probe"))?,
        )?;
    }
    require(
        usize::try_from(endpoint_report.parent.reality_authenticated_connections)
            == Ok(server_report.observations)
            && endpoint_report.parent.reality_authenticated_connections
                == endpoint_report.parent.h2_connections,
        "original Reality/H2 physical owner population differs",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}

#[test]
fn native_h2_packet_direct_normal_exact_ack_and_natural_target_eof() -> io::Result<()> {
    run(Case::Normal)
}

#[test]
fn native_h2_packet_direct_admitted_response_reset_retries_duplicate_once() -> io::Result<()> {
    run(Case::Duplicate)
}

#[test]
fn native_h2_packet_direct_command64_preflight_unavailable_retries_fresh_once() -> io::Result<()> {
    run(Case::FreshPreflight)
}

#[path = "h2_packet_submission_core_tests.rs"]
mod core;

#[path = "h2_packet_submission_conflict_tests.rs"]
mod conflict;

#[path = "h2_packet_submission_unknown_tests.rs"]
mod unknown;

#[path = "h2_normal_close155_session_tests.rs"]
mod normal_close155_session;

#[path = "h2_normal_close155_review_tests.rs"]
mod normal_close155_review;
