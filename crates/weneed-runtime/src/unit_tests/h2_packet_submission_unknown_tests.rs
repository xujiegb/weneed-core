// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancel the original direct caller after target consumption, before POST ACK.
use super::*;
use crate::vless_xhttp_client::PacketPayloadNotSubmitted;
use crate::{VlessPayloadDisposition, VlessPayloadWriteFailure};

#[derive(Debug, Default)]
struct Facts {
    banner: Vec<u8>,
    before: Option<VlessXhttpH2AsyncPacketCounters>,
    after: Option<VlessXhttpH2AsyncPacketCounters>,
    after_refused: Option<VlessXhttpH2AsyncPacketCounters>,
    progress: [usize; 3],
    write_error: Option<io::Error>,
    write_failure: Option<VlessPayloadWriteFailure>,
    refused: bool,
    script: Option<Arc<Script>>,
}
async fn cancel_original(
    script: &Script,
    consumed: oneshot::Receiver<Instant>,
    caller: &CancellationToken,
) -> io::Result<()> {
    let consumed = consumed.await.map_err(fail)?;
    while !script.unknown_ready()? {
        tokio::time::sleep(fixture::POLL).await;
    }
    script.mark_unknown_cancel(consumed)?;
    caller.cancel();
    Ok(())
}
async fn business(
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    fixture: &Fixture,
    deadline: Instant,
    finished: oneshot::Receiver<()>,
    consumed: oneshot::Receiver<Instant>,
    facts: &mut Facts,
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
        return Err(fail("packet-up required"));
    };
    exact_read(&mut reader, BANNER, &mut facts.banner).await?;
    let before = writer.packet_counters();
    facts.before = Some(before);
    require(
        before.exact_acked > 0
            && before.attempts == before.exact_acked
            && before.failed_operations == 0
            && before.active_operations == 0
            && before.retries == 0
            && before.unconfirmed_deliveries == 0
            && progress(&writer) == [0, 0, 0],
        "unknown ACK requires real bootstrap ACK first",
    )?;
    let registration = Registration::unknown_ack_cancel(writer.session_id(), &PAYLOAD)?;
    facts.script = Some(Arc::clone(&registration.script));
    let (written, cancelled) = tokio::join!(
        writer.write(&PAYLOAD),
        cancel_original(&registration.script, consumed, &caller),
    );
    cancelled?;
    let error = written
        .err()
        .ok_or_else(|| fail("unknown ACK write unexpectedly succeeded"))?;
    facts.write_failure = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<VlessPayloadWriteFailure>())
        .copied();
    facts.write_error = Some(error);
    facts.after = Some(writer.packet_counters());
    facts.progress = progress(&writer);
    let refused = writer
        .write(&[0x42])
        .await
        .err()
        .ok_or_else(|| fail("cancelled session accepted subsequent write"))?;
    facts.refused = refused.kind() == io::ErrorKind::ConnectionAborted
        && refused
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<PacketPayloadNotSubmitted>);
    facts.after_refused = Some(writer.packet_counters());
    writer.close_write().await?;
    require(
        registration.script.snapshot().unknown.receipt_join
            == Some(crate::xhttp_h2_parent::H2RequestJoinOutcome::Joined),
        "original POST receipt not Joined before endpoint shutdown",
    )?;
    finished.await.map_err(fail)?;
    require(
        caller.is_cancelled(),
        "original direct caller was not cancelled",
    )?;
    drop(reader);
    drop(writer);
    drop(registration);
    Ok(())
}
fn verify_facts(facts: &Facts) -> io::Result<()> {
    let before = facts
        .before
        .ok_or_else(|| fail("bootstrap counters missing"))?;
    let after = facts
        .after
        .ok_or_else(|| fail("cancelled counters missing"))?;
    require(
        after.attempts == before.attempts + 1
            && after.exact_acked == before.exact_acked
            && after.retries == 0
            && after.failed_operations == 1
            && after.active_operations == 0
            && after.unconfirmed_deliveries == 0
            && facts.progress == [0, 0, PAYLOAD.len()]
            && facts.refused
            && facts.after_refused == facts.after,
        "unknown ACK cancellation replayed/ACKed payload or lost uncertain progress",
    )?;
    let failure = facts
        .write_failure
        .ok_or_else(|| fail("original typed cancellation failure missing"))?;
    require(
        failure.kind() == io::ErrorKind::ConnectionAborted
            && failure.offered() == PAYLOAD.len()
            && failure.unsubmitted() == 0
            && failure.disposition() == VlessPayloadDisposition::Uncertain
            && failure.progress().submitted() == 0
            && failure.progress().acknowledged() == 0
            && failure.progress().uncertain() == PAYLOAD.len(),
        "unknown ACK typed write failure differs",
    )
}
pub(super) fn verify_unknown_target(
    facts: &TargetFacts,
    packet: &packet_probe::Snapshot,
    payload: &[u8],
    address: SocketAddr,
) -> io::Result<()> {
    require(
        facts.bytes == payload
            && facts.eof
            && !facts.cancelled
            && facts.local == Some(address)
            && packet
                .unknown
                .close_accepted_at
                .zip(facts.eof_at)
                .is_some_and(|(close, eof)| close <= eof)
            && facts.events
                == [
                    "target_accepted",
                    "banner_written",
                    "application_consumed_once",
                    "target_tcp_eof",
                ],
        "unknown ACK target lacked exact original bytes/accepted Close/natural EOF",
    )
}
pub(super) fn verify_unknown_server(
    report: &fixture::FixtureReport,
    packet: &packet_probe::Snapshot,
) -> io::Result<()> {
    verify_server_owners(report, 1)?;
    let h2 = report.server.h2();
    require(
        h2.packet_admission_rejections() == 0
            && h2.packet_budget_rejections() == 0
            && h2.byte_budget_rejections() == 0
            && h2
                .last_request_failure()
                .is_some_and(|error| error.contains("poll_reset")),
        "unknown ACK original request end was hidden or other rejection occurred",
    )?;
    packet_probe::verify(packet)
}
#[test]
fn native_h2_packet_direct_unknown_ack_caller_cancel_joins_and_closes_target() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", address)?;
    let mut driver = Fixture::driver()?;
    let endpoint = fixture.endpoint(&driver)?;
    let deadline = Instant::now() + IO;
    let (mut target, finished, consumed) = Target::start_observed(listener, deadline, &PAYLOAD);
    let mut facts = Facts::default();
    let outcome = driver.block_on(async {
        tokio::time::timeout_at(
            deadline.into(),
            business(
                &endpoint, &fixture, deadline, finished, consumed, &mut facts,
            ),
        )
        .await
        .map_err(fail)?
    });
    if outcome.is_err() {
        target.stop.cancel();
    }
    let target_result = target.join();
    let natural = outcome.is_ok()
        && target_result
            .as_ref()
            .is_ok_and(|(fact, result)| result.is_ok() && fact.eof && !fact.cancelled);
    let endpoint_report = driver.block_on(endpoint.shutdown());
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = fixture.finish();
    let packet = facts.script.as_ref().map(|script| script.snapshot());
    eprintln!(
        "R09_DIRECT_UNKNOWN_RAW|outcome={outcome:?}|facts={facts:?}|packet={packet:?}|target={target_result:?}|natural_before_shutdown={natural}|endpoint={endpoint_report:?}|driver={driver_report:?}|server={server_report:?}"
    );
    outcome?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(natural, "target EOF missing before endpoint cleanup")?;
    let packet = packet.ok_or_else(|| fail("unknown ACK packet facts missing"))?;
    verify_facts(&facts)?;
    verify_unknown_target(&target_facts, &packet, &PAYLOAD, address)?;
    require(
        endpoint_clean(&endpoint_report) && endpoint_report.sessions_aborted == 0,
        "unknown ACK endpoint owner cleanup failed",
    )?;
    require(
        driver_clean(&driver_report?),
        "unknown ACK driver cleanup failed",
    )?;
    let server = server_report?;
    verify_unknown_server(&server, &packet)?;
    require(
        usize::try_from(endpoint_report.parent.reality_authenticated_connections)
            == Ok(server.observations)
            && endpoint_report.parent.reality_authenticated_connections
                == endpoint_report.parent.h2_connections,
        "unknown ACK original physical peer population differs",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}
