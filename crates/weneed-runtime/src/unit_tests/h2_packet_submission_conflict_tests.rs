// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One original packet's genuine server digest conflict; no HTTP500 retry.
use super::*;
use crate::vless_xhttp_client::PacketPayloadNotSubmitted;
use crate::{PacketUpServerError, VlessPayloadDisposition, VlessPayloadWriteFailure};
use weneed_transport_core::PacketInboxError;

#[derive(Debug, Default)]
struct ConflictFacts {
    protocol: String,
    banner: Vec<u8>,
    events: Vec<&'static str>,
    before: Option<VlessXhttpH2AsyncPacketCounters>,
    after: Option<VlessXhttpH2AsyncPacketCounters>,
    after_refused: Option<VlessXhttpH2AsyncPacketCounters>,
    progress_before: [usize; 3],
    progress_after: [usize; 3],
    progress_refused: [usize; 3],
    first_error: Option<io::Error>,
    first_failure: Option<VlessPayloadWriteFailure>,
    subsequent_error: Option<io::Error>,
    subsequent_not_submitted: bool,
    script: Option<Arc<Script>>,
}
async fn fail_original_write(
    writer: &mut VlessXhttpH2AsyncPacketWriteHalf,
    facts: &mut ConflictFacts,
) -> io::Result<()> {
    let error = writer
        .write(&PAYLOAD)
        .await
        .err()
        .ok_or_else(|| fail("Conflict application write unexpectedly succeeded"))?;
    facts.first_failure = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<VlessPayloadWriteFailure>())
        .copied();
    facts.first_error = Some(error);
    facts.after = Some(writer.packet_counters());
    facts.progress_after = progress(writer);
    facts.events.push("original_application_write_failed");
    // This is a genuinely new application write on the same failed session.
    // The original cancellation/retirement check must reject before reservation.
    let error = writer
        .write(&[0x42])
        .await
        .err()
        .ok_or_else(|| fail("failed session accepted a later write"))?;
    facts.subsequent_not_submitted = error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<PacketPayloadNotSubmitted>);
    facts.subsequent_error = Some(error);
    facts.after_refused = Some(writer.packet_counters());
    facts.progress_refused = progress(writer);
    facts
        .events
        .push("subsequent_write_refused_before_reservation");
    Ok(())
}
async fn business(
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    fixture: &Fixture,
    deadline: Instant,
    finished: oneshot::Receiver<()>,
    facts: &mut ConflictFacts,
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
    facts.protocol = writer.session_id().to_owned();
    exact_read(&mut reader, BANNER, &mut facts.banner).await?;
    let before = writer.packet_counters();
    facts.before = Some(before);
    facts.progress_before = progress(&writer);
    require(
        before.exact_acked > 0
            && before.retries == 0
            && before.failed_operations == 0
            && before.unconfirmed_deliveries == 0
            && before.active_operations == 0,
        "Conflict requires actual bootstrap exact ACK first",
    )?;
    facts.events.push("bootstrap_exact_ack_and_target_banner");
    let registration = Registration::conflict(&facts.protocol, &PAYLOAD)?;
    facts.script = Some(Arc::clone(&registration.script));
    fail_original_write(&mut writer, facts).await?;
    // The owned failure already requests retirement. Await its original,
    // idempotent Close; do not cancel endpoint/driver or release the target.
    writer.close_write().await?;
    facts.events.push("original_close_returned");
    finished.await.map_err(fail)?;
    facts.events.push("target_owner_reported_terminal");
    require(
        !caller.is_cancelled(),
        "test caller authority was cancelled",
    )?;
    drop(reader);
    drop(writer);
    drop(registration);
    Ok(())
}
fn verify_failure(facts: &ConflictFacts) -> io::Result<()> {
    let before = facts
        .before
        .ok_or_else(|| fail("missing bootstrap counters"))?;
    let after = facts
        .after
        .ok_or_else(|| fail("missing Conflict counters"))?;
    require(
        after.attempts == before.attempts + 2
            && after.retries == before.retries + 1
            && after.exact_acked == before.exact_acked
            && after.failed_operations == before.failed_operations + 1
            && after.unconfirmed_deliveries == 0
            && after.active_operations == 0,
        "Conflict unexpectedly retried500/ACKed or lost original failure",
    )?;
    require(
        facts.progress_before == [0, 0, 0]
            && facts.progress_after == [0, 0, PAYLOAD.len()]
            && facts.progress_refused == facts.progress_after
            && facts.after_refused == facts.after,
        "Conflict uncertain disposition or subsequent no-submit accounting changed",
    )?;
    let failure = facts
        .first_failure
        .ok_or_else(|| fail("original typed VlessPayloadWriteFailure missing"))?;
    require(
        failure.kind() == io::ErrorKind::ConnectionAborted
            && failure.offered() == PAYLOAD.len()
            && failure.unsubmitted() == 0
            && failure.disposition() == VlessPayloadDisposition::Uncertain
            && failure.progress().submitted() == 0
            && failure.progress().acknowledged() == 0
            && failure.progress().uncertain() == PAYLOAD.len(),
        "original Conflict write failure facts differ",
    )?;
    require(
        facts.subsequent_not_submitted
            && facts
                .subsequent_error
                .as_ref()
                .is_some_and(|error| error.kind() == io::ErrorKind::ConnectionAborted),
        "later write did not hit original PacketPayloadNotSubmitted",
    )
}
pub(super) fn verify_server_conflict(
    report: &fixture::FixtureReport,
    packet: &packet_probe::Snapshot,
) -> io::Result<()> {
    // One deliberate admitted-response reset is still an explicit route failure.
    super::verify_server(report, Case::Duplicate)?;
    let h2 = report.server.h2();
    require(
        h2.packet_admission_rejections() == 1
            && h2.packet_budget_rejections() == 0
            && h2.byte_budget_rejections() == 0,
        "server conflict rejection population was hidden or broadened",
    )?;
    let rejection = h2
        .first_packet_admission_rejection()
        .ok_or_else(|| fail("original server typed rejection missing"))?;
    require(
        rejection.packet_error
            == Some(PacketUpServerError::Inbox(
                PacketInboxError::DuplicatePayloadConflict,
            ))
            && Some(rejection.sequence) == packet.sequence
            && rejection.payload_bytes == packet.payload_len
            && h2.last_packet_admission_rejection() == Some(rejection),
        "actual server error is not the registered payload conflict",
    )?;
    packet_probe::verify(packet)
}
#[test]
fn native_h2_packet_direct_retry_wire_conflict_fails_without_replay_and_target_ends()
-> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", address)?;
    let mut driver = Fixture::driver()?;
    let endpoint = fixture.endpoint(&driver)?;
    let deadline = Instant::now() + IO;
    let (mut target, finished) = Target::start_without_reply(listener, deadline, &PAYLOAD);
    let mut facts = ConflictFacts::default();
    let outcome = driver.block_on(async {
        tokio::time::timeout_at(
            deadline.into(),
            business(&endpoint, &fixture, deadline, finished, &mut facts),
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
        "R09_DIRECT_CONFLICT_RAW|outcome={outcome:?}|facts={facts:?}|packet={packet:?}|target={target_result:?}|natural_before_shutdown={natural}|endpoint={endpoint_report:?}|driver={driver_report:?}|server={server_report:?}"
    );
    outcome?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(
        natural
            && target_facts.bytes == PAYLOAD
            && target_facts.local == Some(address)
            && target_facts.events
                == [
                    "target_accepted",
                    "banner_written",
                    "application_consumed_once",
                    "target_tcp_eof",
                ],
        "Conflict target lost original bytes/received changed bytes or lacked natural EOF",
    )?;
    verify_failure(&facts)?;
    require(
        endpoint_clean(&endpoint_report) && endpoint_report.sessions_aborted == 0,
        "Conflict original endpoint cleanup failed",
    )?;
    require(
        driver_clean(&driver_report?),
        "Conflict original driver cleanup failed",
    )?;
    let server = server_report?;
    let packet = packet.ok_or_else(|| fail("Conflict original packet observations absent"))?;
    verify_server_conflict(&server, &packet)?;
    require(
        usize::try_from(endpoint_report.parent.reality_authenticated_connections)
            == Ok(server.observations)
            && endpoint_report.parent.reality_authenticated_connections
                == endpoint_report.parent.h2_connections,
        "Conflict Reality/H2 physical owner population differs",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}
