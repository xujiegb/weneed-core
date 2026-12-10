// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual Core/SOCKS upload fails on the registered retry's digest conflict.
use super::*;
use crate::{
    AsyncSocksSessionError, SocksRelayOperation, SocksSessionError, VlessPayloadDisposition,
};

fn exchange(
    context: &CoreContext<'_>,
    finished: oneshot::Receiver<()>,
    facts: &mut CoreFacts,
) -> io::Result<()> {
    let mut socket = socks_open(context.address, context.target, context.deadline)?;
    let peer = socket.local_addr()?;
    facts.frontend = Some(peer);
    facts.events.push("socks_connect_success_received");
    facts.banner.resize(BANNER.len(), 0);
    read_exact_socket(&mut socket, &mut facts.banner, context.deadline)?;
    require(
        facts.banner == BANNER,
        "Core Conflict target banner differs",
    )?;
    facts.events.push("target_banner_received");
    let probe = bind_core_session(context.qualification, context.registry, peer, facts)?;
    let registration = Registration::conflict(&probe.protocol, &CORE_PAYLOAD)?;
    facts.script = Some(Arc::clone(&registration.script));
    facts.events.push("exact_protocol_conflict_registered");
    send_socket(&mut socket, &CORE_PAYLOAD, context.deadline)?;
    // Neither a frontend half-close nor Core shutdown initiates this Close.
    // The original upload error must terminate the existing relay and session.
    socket.set_read_timeout(Some(remaining(context.deadline)?))?;
    require(
        socket.read(&mut [0; 1])? == 0,
        "Core Conflict frontend received extra data/reset instead of EOF",
    )?;
    facts.events.push("frontend_tcp_eof_after_original_failure");
    finished.blocking_recv().map_err(fail)?;
    facts.events.push("target_owner_reported_terminal");
    wait_session(context.control, context.deadline)?;
    facts
        .events
        .push("core_session_owners_joined_before_shutdown");
    drop(socket);
    drop(registration);
    Ok(())
}

fn verify_record_conflict(
    record: &CoreNativeH2SocksSessionRecord,
    facts: &CoreFacts,
    packet: &packet_probe::Snapshot,
) -> io::Result<()> {
    let source = facts
        .source
        .as_ref()
        .ok_or_else(|| fail("Core source absent"))?;
    let before = facts
        .before
        .as_ref()
        .ok_or_else(|| fail("bootstrap proof absent"))?;
    let report = &record.report;
    require(
        Some(record.peer_addr) == facts.frontend
            && source.core_session
                == Some(H2AckCoreSessionSource::NativeCore {
                    core_session_id: record.id,
                })
            && report.protocol_session_id == source.protocol_session_id
            && report.protocol_session_id.as_deref() == Some(packet.protocol.as_str())
            && !report.protocol_session_id_omitted,
        "Conflict record does not belong to original Core/SOCKS/protocol",
    )?;
    require(
        report.connect_reply == Some(SocksReplyCode::Succeeded)
            && report.close_error.is_none()
            && report.result
                == Err(AsyncSocksSessionError::Session(
                    SocksSessionError::RelayIo {
                        direction: SocksRelayDirection::Uplink,
                        operation: SocksRelayOperation::Write,
                        kind: io::ErrorKind::ConnectionAborted,
                    },
                )),
        "Core did not retain original uplink Conflict error",
    )?;
    require(
        report.payload_progress.is_some_and(|progress| {
            progress.submitted() == 0
                && progress.acknowledged() == 0
                && progress.uncertain() == CORE_PAYLOAD.len()
        }) && report.exact_ack_observed == Some(false),
        "Core Conflict was counted as confirmed application delivery",
    )?;
    let packets = report
        .packet
        .ok_or_else(|| fail("Core packet counters absent"))?;
    require(
        packets.exact_acked == before.exact_acked
            && packets.attempts == before.exact_acked + 2
            && packets.retries == 1
            && packets.failed_operations == 1
            && packets.unconfirmed_deliveries == 0
            && packets.active_operations == 0,
        "Core retried HTTP500 or lost original packet failure",
    )?;
    let counters = &report.counters;
    let failure = counters
        .uplink
        .first_write_failure
        .ok_or_else(|| fail("Core typed VlessPayloadWriteFailure absent"))?;
    require(
        failure.kind() == io::ErrorKind::ConnectionAborted
            && failure.offered() == CORE_PAYLOAD.len()
            && failure.unsubmitted() == 0
            && failure.disposition() == VlessPayloadDisposition::Uncertain
            && failure.progress().submitted() == 0
            && failure.progress().acknowledged() == 0
            && failure.progress().uncertain() == CORE_PAYLOAD.len()
            && Some(failure.progress()) == report.payload_progress,
        "Core typed write failure lost original uncertain byte",
    )?;
    require(
        counters.uplink.read_bytes == 1
            && counters.uplink.committed_bytes == 0
            && counters.downlink.read_bytes == u64::try_from(BANNER.len()).map_err(fail)?
            && counters.downlink.committed_bytes == counters.downlink.read_bytes
            && counters.downlink.first_write_failure.is_none()
            && counters.pipeline_bytes == 0
            && counters.pipeline_committed == 0,
        "Core Conflict payload/prefix accounting differs",
    )?;
    require(
        report
            .timings
            .connect_reply
            .zip(report.timings.first_upload_submitted)
            .is_some_and(|(reply, submitted)| reply <= submitted)
            && report.timings.first_upload.is_none()
            && report.timings.first_upload_exact_acked.is_none()
            && report.timings.cancellation_observed.is_none()
            && report
                .timings
                .relay_finished
                .zip(report.timings.close_finished)
                .is_some_and(|(relay, close)| relay <= close),
        "Core Conflict timings imply success/cancellation or out-of-order Close",
    )
}

#[test]
fn native_h2_core_packet_retry_wire_conflict_preserves_failure_and_closes_owners() -> io::Result<()>
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let target_address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", target_address)?;
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = reservation.local_addr()?;
    let config =
        parse_core_config_json(&fixture.core_config(address, fixture::CoreAuth::NoAuth, false))
            .map_err(fail)?;
    let registry = Arc::new(Registry::default());
    let qualification = H2AckQualification::new(1, 1, 256)?;
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let prepared = fixture::prepare_packet_submission_core(
        config,
        fixture::core_platform(false),
        Arc::clone(&resolver_calls),
        Arc::clone(&registry),
        qualification.clone(),
    )
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let deadline = Instant::now() + IO;
    let (mut target, finished) = Target::start_without_reply(listener, deadline, &CORE_PAYLOAD);
    let mut facts = CoreFacts::default();
    let context = CoreContext {
        address,
        target: target_address,
        deadline,
        qualification: &qualification,
        registry: &registry,
        control: &control,
    };
    let outcome = exchange(&context, finished, &mut facts);
    if outcome.is_err() {
        target.stop.cancel();
    }
    let target_result = target.join();
    let natural = outcome.is_ok()
        && target_result
            .as_ref()
            .is_ok_and(|(fact, result)| result.is_ok() && fact.eof && !fact.cancelled);
    let report = core.shutdown();
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    let packet = facts.script.as_ref().map(|script| script.snapshot());
    let qualified = qualification.snapshot();
    eprintln!(
        "R09_CORE_CONFLICT_RAW|outcome={outcome:?}|facts={facts:?}|packet={packet:?}|target={target_result:?}|natural_before_shutdown={natural}|report={report:?}|records={records:?}|qualified={qualified:?}|server={server:?}"
    );
    outcome?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(
        natural
            && target_facts.bytes == CORE_PAYLOAD
            && target_facts.local == Some(target_address)
            && target_facts.events
                == [
                    "target_accepted",
                    "banner_written",
                    "application_consumed_once",
                    "target_tcp_eof",
                ],
        "Core Conflict target lacked original single delivery/natural EOF",
    )?;
    let report = report.map_err(fail)?;
    verify_core_owners(&report, &records)?;
    let snapshot = report.native_h2_socks().unwrap().snapshot;
    require(
        snapshot.session_errors == 1
            && snapshot.close_errors == 0
            && snapshot.cancelled == 0
            && snapshot.packet_closed == 0,
        "Core Conflict session error was hidden or broadened",
    )?;
    let packet = packet.ok_or_else(|| fail("Core Conflict original POST facts missing"))?;
    verify_record_conflict(&records[0], &facts, &packet)?;
    let server = server?;
    super::super::conflict::verify_server_conflict(&server, &packet)?;
    verify_peer_population(&report, &server)?;
    require(
        resolver_calls.load(Ordering::Acquire) == 0
            && registry.all().len() == 1
            && qualified.registration_failures == 0
            && qualified.invalid_core_bindings == 0
            && qualified.duplicate_core_sessions == 0
            && qualified.duplicate_protocol_sessions == 0,
        "Core Conflict identity isolation failed",
    )?;
    drop(TcpListener::bind(target_address)?);
    drop(TcpListener::bind(address)?);
    Ok(())
}
