// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual Core-wide cancellation of an admitted packet with no ACK response.
use super::*;
use crate::CoreLifecycleState;

fn exchange(
    context: &CoreContext<'_>,
    finished: oneshot::Receiver<()>,
    consumed: oneshot::Receiver<Instant>,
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
        "Core unknown ACK target banner differs",
    )?;
    let probe = bind_core_session(context.qualification, context.registry, peer, facts)?;
    let registration = Registration::unknown_ack_cancel(&probe.protocol, &CORE_PAYLOAD)?;
    facts.script = Some(Arc::clone(&registration.script));
    send_socket(&mut socket, &CORE_PAYLOAD, context.deadline)?;
    let consumed = consumed.blocking_recv().map_err(fail)?;
    while !registration.script.unknown_ready()? {
        thread::sleep(fixture::POLL.min(remaining(context.deadline)?));
    }
    require(
        context.control.status().state() == CoreLifecycleState::Running
            && !context.control.status().shutdown_requested(),
        "Core cancelled outside Running phase",
    )?;
    registration.script.mark_unknown_cancel(consumed)?;
    context.control.request_shutdown();
    facts.events.push("actual_running_core_shutdown_requested");
    socket.set_read_timeout(Some(remaining(context.deadline)?))?;
    require(
        socket.read(&mut [0; 1])? == 0,
        "Core unknown ACK frontend received excess bytes/reset instead of EOF",
    )?;
    facts.events.push("frontend_tcp_eof");
    finished.blocking_recv().map_err(fail)?;
    facts.events.push("target_owner_reported_terminal");
    wait_session(context.control, context.deadline)?;
    facts.events.push("core_session_owners_joined");
    // Core already performs background shutdown. Holding this handle does not
    // suspend that cleanup; the test only reads the original completion facts.
    require(
        registration.script.snapshot().unknown.receipt_join
            == Some(crate::xhttp_h2_parent::H2RequestJoinOutcome::Joined),
        "Core original POST receipt not Joined after session termination",
    )?;
    drop(socket);
    drop(registration);
    Ok(())
}
fn verify_record_unknown(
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
        .ok_or_else(|| fail("Core bootstrap proof absent"))?;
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
        "Core unknown ACK record ownership differs",
    )?;
    require(
        report.connect_reply == Some(SocksReplyCode::Succeeded)
            && report.result == Ok(AsyncH2SocksSessionTermination::Cancelled)
            && report.close_error.is_none(),
        "Core did not record its actual caller cancellation",
    )?;
    require(
        report.payload_progress.is_some_and(|progress| {
            progress.submitted() == 0
                && progress.acknowledged() == 0
                && progress.uncertain() == CORE_PAYLOAD.len()
        }) && report.exact_ack_observed == Some(false),
        "Core cancellation lost unknown delivery state",
    )?;
    let packets = report
        .packet
        .ok_or_else(|| fail("Core packet counters absent"))?;
    require(
        packets.attempts == before.exact_acked + 1
            && packets.exact_acked == before.exact_acked
            && packets.retries == 0
            && packets.failed_operations == 1
            && packets.active_operations == 0
            && packets.unconfirmed_deliveries == 0,
        "Core cancelled packet was retried or counted as confirmed",
    )?;
    let counters = &report.counters;
    require(
        counters.uplink.read_bytes == 1
            && counters.uplink.committed_bytes == 0
            && counters.uplink.first_write_failure.is_none()
            && counters.downlink.read_bytes == u64::try_from(BANNER.len()).map_err(fail)?
            && counters.downlink.committed_bytes == counters.downlink.read_bytes
            && counters.downlink.first_write_failure.is_none()
            && counters.pipeline_bytes == 0
            && counters.pipeline_committed == 0,
        "Core cancellation fabricated a write result or changed payload accounting",
    )?;
    require(
        report.timings.first_upload.is_none()
            && report.timings.first_upload_exact_acked.is_none()
            && report
                .timings
                .connect_reply
                .zip(report.timings.first_upload_submitted)
                .is_some_and(|(reply, submitted)| reply <= submitted)
            && report
                .timings
                .first_upload_submitted
                .zip(report.timings.cancellation_observed)
                .is_some_and(|(submitted, cancelled)| submitted <= cancelled)
            && report
                .timings
                .cancellation_observed
                .zip(report.timings.relay_finished)
                .is_some_and(|(cancelled, relay)| cancelled <= relay)
            && report
                .timings
                .relay_finished
                .zip(report.timings.close_finished)
                .is_some_and(|(relay, close)| relay <= close),
        "Core original cancellation/relay/Close timeline differs",
    )
}
#[test]
fn native_h2_core_packet_unknown_ack_shutdown_preserves_uncertainty_and_closes_target()
-> io::Result<()> {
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
    let (mut target, finished, consumed) =
        Target::start_observed(listener, deadline, &CORE_PAYLOAD);
    let mut facts = CoreFacts::default();
    let context = CoreContext {
        address,
        target: target_address,
        deadline,
        qualification: &qualification,
        registry: &registry,
        control: &control,
    };
    let outcome = exchange(&context, finished, consumed, &mut facts);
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
        "R09_CORE_UNKNOWN_RAW|outcome={outcome:?}|facts={facts:?}|packet={packet:?}|target={target_result:?}|natural_before_explicit_shutdown_join={natural}|report={report:?}|records={records:?}|qualified={qualified:?}|server={server:?}"
    );
    outcome?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(natural, "Core cancellation target natural EOF missing")?;
    let report = report.map_err(fail)?;
    verify_core_owners(&report, &records)?;
    let snapshot = report.native_h2_socks().unwrap().snapshot;
    require(
        snapshot.cancelled == 1
            && snapshot.session_errors == 0
            && snapshot.close_errors == 0
            && snapshot.packet_closed == 0,
        "Core cancellation outcome population differs",
    )?;
    let packet = packet.ok_or_else(|| fail("Core unknown ACK packet facts absent"))?;
    verify_record_unknown(&records[0], &facts, &packet)?;
    super::super::unknown::verify_unknown_target(
        &target_facts,
        &packet,
        &CORE_PAYLOAD,
        target_address,
    )?;
    let server = server?;
    super::super::unknown::verify_unknown_server(&server, &packet)?;
    verify_peer_population(&report, &server)?;
    require(
        resolver_calls.load(Ordering::Acquire) == 0
            && registry.all().len() == 1
            && qualified.registration_failures == 0
            && qualified.invalid_core_bindings == 0
            && qualified.duplicate_core_sessions == 0
            && qualified.duplicate_protocol_sessions == 0,
        "Core cancellation isolation/registration changed",
    )?;
    drop(TcpListener::bind(target_address)?);
    drop(TcpListener::bind(address)?);
    Ok(())
}
