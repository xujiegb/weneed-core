// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core packet cases: actual SOCKS tuple -> this Core's qualification -> protocol.
//! The recovery registry is read only here; its GET abort APIs are never used.
use super::*;
use crate::h2_recovery_probe40::{OwnerProof, Probe, Registry};
use crate::{
    AsyncH2SocksSessionTermination, CoreControl, CoreNativeH2SocksSessionRecord, CoreRunReport,
    H2AckCoreSessionSource, H2AckQualification, H2AckQualificationSessionSnapshot,
    SocksRelayDirection,
};
use std::net::{IpAddr, Shutdown};
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_config_adapter::parse_core_config_json;
use weneed_socks_wire::SocksReplyCode;

// One nonzero byte cannot be split into two nonempty Native packet writes.
const CORE_PAYLOAD: [u8; 1] = [0x69];

#[derive(Debug, Default)]
struct CoreFacts {
    frontend: Option<SocketAddr>,
    source: Option<H2AckQualificationSessionSnapshot>,
    before: Option<OwnerProof>,
    after: Option<OwnerProof>,
    banner: Vec<u8>,
    reply: Vec<u8>,
    events: Vec<&'static str>,
    script: Option<Arc<Script>>,
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    require(
        !duration.is_zero(),
        "Core fixture original IO deadline exhausted",
    )?;
    Ok(duration)
}
fn read_exact_socket(
    socket: &mut TcpStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        let n = socket.read(&mut bytes[offset..])?;
        require(n > 0, "premature SOCKS fixture EOF")?;
        offset += n;
    }
    Ok(())
}
fn send_socket(socket: &mut TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        let n = socket.write(&bytes[offset..])?;
        require(n > 0, "zero SOCKS fixture write")?;
        offset += n;
    }
    Ok(())
}
fn socks_open(core: SocketAddr, target: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect_timeout(&core, remaining(deadline)?)?;
    send_socket(&mut socket, &[5, 1, 0], deadline)?;
    let mut method = [0; 2];
    read_exact_socket(&mut socket, &mut method, deadline)?;
    require(method == [5, 0], "SOCKS method did not succeed")?;
    let IpAddr::V4(target_ip) = target.ip() else {
        return Err(fail("only IPv4 target allowed"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target_ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    send_socket(&mut socket, &request, deadline)?;
    let mut reply = [0; 10];
    read_exact_socket(&mut socket, &mut reply, deadline)?;
    let IpAddr::V4(core_ip) = core.ip() else {
        return Err(fail("only IPv4 Core allowed"));
    };
    let mut expected = vec![5, 0, 0, 1];
    expected.extend_from_slice(&core_ip.octets());
    expected.extend_from_slice(&core.port().to_be_bytes());
    require(
        reply.as_slice() == expected,
        "SOCKS success/bound tuple changed",
    )?;
    Ok(socket)
}
fn bind_core_session(
    qualification: &H2AckQualification,
    registry: &Registry,
    peer: SocketAddr,
    facts: &mut CoreFacts,
) -> io::Result<Arc<Probe>> {
    let source = qualification
        .find_session_by_socks_peer(peer)
        .ok_or_else(|| fail("this Core has no qualification for actual SOCKS tuple"))?
        .snapshot();
    require(
        source.socks_peer == Some(peer)
            && matches!(
                source.core_session,
                Some(H2AckCoreSessionSource::NativeCore { .. })
            ),
        "Core source/tuple binding missing",
    )?;
    let protocol = source
        .protocol_session_id
        .as_deref()
        .ok_or_else(|| fail("actual Core protocol binding absent"))?;
    let probe = registry.find(protocol)?;
    require(
        registry.all().len() == 1 && probe.protocol == protocol,
        "this Core registry contains unexpected session",
    )?;
    let before = probe.proof()?;
    require(
        before.live
            && before.exact_acked > 0
            && before.submitted == 0
            && before.acknowledged == 0
            && before.uncertain == 0
            && before.unconfirmed == 0,
        "real Core bootstrap ACK/payload boundary missing",
    )?;
    facts.before = Some(before);
    facts.source = Some(source);
    facts
        .events
        .push("actual_core_frontend_protocol_bound_after_success");
    Ok(probe)
}
fn wait_exact_ack(probe: &Probe, deadline: Instant) -> io::Result<OwnerProof> {
    loop {
        let proof = probe.proof()?;
        require(
            proof.live && proof.uncertain == 0 && proof.unconfirmed == 0,
            "Core original owner failed before ACK",
        )?;
        if proof.submitted == CORE_PAYLOAD.len() && proof.acknowledged == CORE_PAYLOAD.len() {
            return Ok(proof);
        }
        require(
            proof.submitted <= CORE_PAYLOAD.len() && proof.acknowledged <= CORE_PAYLOAD.len(),
            "Core progress exceeded original payload",
        )?;
        thread::sleep(fixture::POLL.min(remaining(deadline)?));
    }
}
fn wait_session(control: &CoreControl, deadline: Instant) -> io::Result<()> {
    loop {
        let snapshot = control
            .native_h2_socks_snapshot()
            .ok_or_else(|| fail("Native Core snapshot missing"))?;
        if snapshot.reports_completed == 1
            && snapshot.tasks_started == 1
            && snapshot.tasks_finished == 1
            && snapshot.tasks_joined == 1
            && snapshot.active == 0
            && snapshot.sockets == 0
            && snapshot.frontend_tasks == 0
        {
            return Ok(());
        }
        thread::sleep(fixture::POLL.min(remaining(deadline)?));
    }
}
struct CoreContext<'a> {
    address: SocketAddr,
    target: SocketAddr,
    deadline: Instant,
    qualification: &'a H2AckQualification,
    registry: &'a Registry,
    control: &'a CoreControl,
}
fn core_exchange(
    case: Case,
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
        "Core target banner or extra SOCKS reply changed",
    )?;
    facts.events.push("target_banner_received");
    let probe = bind_core_session(context.qualification, context.registry, peer, facts)?;
    let registration = match case {
        Case::Duplicate => Registration::new(&probe.protocol, &CORE_PAYLOAD)?,
        Case::FreshPreflight => Registration::fresh_preflight(&probe.protocol, &CORE_PAYLOAD)?,
        Case::Normal => return Err(fail("Core fault case must be explicit")),
    };
    facts.script = Some(Arc::clone(&registration.script));
    facts.events.push("exact_protocol_packet_fault_armed");
    send_socket(&mut socket, &CORE_PAYLOAD, context.deadline)?;
    facts.reply.resize(REPLY.len(), 0);
    read_exact_socket(&mut socket, &mut facts.reply, context.deadline)?;
    require(
        facts.reply == REPLY,
        "Core target reply or duplicate SOCKS reply changed",
    )?;
    facts.after = Some(wait_exact_ack(&probe, context.deadline)?);
    facts.events.push("original_core_payload_exact_acked");
    // The real frontend uplink EOF drives the existing packet relay's whole
    // logical Close. No target release and no Core cancellation is used here.
    socket.shutdown(Shutdown::Write)?;
    facts.events.push("frontend_uplink_half_closed");
    socket.set_read_timeout(Some(remaining(context.deadline)?))?;
    require(
        socket.read(&mut [0; 1])? == 0,
        "Core frontend excess data/reset instead of EOF",
    )?;
    facts.events.push("frontend_tcp_eof");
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
fn verify_record(record: &CoreNativeH2SocksSessionRecord, facts: &CoreFacts) -> io::Result<()> {
    let source = facts
        .source
        .as_ref()
        .ok_or_else(|| fail("missing Core source"))?;
    let before = facts
        .before
        .as_ref()
        .ok_or_else(|| fail("missing bootstrap owner proof"))?;
    let after = facts
        .after
        .as_ref()
        .ok_or_else(|| fail("missing delivered owner proof"))?;
    require(
        record.peer_addr == facts.frontend.unwrap()
            && source.core_session
                == Some(H2AckCoreSessionSource::NativeCore {
                    core_session_id: record.id,
                }),
        "terminal Core record is not original SOCKS/protocol owner",
    )?;
    let report = &record.report;
    require(
        report.connect_reply == Some(SocksReplyCode::Succeeded)
            && report.close_error.is_none()
            && report.result
                == Ok(AsyncH2SocksSessionTermination::PacketClosed {
                    direction: SocksRelayDirection::Uplink,
                }),
        "Core normal uplink EOF/Close result changed",
    )?;
    require(
        report.payload_progress.is_some_and(|p| {
            p.submitted() == CORE_PAYLOAD.len()
                && p.acknowledged() == CORE_PAYLOAD.len()
                && p.uncertain() == 0
        }) && report.exact_ack_observed == Some(true),
        "Core terminal application ACK accounting changed",
    )?;
    let packets = report
        .packet
        .ok_or_else(|| fail("Core original packet counters missing"))?;
    require(
        after.identity == before.identity
            && after.exact_acked == before.exact_acked + 1
            && packets.exact_acked == after.exact_acked
            && packets.retries == 1
            && packets.attempts == packets.exact_acked + 1
            && packets.failed_operations == 0
            && packets.unconfirmed_deliveries == 0
            && packets.active_operations == 0,
        "Core original one-packet retry/ACK counters differ",
    )?;
    let counters = &report.counters;
    require(
        counters.uplink.read_bytes == CORE_PAYLOAD.len() as u64
            && counters.uplink.committed_bytes == CORE_PAYLOAD.len() as u64
            && counters.downlink.read_bytes == (BANNER.len() + REPLY.len()) as u64
            && counters.downlink.committed_bytes == (BANNER.len() + REPLY.len()) as u64
            && counters.pipeline_bytes == 0
            && counters.pipeline_committed == 0
            && counters.uplink.first_write_failure.is_none()
            && counters.downlink.first_write_failure.is_none(),
        "Core body/prefix/typed write accounting differs",
    )?;
    require(
        report
            .timings
            .connect_reply
            .zip(report.timings.first_upload_submitted)
            .is_some_and(|(reply, submitted)| reply <= submitted),
        "Core application submission preceded real SOCKS success",
    )
}
fn verify_core(
    report: &CoreRunReport,
    records: &[CoreNativeH2SocksSessionRecord],
    facts: &CoreFacts,
) -> io::Result<()> {
    verify_core_owners(report, records)?;
    verify_record(&records[0], facts)
}
fn verify_core_owners(
    report: &CoreRunReport,
    records: &[CoreNativeH2SocksSessionRecord],
) -> io::Result<()> {
    require(
        report.is_clean() && records.len() == 1,
        "Core outcome/record population not clean",
    )?;
    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("Native Core report missing"))?;
    let s = native.snapshot;
    require(
        native.clean
            && native.resource_cleanup_clean
            && s.accepted == 1
            && s.reports_completed == 1
            && s.tasks_started == 1
            && s.tasks_finished == 1
            && s.tasks_joined == 1
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.frontend_tasks == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.records_dropped == 0
            && s.task_panics == 0
            && s.tasks_aborted == 0,
        "Core original resources/owners did not join",
    )?;
    require(s.driver.endpoints == 0, "Core driver retained an endpoint")?;
    require(
        endpoint_clean(
            native
                .endpoint
                .as_ref()
                .ok_or_else(|| fail("Core endpoint report missing"))?,
        ) && driver_clean(
            native
                .driver
                .as_ref()
                .ok_or_else(|| fail("Core driver report missing"))?,
        ),
        "Core Native endpoint/driver terminal failed",
    )?;
    require(
        native.endpoint_counters.sessions_started == 1
            && native.endpoint_counters.sessions_finished == 1
            && native.endpoint_counters.ack_stopped == 1,
        "Core original session/ACK owner population differs",
    )?;
    Ok(())
}

fn verify_peer_population(
    report: &CoreRunReport,
    server: &fixture::FixtureReport,
) -> io::Result<()> {
    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("Core native report missing"))?;
    let endpoint = native
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("Core endpoint report missing"))?;
    require(
        endpoint.sessions_aborted == 0
            && usize::try_from(endpoint.parent.reality_authenticated_connections)
                == Ok(server.observations)
            && endpoint.parent.reality_authenticated_connections == endpoint.parent.h2_connections,
        "Core physical Reality/H2/observation population differs",
    )
}
fn run_core_case(case: Case) -> io::Result<()> {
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
    let (mut target, finished) = Target::start_with_payload(listener, deadline, &CORE_PAYLOAD);
    let mut facts = CoreFacts::default();
    let context = CoreContext {
        address,
        target: target_address,
        deadline,
        qualification: &qualification,
        registry: &registry,
        control: &control,
    };
    let business = core_exchange(case, &context, finished, &mut facts);
    if business.is_err() {
        target.stop.cancel();
    }
    let target_result = target.join();
    let natural = business.is_ok()
        && target_result
            .as_ref()
            .is_ok_and(|(fact, result)| result.is_ok() && fact.eof && !fact.cancelled);
    let report = core.shutdown();
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    let packet = facts.script.as_ref().map(|script| script.snapshot());
    let qualified = qualification.snapshot();
    eprintln!(
        "R09_CORE_PACKET_RAW|case={case:?}|business={business:?}|facts={facts:?}|packet={packet:?}|target={target_result:?}|natural_before_shutdown={natural}|report={report:?}|records={records:?}|qualified={qualified:?}|server={server:?}"
    );
    business?;
    let (target_facts, target_outcome) = target_result?;
    target_outcome?;
    require(
        natural && target_facts.bytes == CORE_PAYLOAD && target_facts.local == Some(target_address),
        "Core target natural EOF/body/identity missing",
    )?;
    let report = report.map_err(fail)?;
    verify_core(&report, &records, &facts)?;
    let server = server?;
    super::verify_server(&server, case)?;
    verify_peer_population(&report, &server)?;
    packet_probe::verify(
        packet
            .as_ref()
            .ok_or_else(|| fail("Core real POST probe missing"))?,
    )?;
    require(
        resolver_calls.load(Ordering::Acquire) == 0
            && registry.all().len() == 1
            && qualified.registration_failures == 0
            && qualified.invalid_core_bindings == 0
            && qualified.duplicate_core_sessions == 0
            && qualified.duplicate_protocol_sessions == 0,
        "Core fixture isolation/registration violated",
    )?;
    drop(TcpListener::bind(target_address)?);
    drop(TcpListener::bind(address)?);
    Ok(())
}

#[test]
fn native_h2_core_packet_admitted_response_reset_retries_duplicate_once() -> io::Result<()> {
    run_core_case(Case::Duplicate)
}

#[test]
fn native_h2_core_packet_command64_preflight_unavailable_retries_fresh_once() -> io::Result<()> {
    run_core_case(Case::FreshPreflight)
}

#[path = "h2_packet_submission_core_conflict_tests.rs"]
mod conflict;

#[path = "h2_packet_submission_core_unknown_tests.rs"]
mod unknown;
