// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic zero-payload Core cancellation while a real VLESS response read waits.
use super::*;
use std::io::{Read, Write};
use std::net::TcpStream as StdStream;

#[test]
#[ignore = "real Sync Core/Reality/H2 with held target dial; approved zero-payload post-local-proof fixture release"]
fn sync_core_cancellation_during_actual_vless_response_read_preserves_caller_source()
-> io::Result<()> {
    let target_listener = StdListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let hold = Arc::new(fixture::TargetDialHold::default());
    let fixture = Fixture::start_held_target("packet-up", target_address, Arc::clone(&hold))?;
    let reservation = StdListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let original = fixture.core_config(socks, CoreAuth::NoAuth, false);
    let marker = "\"scStreamUpServerSecs\":20";
    require(
        original.matches(marker).count() == 1,
        "single common packet configuration expected",
    )?;
    let json = original.replace(
        marker,
        "\"scStreamUpServerSecs\":20,\"xmux\":{\"hMaxRequestTimes\":1000000}",
    );
    let run = H2AckQualification::new(1, 1, EVENTS)?;
    let dns = Arc::new(AtomicUsize::new(0));
    let prepared = CoreInstanceBuilder::new(
        weneed_config_adapter::parse_core_config_json(&json).map_err(fail)?,
        NoDns(Arc::clone(&dns)),
        FirstAddress,
        fixture::core_platform(false),
        fixture::core_policy()?,
    )
    .with_vless_client(fixture::core_security()?.with_h2_ack_qualification(run.clone()))
    .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
    .prepare()
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let deadline = Instant::now() + IO;
    let setup = setup_early_response(socks, target_address, &run, &hold, deadline);
    let invoked = setup.as_ref().ok().map(|_| {
        let at = Instant::now();
        control.request_shutdown();
        at
    });
    let report = core.shutdown().map_err(fail);
    let snapshot = run.snapshot();
    let proof = assert_early_local_proof(&setup, invoked, &report, &snapshot, &dns, &hold);
    let before_release = hold.snapshot();
    hold.release(proof.is_ok());
    let server = fixture.finish();
    let final_hold = hold.snapshot();
    eprintln!(
        "H2_EARLY_VLESS_CORE|setup={setup:?}|invoked={invoked:?}|local_proof={proof:?}|core={report:?}|qualification={snapshot:?}|before_release={before_release:?}|after_release={final_hold:?}|server={server:?}|application_payload_bytes=0|remote_policy=D-SOCKS-CANCEL-01|normal_or_phase_timing_credit=false"
    );
    let (mut socket, _, _, _) = setup?;
    proof?;
    let mut byte = [0; 1];
    require(
        socket.read(&mut byte)? == 0,
        "SOCKS peer did not reach EOF after early Core cancellation",
    )?;
    drop(socket);
    let server = server?;
    require(
        server.targets == 0
            && server.observations > 0
            && server.server.server().is_some_and(|physical| {
                physical.authenticated_started() == 1
                    && physical.handshake_failures() == 0
                    && physical.authenticated_failed() == 0
                    && physical.fallback_started() == 0
                    && physical.worker_panics() == 0
            }),
        "actual Reality or remote owner proof missing",
    )?;
    let (released, local_proof) = final_hold
        .released
        .ok_or_else(|| fail("remote hold release absent"))?;
    require(
        local_proof
            && released >= snapshot.core_finished_at.unwrap()
            && final_hold.finished.is_some_and(|at| at >= released)
            && !final_hold.timed_out
            && !final_hold.duplicate_entry,
        "remote dial hold did not finish after original local proof",
    )?;
    require(
        matches!(target_listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "held dial unexpectedly connected to target",
    )?;
    drop(target_listener);
    eprintln!(
        "H2_EARLY_VLESS_CORE_PASS|Core_sessions=1|actual_response_read_entered=true|ready=false|caller_cancelled=true|ACK_session_frontend_Core_joined=true|target_connections=0|remote_release_after_local_proof=true"
    );
    Ok(())
}

fn setup_early_response(
    socks: SocketAddr,
    target_address: SocketAddr,
    run: &H2AckQualification,
    hold: &fixture::TargetDialHold,
    deadline: Instant,
) -> io::Result<(StdStream, SocketAddr, Instant, Instant)> {
    let mut socket = StdStream::connect(socks)?;
    socket.set_read_timeout(Some(IO))?;
    socket.set_write_timeout(Some(IO))?;
    let peer = socket.local_addr()?;
    socket.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    socket.read_exact(&mut method)?;
    require(method == [5, 0], "early response fixture method failure")?;
    let SocketAddr::V4(target) = target_address else {
        return Err(fail("literal IPv4 required"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request)?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply)?;
    require(
        reply[..4] == [5, 0, 0, 1],
        "early response fixture missing full SOCKS success",
    )?;
    let session = run
        .find_session_by_socks_peer(peer)
        .ok_or_else(|| fail("original Core peer binding absent"))?;
    let read_entered = session.wait_test_vless_response_read_entered(deadline)?;
    let dial_entered = hold.wait_entered(deadline)?;
    let snapshot = session.snapshot();
    require(
        snapshot.ready_at.is_none() && snapshot.ack_started_at.is_some(),
        "expected actual pending VLESS read before Ready",
    )?;
    require(
        hold.snapshot().released.is_none() && Instant::now() < deadline,
        "held target was released or original IO expired",
    )?;
    Ok((socket, peer, read_entered, dial_entered))
}

fn assert_early_local_proof(
    setup: &io::Result<(StdStream, SocketAddr, Instant, Instant)>,
    invoked: Option<Instant>,
    report: &io::Result<Arc<crate::CoreRunReport>>,
    snapshot: &crate::H2AckQualificationSnapshot,
    dns: &AtomicUsize,
    hold: &fixture::TargetDialHold,
) -> io::Result<()> {
    let (_, peer, read_entered, dial_entered) = setup.as_ref().map_err(fail)?;
    let invoked = invoked.ok_or_else(|| fail("original Core cancellation not invoked"))?;
    let report = report.as_ref().map_err(fail)?;
    require(
        report.is_clean() && report.listeners().len() == 1 && report.vless_endpoints().len() == 1,
        "original Sync Core owner report incomplete",
    )?;
    let listener = report.listeners()[0].report();
    let counts = listener.report();
    let endpoint = report.vless_endpoints()[0].report();
    require(
        counts.accepted() == 1
            && counts.cancelled() == 1
            && counts.failed() == 0
            && counts.active() == 0
            && counts.pending() == 0
            && counts.panicked() == 0
            && !listener.shutdown_bound_exceeded()
            && endpoint.parent_workers_remaining() == 0
            && endpoint.worker_join_error().is_none(),
        "early VLESS cancellation lost original caller classification or owner",
    )?;
    require(
        snapshot.sessions.len() == 1
            && snapshot.ready_sessions == 0
            && snapshot.core_finished_at.is_some()
            && snapshot.registration_failures == 0
            && snapshot.invalid_core_bindings == 0,
        "unexpected early response qualification population",
    )?;
    let session = &snapshot.sessions[0];
    require(
        session.socks_peer == Some(*peer)
            && session.protocol_session_id.is_some()
            && session.ready_at.is_none()
            && session.ack_failures == 0
            && session.event_overflow == 0
            && session.invalid_transitions == 0
            && session.ack_join_panicked == Some(false),
        "early response source/lifecycle evidence invalid",
    )?;
    let exited = session
        .ack_exited_at
        .ok_or_else(|| fail("ACK exit missing"))?;
    let joined = session
        .ack_joined_at
        .ok_or_else(|| fail("ACK join missing"))?;
    let finished = session
        .session_finished_at
        .ok_or_else(|| fail("session finish missing"))?;
    let frontend = session
        .frontend_finished_at
        .ok_or_else(|| fail("frontend finish missing"))?;
    require(
        *read_entered <= invoked
            && *dial_entered <= invoked
            && invoked <= exited
            && exited <= joined
            && joined <= finished
            && finished <= frontend
            && frontend <= snapshot.core_finished_at.unwrap(),
        "original early read/cancel/owner ordering invalid",
    )?;
    require(
        dns.load(Ordering::Acquire) == 0 && hold.snapshot().released.is_none(),
        "unexpected DNS or premature remote fixture release",
    )?;
    Ok(())
}
