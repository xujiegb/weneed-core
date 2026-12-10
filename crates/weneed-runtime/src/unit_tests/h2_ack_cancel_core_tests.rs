// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! C1 zero-application Core cancellation controls; separate from normal periods.
use super::*;
use crate::{
    CoreControl, H2AckQualificationEventKind, H2AckQualificationSessionSnapshot,
    H2AckQualificationWait,
};
use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug)]
struct Coordinate {
    phase_ms: u64,
    pair: usize,
}

#[derive(Debug)]
struct CancelTrial {
    peer: SocketAddr,
    sequence: usize,
    subscribed: Instant,
    selected: Instant,
    wait: H2AckQualificationWait,
    target: Instant,
    invoked: Instant,
    returned: Instant,
    same_wait_before_call: bool,
    before: H2AckQualificationSessionSnapshot,
}

struct SelectedCancelWait {
    socket: TcpStream,
    peer: SocketAddr,
    session: crate::H2AckQualificationSession,
    subscribed: Instant,
    selected: Instant,
    wait: H2AckQualificationWait,
    target: Instant,
}

#[derive(Debug)]
struct RemoteRelease {
    local_proof: bool,
    issued: Instant,
}
#[derive(Debug)]
struct RemoteReport {
    peer: SocketAddr,
    application_bytes: usize,
    read_result: String,
    natural_terminal: bool,
    release: Option<RemoteRelease>,
    io_deadline_exceeded: bool,
    finished: Instant,
}

async fn remote_zero_payload(
    listener: Arc<TcpListener>,
    pair_deadline: Instant,
    mut release: oneshot::Receiver<RemoteRelease>,
) -> io::Result<RemoteReport> {
    enum End {
        Read(io::Result<usize>),
        Released(Result<RemoteRelease, oneshot::error::RecvError>),
        TimedOut,
    }
    let accepted_deadline = pair_deadline.min(Instant::now() + IO);
    let (mut socket, peer) = tokio::time::timeout_at(accepted_deadline.into(), listener.accept())
        .await
        .map_err(fail)??;
    drop(listener);
    let deadline = pair_deadline.min(Instant::now() + IO);
    let mut byte = [0_u8; 1];
    let ended = tokio::select! {
        biased;
        value = socket.read(&mut byte) => End::Read(value),
        value = &mut release => End::Released(value),
        () = tokio::time::sleep_until(deadline.into()) => End::TimedOut,
    };
    let (application_bytes, read_result, natural_terminal, released, exceeded) = match ended {
        End::Read(Ok(0)) => (0, "EOF".to_owned(), true, None, Instant::now() >= deadline),
        End::Read(Err(error)) => (
            0,
            format!("read_error:{:?}", error.kind()),
            true,
            None,
            Instant::now() >= deadline,
        ),
        End::Read(Ok(count)) => {
            // Unexpected application data fails the case. Preserve the original
            // remote socket until local-owner cleanup is observed by the caller.
            let permission = release.await.map_err(fail)?;
            (
                count,
                "unexpected_application_bytes".to_owned(),
                false,
                Some(permission),
                Instant::now() >= deadline,
            )
        }
        End::Released(permission) => (
            0,
            "fixture_remote_drop".to_owned(),
            false,
            Some(permission.map_err(fail)?),
            Instant::now() >= deadline,
        ),
        End::TimedOut => {
            // A failed observation budget never authorizes an early remote
            // abort. Keep ownership until the post-Core cleanup disposition.
            let permission = release.await.map_err(fail)?;
            (
                0,
                "original_target_IO_timeout".to_owned(),
                false,
                Some(permission),
                true,
            )
        }
    };
    drop(socket);
    Ok(RemoteReport {
        peer,
        application_bytes,
        read_result,
        natural_terminal,
        release: released,
        io_deadline_exceeded: exceeded,
        finished: Instant::now(),
    })
}

async fn select_cancel_wait(
    socks: SocketAddr,
    target: SocketAddr,
    run: &H2AckQualification,
    coordinate: Coordinate,
    deadline: Instant,
) -> io::Result<SelectedCancelWait> {
    let mut socket = TcpStream::connect(socks).await?;
    let peer = socket.local_addr()?;
    socket.set_nodelay(true)?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    require(method == [5, 0], "cancel fixture SOCKS method rejected")?;
    let SocketAddr::V4(target) = target else {
        return Err(fail("IPv4 required"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    require(
        reply[..4] == [5, 0, 0, 1],
        "cancel fixture SOCKS success missing",
    )?;
    let session = run
        .find_session_by_socks_peer(peer)
        .ok_or_else(|| fail("actual cancel SOCKS peer not bound"))?;
    let fixture_cancel = CancellationToken::new();
    session
        .wait_event_after(
            0,
            H2AckQualificationEventKind::AckOwnerStarted,
            deadline,
            &fixture_cancel,
        )
        .await?;
    let previous = session.latest_wait().map_or(0, |wait| wait.id);
    let subscribed = Instant::now();
    // wait_after subscribes to the existing event stream before observing a
    // later registration. A racing already-registered wait is detected below,
    // retained as the selected trial, and is never replaced by another wait.
    let wait = tokio::time::timeout_at(
        deadline.into(),
        session.wait_after(previous, &fixture_cancel),
    )
    .await
    .map_err(fail)??;
    let selected = Instant::now();
    let target = wait.registered + Duration::from_millis(coordinate.phase_ms);
    Ok(SelectedCancelWait {
        socket,
        peer,
        session,
        subscribed,
        selected,
        wait,
        target,
    })
}

fn invoke_selected_wait(
    selected_wait: SelectedCancelWait,
    control: &CoreControl,
    deadline: Instant,
) -> io::Result<(TcpStream, CancelTrial)> {
    let SelectedCancelWait {
        socket,
        peer,
        session,
        subscribed,
        selected,
        wait,
        target,
    } = selected_wait;
    require(
        target < deadline,
        "selected phase exceeds original fixture IO deadline",
    )?;
    // Reuse the established H1 qualification phase clock's single std sleep,
    // here on the existing fixture caller after block_on has returned. The
    // product Core/ACK runtime remains independent and no helper is added.
    if let Some(remaining) = target.checked_duration_since(Instant::now()) {
        std::thread::sleep(remaining);
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original cancellation fixture IO deadline expired before invocation",
        ));
    }
    let before = session.snapshot();
    let same_wait_before_call = session
        .latest_wait()
        .is_some_and(|active| active.id == wait.id);
    let invoked = Instant::now();
    control.request_shutdown();
    let returned = Instant::now();
    // The Core cancellation is real and occurs once. Delayed/expired trials
    // still shut down this original Core; validation may fail but never retries.
    Ok((
        socket,
        CancelTrial {
            peer,
            sequence: session.qualification_sequence(),
            subscribed,
            selected,
            wait,
            target,
            invoked,
            returned,
            same_wait_before_call,
            before,
        },
    ))
}

fn local_proof(
    report: &CoreRunReport,
    snapshot: &H2AckQualificationSnapshot,
    mode: CoreSocksExecutionMode,
) -> io::Result<()> {
    require(
        report.is_clean()
            && report.socks_execution_mode() == mode
            && snapshot.core_finished_at.is_some()
            && snapshot.sessions.len() == 1,
        "local Core completion proof missing",
    )?;
    let session = &snapshot.sessions[0];
    let expected_mode = if mode == CoreSocksExecutionMode::Sync {
        H2AckExecutionMode::Sync
    } else {
        H2AckExecutionMode::Native
    };
    require(
        snapshot
            .core
            .as_ref()
            .is_some_and(|core| core.mode == expected_mode),
        "cancel Core generation mode mismatch",
    )?;
    require(
        session.ack_started_at.is_some()
            && session.ack_exited_at.is_some()
            && session.ack_joined_at.is_some()
            && session.ack_join_panicked == Some(false)
            && session.session_finished_at.is_some()
            && session.frontend_finished_at.is_some()
            && session.ack_failures == 0,
        "original local ACK/session/frontend owners not proven ended",
    )?;
    if mode == CoreSocksExecutionMode::Sync {
        require(
            report.listeners().len() == 1 && report.vless_endpoints().len() == 1,
            "Sync cancellation owner report missing",
        )?;
        let listener = report.listeners()[0].report();
        let counts = listener.report();
        let endpoint = report.vless_endpoints()[0].report();
        require(
            !listener.shutdown_bound_exceeded()
                && counts.accepted() == 1
                && counts.pending() == 0
                && counts.active() == 0
                && counts.panicked() == 0
                && endpoint.parent_workers_remaining() == 0
                && endpoint.worker_join_error().is_none(),
            "Sync cancellation owners remain",
        )?;
    } else {
        let native = report
            .native_h2_socks()
            .ok_or_else(|| fail("Native cancellation owner report missing"))?;
        let s = native.snapshot;
        require(
            native.resource_cleanup_clean
                && native.clean
                && s.accepted == 1
                && s.reports_completed == 1
                && s.active == 0
                && s.handshakes == 0
                && s.sockets == 0
                && s.reserved_active == 0
                && s.reserved_handshakes == 0
                && s.tasks_started == 1
                && s.tasks_finished == 1
                && s.tasks_joined == 1
                && s.frontend_tasks == 0
                && s.session_future_bytes == 0
                && s.relay_socket_reads_pending == 0
                && s.relay_socket_writes_pending == 0
                && s.tasks_aborted == 0
                && s.task_panics == 0
                && s.driver.worker_threads == 0
                && s.driver.tasks == 0
                && s.driver.sessions == 0
                && s.driver.admissions == 0
                && s.driver.endpoints == 0
                && s.driver.timer_subscriptions == 0
                && !s.driver.timer_helper_alive,
            "Native cancellation resource population not zero",
        )?;
        require(
            native.endpoint.as_ref().is_some_and(|endpoint| {
                endpoint.parent.is_quiescent()
                    && endpoint.sessions_remaining == 0
                    && endpoint.admissions_remaining == 0
                    && endpoint.close_errors == 0
                    && !endpoint.shutdown_bound_exceeded
            }),
            "Native endpoint/parent ACK cleanup incomplete",
        )?;
    }
    Ok(())
}

fn validate_trial(
    trial: &CancelTrial,
    snapshot: &H2AckQualificationSnapshot,
    mode: CoreSocksExecutionMode,
) -> io::Result<()> {
    require(
        trial.wait.registered >= trial.subscribed
            && trial.same_wait_before_call
            && trial.invoked < trial.wait.planned,
        "selected real wait was stale/ended before actual cancellation; no replacement",
    )?;
    let session = &snapshot.sessions[0];
    require(
        session.sequence == trial.sequence
            && session.socks_peer == Some(trial.peer)
            && session.protocol_session_id.is_some()
            && session.core_session.is_some()
            && session.invalid_transitions == 0
            && session.event_overflow == 0
            && snapshot.registration_failures == 0
            && snapshot.invalid_core_bindings == 0
            && snapshot.duplicate_core_sessions == 0
            && snapshot.duplicate_protocol_sessions == 0,
        "cancel trial identity/observation invalid",
    )?;
    let exited = session
        .ack_exited_at
        .ok_or_else(|| fail("actual ACK Exited absent"))?;
    require(
        exited >= trial.invoked && trial.returned >= trial.invoked,
        "cancel/ACK time ordering invalid",
    )?;
    let remaining = trial.wait.planned.saturating_duration_since(trial.invoked);
    if mode == CoreSocksExecutionMode::NativeH2Experimental && remaining >= Duration::from_millis(8)
    {
        require(
            exited.duration_since(trial.invoked) <= Duration::from_millis(5)
                && exited < trial.wait.planned,
            "Native cancellation failed original remaining>=8ms / exit<=5ms and before-planned gate",
        )?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "bounded cancellation fixture passes original owner and coordinate explicitly"
)]
fn cancel_variant(
    fixture: &Fixture,
    runtime: &tokio::runtime::Runtime,
    target: Arc<TcpListener>,
    json: &str,
    reservation: StdListener,
    mode: CoreSocksExecutionMode,
    coordinate: Coordinate,
    pair_deadline: Instant,
    origin: Instant,
) -> io::Result<()> {
    let socks = reservation.local_addr()?;
    // One period is only bounded recorder capacity. No completed normal-period
    // population is a prerequisite or claimed cancellation qualification.
    let run = H2AckQualification::new(1, 1, EVENTS)?;
    let dns = Arc::new(AtomicUsize::new(0));
    let prepared = CoreInstanceBuilder::new(
        weneed_config_adapter::parse_core_config_json(json).map_err(fail)?,
        NoDns(dns.clone()),
        FirstAddress,
        fixture::core_platform(false),
        fixture::core_policy()?,
    )
    .with_vless_client(fixture::core_security()?.with_h2_ack_qualification(run.clone()))
    .with_socks_execution_mode(mode)
    .prepare()
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let deadline = pair_deadline.min(Instant::now() + IO);
    let (release, released) = oneshot::channel();
    let remote = runtime.spawn(remote_zero_payload(target, pair_deadline, released));
    let selected_wait = runtime.block_on(async {
        tokio::time::timeout_at(
            deadline.into(),
            select_cancel_wait(socks, fixture.target_address, &run, coordinate, deadline),
        )
        .await
        .map_err(fail)
        .and_then(std::convert::identity)
    });
    let invoked =
        selected_wait.and_then(|selected| invoke_selected_wait(selected, &control, deadline));
    // Outside runtime.enter/block_on. If setup failed, this is failure cleanup,
    // not a substitute phase event and never eligible as a successful trial.
    let report = core.shutdown().map_err(fail);
    let snapshot = run.snapshot();
    let proof = report
        .as_ref()
        .map_err(fail)
        .and_then(|report| local_proof(report, &snapshot, mode));
    let local_proof_finished = Instant::now();
    let records = control.drain_native_h2_socks_sessions();
    eprintln!(
        "H2_ACK_CANCEL_LOCAL|coordinate={coordinate:?}|mode={mode:?}|invoked={invoked:?}|proof={proof:?}|core={report:?}|snapshot={snapshot:?}|records={records:?}|intended_source=CoreControl.request_shutdown|phase_invoked={}|application_uplink=0",
        invoked.is_ok()
    );
    // On a proof failure the whole case is already FAIL. The false disposition
    // records emergency fixture cleanup and MUST NOT be counted as the approved
    // D-SOCKS-CANCEL-01 exception or used to turn missing local proof into clean.
    let remote_released = Instant::now();
    let _already_natural = release.send(RemoteRelease {
        local_proof: proof.is_ok(),
        issued: remote_released,
    });
    let remote_report = runtime
        .block_on(remote)
        .map_err(fail)
        .and_then(std::convert::identity);
    let remote_task_joined = Instant::now();
    eprintln!(
        "H2_ACK_CANCEL_REMOTE|coordinate={coordinate:?}|mode={mode:?}|released_ns={}|report={remote_report:?}|shared_server_join=pending",
        stamp(Some(remote_released), origin)
    );
    let (mut socket, trial) = invoked?;
    let read_end = runtime.block_on(async {
        tokio::time::timeout_at(deadline.into(), socket.read(&mut [0; 1])).await
    });
    drop(socket);
    let socks_peer_dropped = Instant::now();
    eprintln!(
        "H2_ACK_CANCEL_PEER_END|coordinate={coordinate:?}|mode={mode:?}|read={read_end:?}|socket_dropped=true"
    );
    proof?;
    let report = report?;
    let remote = remote_report?;
    assert_cancel_remote(&remote, &snapshot)?;
    require(
        matches!(read_end, Ok(Ok(0)))
            || matches!(&read_end, Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset),
        "unexpected SOCKS data/termination after cancel",
    )?;
    require(
        dns.load(Ordering::Acquire) == 0,
        "unexpected cancellation DNS",
    )?;
    assert_cancel_category(mode, &report, &records, &control)?;
    let remaining = trial.wait.planned.saturating_duration_since(trial.invoked);
    let ack_exit = snapshot.sessions[0].ack_exited_at;
    emit_trial(coordinate, mode, &trial, origin, remaining, ack_exit);
    emit_cancel_boundary(
        coordinate,
        mode,
        json,
        &trial,
        &snapshot,
        local_proof_finished,
        &remote,
        remote_task_joined,
        socks_peer_dropped,
        origin,
    );
    validate_trial(&trial, &snapshot, mode)
}

fn cancel_pair(coordinate: Coordinate) -> io::Result<()> {
    require(
        !cfg!(debug_assertions),
        "real cancellation timing requires release binary",
    )?;
    require(
        [0, 5, 10, 18].contains(&coordinate.phase_ms) && (1..=3).contains(&coordinate.pair),
        "unregistered C1 cancel coordinate",
    )?;
    let source = std::env::var("WENEED_H2_ACK_SOURCE_SHA256").map_err(fail)?;
    require(
        source.len() == 64 && source.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "source manifest SHA declaration missing",
    )?;
    let executable = std::env::current_exe()?;
    let exe_before = digest(&std::fs::read(&executable)?);
    let origin = Instant::now();
    let pair_deadline = origin + ROUND;
    let std_target = StdListener::bind("127.0.0.1:0")?;
    std_target.set_nonblocking(true)?;
    let address = std_target.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let target = {
        let _entered = runtime.enter();
        Arc::new(TcpListener::from_std(std_target)?)
    };
    let fixture = Fixture::start_external_target("packet-up", address)?;
    let reservation = StdListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let original = fixture.core_config(socks, CoreAuth::NoAuth, false);
    let json = cancellation_packet_config(&original)?;
    emit_pair_identity(coordinate, &executable, &exe_before, &source, &json);
    let order = cancellation_pair_order(coordinate);
    let first = cancel_variant(
        &fixture,
        &runtime,
        Arc::clone(&target),
        &json,
        reservation,
        order[0],
        coordinate,
        pair_deadline,
        origin,
    );
    let second = if first.is_ok() {
        StdListener::bind(socks).and_then(|reservation| {
            cancel_variant(
                &fixture,
                &runtime,
                Arc::clone(&target),
                &json,
                reservation,
                order[1],
                coordinate,
                pair_deadline,
                origin,
            )
        })
    } else {
        Err(fail(
            "second cancel variant not executed after original failure",
        ))
    };
    let listener_refs = Arc::strong_count(&target);
    drop(target);
    drop(runtime);
    let runtime_dropped = Instant::now();
    let remote_shutdown_started = Instant::now();
    let server = fixture.finish();
    let remote_shutdown_finished = Instant::now();
    let exe_after = digest(&std::fs::read(&executable)?);
    eprintln!(
        "H2_ACK_CANCEL_PAIR_TERMINAL|coordinate={coordinate:?}|first={first:?}|second={second:?}|server={server:?}|listener_refs={listener_refs}|server_shutdown_begin_ns={}|server_shutdown_end_ns={}|exe_after={exe_after}",
        stamp(Some(remote_shutdown_started), origin),
        stamp(Some(remote_shutdown_finished), origin)
    );
    first?;
    second?;
    require(
        listener_refs == 1 && exe_before == exe_after,
        "pair listener owner/EXE identity failed",
    )?;
    // Remote exception is not the normal/shared server clean predicate. Retain
    // raw abort/cancel/failure counts above; require actual shutdown result and
    // application population, without replacing remote outcomes by zero.
    let server = server?;
    emit_cancel_pair_owners(
        coordinate,
        &server,
        listener_refs,
        runtime_dropped,
        remote_shutdown_started,
        remote_shutdown_finished,
        &exe_after,
        origin,
    );
    assert_cancel_pair_server(&server)?;
    eprintln!(
        "H2_ACK_CANCEL_PAIR_PASS|phase_ms={}|pair={}|variants=2|sessions=2|application_payload=0|remote_exception_policy=D-SOCKS-CANCEL-01|remote_abort_cancel_counts=raw_above|shared_server_joined=true",
        coordinate.phase_ms, coordinate.pair
    );
    Ok(())
}

#[test]
#[ignore = "C1 real Core cancel phase 0/5/10/18ms, pair 1..3; explicit release runner required"]
fn real_h2_core_ack_cancel_registered_phase_pair() -> io::Result<()> {
    let phase_ms = std::env::var("WENEED_H2_ACK_CANCEL_PHASE_MS")
        .map_err(fail)?
        .parse::<u64>()
        .map_err(fail)?;
    let pair = std::env::var("WENEED_H2_ACK_PAIR")
        .map_err(fail)?
        .parse::<usize>()
        .map_err(fail)?;
    cancel_pair(Coordinate { phase_ms, pair })
}

#[allow(
    clippy::too_many_arguments,
    reason = "Record existing cancellation owner timestamps without replacing their sources"
)]
fn emit_cancel_boundary(
    coordinate: Coordinate,
    mode: CoreSocksExecutionMode,
    json: &str,
    trial: &CancelTrial,
    snapshot: &H2AckQualificationSnapshot,
    proof_at: Instant,
    remote: &RemoteReport,
    remote_joined: Instant,
    peer_dropped: Instant,
    origin: Instant,
) {
    let session = &snapshot.sessions[0];
    let core = snapshot.core.as_ref().unwrap();
    let remaining = trial.wait.planned.saturating_duration_since(trial.invoked);
    eprintln!(
        "H2_ACK_CANCEL_BOUNDARY_V1|phase_ms={}|pair={}|mode={mode:?}|peer={}|sequence={}|generation={}|core_source={:?}|protocol={}|config_sha256={}|wait_id={}|timer_id={:?}|subscribed_ns={}|registered_ns={}|selected_ns={}|planned_ns={}|target_ns={}|invoked_ns={}|returned_ns={}|phase_lateness_ns={}|actual_remaining_ns={}|native_fast_gate_applicable={}|same_wait_before_call={}|phase_invoked=true|local_proof=true|local_proof_finished_ns={}|ack_started_ns={}|ack_exit_ns={}|ack_join_ns={}|ack_join_panicked={}|session_finish_ns={}|frontend_finish_ns={}|core_finish_ns={}|ack_failures={}|event_overflow={}|invalid_transitions={}|registration_failures={}|invalid_core_bindings={}|duplicate_core_sessions={}|duplicate_protocol_sessions={}|application_uplink=0|application_downlink=0",
        coordinate.phase_ms,
        coordinate.pair,
        trial.peer,
        trial.sequence,
        core.generation,
        session.core_session,
        session.protocol_session_id.as_deref().unwrap_or("missing"),
        digest(json.as_bytes()),
        trial.wait.id,
        trial.wait.timer_registration_id,
        stamp(Some(trial.subscribed), origin),
        stamp(Some(trial.wait.registered), origin),
        stamp(Some(trial.selected), origin),
        stamp(Some(trial.wait.planned), origin),
        stamp(Some(trial.target), origin),
        stamp(Some(trial.invoked), origin),
        stamp(Some(trial.returned), origin),
        trial
            .invoked
            .saturating_duration_since(trial.target)
            .as_nanos(),
        remaining.as_nanos(),
        mode == CoreSocksExecutionMode::NativeH2Experimental
            && remaining >= Duration::from_millis(8),
        trial.same_wait_before_call,
        stamp(Some(proof_at), origin),
        stamp(session.ack_started_at, origin),
        stamp(session.ack_exited_at, origin),
        stamp(session.ack_joined_at, origin),
        session
            .ack_join_panicked
            .map_or("missing", |v| if v { "true" } else { "false" }),
        stamp(session.session_finished_at, origin),
        stamp(session.frontend_finished_at, origin),
        stamp(snapshot.core_finished_at, origin),
        session.ack_failures,
        session.event_overflow,
        session.invalid_transitions,
        snapshot.registration_failures,
        snapshot.invalid_core_bindings,
        snapshot.duplicate_core_sessions,
        snapshot.duplicate_protocol_sessions,
    );
    eprintln!(
        "H2_ACK_CANCEL_REMOTE_V1|phase_ms={}|pair={}|mode={mode:?}|target_peer={}|application_bytes={}|read_result={}|natural_terminal={}|release_ns={}|release_local_proof={}|io_deadline_exceeded={}|finished_ns={}|task_joined_ns={}|task_join_ok=true|socks_peer_end_ok=true|socks_peer_dropped_ns={}",
        coordinate.phase_ms,
        coordinate.pair,
        remote.peer,
        remote.application_bytes,
        remote.read_result,
        remote.natural_terminal,
        stamp(
            remote.release.as_ref().map(|release| release.issued),
            origin
        ),
        remote
            .release
            .as_ref()
            .map_or("none", |release| if release.local_proof {
                "true"
            } else {
                "false"
            }),
        remote.io_deadline_exceeded,
        stamp(Some(remote.finished), origin),
        stamp(Some(remote_joined), origin),
        stamp(Some(peer_dropped), origin),
    );
}

#[allow(
    clippy::too_many_arguments,
    reason = "Record original pair/helper ownership boundaries"
)]
fn emit_cancel_pair_owners(
    coordinate: Coordinate,
    server: &FixtureReport,
    listener_refs: usize,
    runtime_dropped: Instant,
    server_begin: Instant,
    server_end: Instant,
    exe_after: &str,
    origin: Instant,
) {
    eprintln!(
        "H2_ACK_CANCEL_PAIR_OWNER_V1|phase_ms={}|pair={}|listener_refs={listener_refs}|runtime_dropped_ns={}|server_shutdown_begin_ns={}|server_shutdown_end_ns={}|helpers_finished_ns={}|first_ok=true|second_ok=true|server_join_ok=true|exe_after={exe_after}",
        coordinate.phase_ms,
        coordinate.pair,
        stamp(Some(runtime_dropped), origin),
        stamp(Some(server_begin), origin),
        stamp(Some(server_end), origin),
        stamp(Some(server_end), origin),
    );
    if let (Some(physical), Some(endpoint)) = (server.server.server(), server.server.endpoint()) {
        let h2 = server.server.h2();
        eprintln!(
            "H2_ACK_CANCEL_REMOTE_COUNTS_V1|phase_ms={}|pair={}|handshake_failures={}|authenticated_failed={}|fallback_started={}|worker_panics={}|request_panics={}|application_panics={}|drain_timeouts={}|endpoint_shutdown_timed_out={}|applications_received={}|applications_started={}|parents_failed={}|parents_cancelled={}|route_failures={}|peer_cancelled_control_requests={}|requests_aborted={}|application_failures={}|application_cleanup_failures={}|applications_cancelled={}|applications_aborted_on_shutdown={}|accepted_requests={}|completed_requests={}",
            coordinate.phase_ms,
            coordinate.pair,
            physical.handshake_failures(),
            physical.authenticated_failed(),
            physical.fallback_started(),
            physical.worker_panics(),
            h2.request_panics(),
            endpoint.application_panics(),
            h2.drain_timeouts(),
            endpoint.shutdown_timed_out(),
            endpoint.applications_received(),
            endpoint.applications_started(),
            h2.parents_failed(),
            h2.parents_cancelled(),
            h2.route_failures(),
            h2.peer_cancelled_control_requests(),
            h2.requests_aborted(),
            endpoint.application_failures(),
            endpoint.application_cleanup_failures(),
            endpoint.applications_cancelled(),
            endpoint.applications_aborted_on_shutdown(),
            h2.accepted_requests(),
            h2.completed_requests(),
        );
    }
}

fn assert_cancel_remote(
    remote: &RemoteReport,
    snapshot: &crate::H2AckQualificationSnapshot,
) -> io::Result<()> {
    require(
        remote.application_bytes == 0
            && !remote.io_deadline_exceeded
            && remote.peer.ip().is_loopback()
            && (remote.natural_terminal || remote.release.is_some())
            && remote.release.as_ref().is_none_or(|release| {
                release.local_proof
                    && snapshot
                        .core_finished_at
                        .is_some_and(|finished| release.issued >= finished)
                    && remote.finished >= release.issued
            })
            && ["EOF", "read_error:ConnectionReset", "fixture_remote_drop"]
                .contains(&remote.read_result.as_str()),
        "remote zero-byte/IO/proof/source boundary failed",
    )?;
    Ok(())
}

fn assert_cancel_category(
    mode: CoreSocksExecutionMode,
    report: &crate::CoreRunReport,
    records: &[crate::CoreNativeH2SocksSessionRecord],
    control: &CoreControl,
) -> io::Result<()> {
    if mode == CoreSocksExecutionMode::NativeH2Experimental {
        let native = report.native_h2_socks().unwrap();
        require(
            native.snapshot.cancelled == 1
                && native.snapshot.session_errors == 0
                && records.len() == 1
                && records[0].report.counters.uplink.read_bytes == 0
                && records[0].report.counters.downlink.read_bytes == 0
                && records[0]
                    .report
                    .payload_progress
                    .is_none_or(|progress| progress.submitted() == 0 && progress.uncertain() == 0)
                && control
                    .native_h2_socks_memory_snapshot()
                    .is_some_and(|memory| memory.queue_len == 0),
            "Native zero-payload cancellation record mismatch",
        )?;
    } else {
        let counts = report.listeners()[0].report().report();
        require(
            counts.cancelled() == 1 && counts.failed() == 0,
            "Sync zero-payload cancellation category mismatch",
        )?;
    }
    Ok(())
}

fn emit_trial(
    coordinate: Coordinate,
    mode: CoreSocksExecutionMode,
    trial: &CancelTrial,
    origin: Instant,
    remaining: Duration,
    ack_exit: Option<Instant>,
) {
    eprintln!(
        "H2_ACK_CANCEL_TRIAL|phase_ms={}|pair={}|mode={mode:?}|peer={}|sequence={}|wait_id={}|subscribed_ns={}|registered_ns={}|selected_ns={}|planned_ns={}|target_ns={}|invoked_ns={}|returned_ns={}|phase_lateness_ns={}|actual_remaining_ns={}|ack_exit_ns={}|native_fast_gate_applicable={}|before={:?}",
        coordinate.phase_ms,
        coordinate.pair,
        trial.peer,
        trial.sequence,
        trial.wait.id,
        stamp(Some(trial.subscribed), origin),
        stamp(Some(trial.wait.registered), origin),
        stamp(Some(trial.selected), origin),
        stamp(Some(trial.wait.planned), origin),
        stamp(Some(trial.target), origin),
        stamp(Some(trial.invoked), origin),
        stamp(Some(trial.returned), origin),
        trial
            .invoked
            .saturating_duration_since(trial.target)
            .as_nanos(),
        remaining.as_nanos(),
        stamp(ack_exit, origin),
        mode == CoreSocksExecutionMode::NativeH2Experimental
            && remaining >= Duration::from_millis(8),
        trial.before
    );
}

fn cancellation_packet_config(original: &str) -> io::Result<String> {
    let marker = "\"scStreamUpServerSecs\":20";
    require(
        original.matches(marker).count() == 1,
        "one common packet config expected",
    )?;
    let json = original.replace(
        marker,
        "\"scStreamUpServerSecs\":20,\"xmux\":{\"hMaxRequestTimes\":1000000}",
    );
    Ok(json)
}

fn emit_pair_identity(
    coordinate: Coordinate,
    executable: &std::path::Path,
    exe_before: &str,
    source: &str,
    json: &str,
) {
    eprintln!(
        "H2_ACK_CANCEL_IDENTITY|coordinate={coordinate:?}|pid={}|exe={}|exe_sha256={exe_before}|source_manifest_sha256_declared={source}|config_sha256={}|fixture_scope=single_process_multiple_roles|application_payload=0",
        std::process::id(),
        executable.display(),
        digest(json.as_bytes())
    );
    eprintln!(
        "H2_ACK_CANCEL_IDENTITY_V1|phase_ms={}|pair={}|pid={}|exe={}|exe_sha256={exe_before}|source_manifest_sha256_declared={source}|config_sha256={}|application_payload=0|phase_clock=fixture_caller_std_sleep_outside_runtime",
        coordinate.phase_ms,
        coordinate.pair,
        std::process::id(),
        executable.display(),
        digest(json.as_bytes())
    );
}

fn cancellation_pair_order(coordinate: Coordinate) -> [CoreSocksExecutionMode; 2] {
    if coordinate.pair % 2 == 1 {
        [
            CoreSocksExecutionMode::Sync,
            CoreSocksExecutionMode::NativeH2Experimental,
        ]
    } else {
        [
            CoreSocksExecutionMode::NativeH2Experimental,
            CoreSocksExecutionMode::Sync,
        ]
    }
}

fn assert_cancel_pair_server(server: &fixture::FixtureReport) -> io::Result<()> {
    require(
        server.targets == 0
            && server
                .server
                .endpoint()
                .is_some_and(|endpoint| endpoint.applications_received() == 2),
        "real zero-payload remote application population missing",
    )?;
    require(
        server.server.server().is_some_and(|physical| {
            physical.handshake_failures() == 0
                && physical.authenticated_failed() == 0
                && physical.fallback_started() == 0
                && physical.worker_panics() == 0
        }),
        "unrelated Reality failure cannot use the zero-payload remote exception",
    )?;
    Ok(())
}
