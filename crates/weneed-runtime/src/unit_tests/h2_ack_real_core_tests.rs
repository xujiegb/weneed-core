// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/Reality/H2 normal ACK population. Explicit release-only fixtures.
use super::fixture::{self, CoreAuth, Fixture, FixtureReport, IO, POLL, fail, require};
use crate::{
    CoreInstanceBuilder, CoreRunReport, CoreSocksExecutionMode, H2AckCoreSessionSource,
    H2AckExecutionMode, H2AckQualification, H2AckQualificationSnapshot,
};
use weneed_reality_server_flight::CancellationToken;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const BYTES: usize = 4096;
const FIRST: usize = BYTES - 1;
const PERIODS: usize = 150;
const EVENTS: usize = 128;
// The existing fixture/bench round watchdog, not a product ACK/I/O deadline.
const ROUND: Duration = Duration::from_mins(3);

struct NoDns(Arc<AtomicUsize>);
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Err(ResolveError::failed(
            "ACK fixture only permits literal IPv4",
        ))
    }
}

fn digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut encoded = String::with_capacity(64);
    for &byte in digest.as_ref() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}
fn payload(ordinal: usize) -> [u8; BYTES] {
    let mut bytes = [0; BYTES];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from((ordinal * 31 + index) % 251).unwrap();
    }
    bytes[..8].copy_from_slice(&u64::try_from(ordinal).unwrap().to_be_bytes());
    bytes
}
fn stamp(at: Option<Instant>, origin: Instant) -> String {
    at.map_or_else(
        || "missing".into(),
        |at| at.saturating_duration_since(origin).as_nanos().to_string(),
    )
}

#[derive(Debug)]
struct TrafficRecord {
    ordinal: usize,
    peer: SocketAddr,
    sequence: Option<usize>,
    bytes: usize,
    sha256: String,
    eof: bool,
}

async fn target_exchange(mut socket: TcpStream, expected: usize) -> io::Result<TrafficRecord> {
    let peer = socket.peer_addr()?;
    let mut bytes = [0; BYTES];
    socket.read_exact(&mut bytes[..FIRST]).await?;
    let ordinal =
        usize::try_from(u64::from_be_bytes(bytes[..8].try_into().unwrap())).map_err(fail)?;
    require(
        ordinal < expected && bytes[..FIRST] == payload(ordinal)[..FIRST],
        "target initial payload/order mismatch",
    )?;
    socket.write_all(&bytes[..FIRST]).await?;
    // No upload FIN is required to produce either response segment.
    socket.read_exact(&mut bytes[FIRST..]).await?;
    require(bytes == payload(ordinal), "target final payload mismatch")?;
    socket.write_all(&bytes[FIRST..]).await?;
    socket.shutdown().await?;
    require(
        socket.read(&mut [0; 1]).await? == 0,
        "target duplicate/excess upload or absent TCP EOF",
    )?;
    Ok(TrafficRecord {
        ordinal,
        peer,
        sequence: None,
        bytes: BYTES,
        sha256: digest(&bytes),
        eof: true,
    })
}

async fn generator_exchange(
    ordinal: usize,
    socks: SocketAddr,
    target: SocketAddr,
    run: H2AckQualification,
    deadline: Instant,
    cancel: CancellationToken,
) -> io::Result<TrafficRecord> {
    let mut socket = TcpStream::connect(socks).await?;
    let peer = socket.local_addr()?;
    socket.set_nodelay(true)?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    require(method == [5, 0], "NoAuth rejected")?;
    let SocketAddr::V4(target) = target else {
        return Err(fail("literal IPv4 target required"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    require(reply[..4] == [5, 0, 0, 1], "SOCKS success reply mismatch")?;
    let data = payload(ordinal);
    socket.write_all(&data[..FIRST]).await?;
    let mut returned = [0; BYTES];
    socket.read_exact(&mut returned[..FIRST]).await?;
    require(
        returned[..FIRST] == data[..FIRST],
        "generator initial echo mismatch",
    )?;
    let session = run
        .find_session_by_socks_peer(peer)
        .ok_or_else(|| fail("actual SOCKS peer has no Core ACK identity"))?;
    // This wait belongs only to the actual socket. No wait for other sessions'
    // admission/readiness and no new timer/watcher task per logical session.
    session.wait_complete(deadline, &cancel).await?;
    require(
        session.snapshot().has_complete_periods(),
        "150 complete valid periods absent",
    )?;
    socket.write_all(&data[FIRST..]).await?;
    socket.read_exact(&mut returned[FIRST..]).await?;
    require(returned == data, "generator exact echo mismatch")?;
    require(
        socket.read(&mut [0; 1]).await? == 0,
        "generator excess data or missing EOF",
    )?;
    // Packet full-session close follows downstream EOF; no independent FIN.
    Ok(TrafficRecord {
        ordinal,
        peer,
        sequence: Some(session.qualification_sequence()),
        bytes: BYTES,
        sha256: digest(&returned),
        eof: true,
    })
}

async fn bounded<T>(
    future: impl std::future::Future<Output = io::Result<T>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(fail("fixture cancelled after original failure")),
        result = tokio::time::timeout_at(deadline.into(), future) => result.map_err(fail).and_then(std::convert::identity),
    }
}

async fn target_population(
    listener: Arc<TcpListener>,
    expected: usize,
    deadline: Instant,
    cancel: CancellationToken,
) -> (Vec<TrafficRecord>, Vec<String>) {
    let mut records = Vec::new();
    let mut errors = Vec::new();
    let mut tasks = JoinSet::new();
    for _ in 0..expected {
        let accepted = bounded(async { listener.accept().await }, deadline, &cancel).await;
        match accepted {
            Ok((socket, _)) => {
                let stop = cancel.clone();
                // One original IO budget from acceptance, including scheduling
                // delay; no refresh between the two echo segments or EOF.
                let local_deadline = deadline.min(Instant::now() + IO);
                tasks.spawn(async move {
                    bounded(target_exchange(socket, expected), local_deadline, &stop).await
                });
            }
            Err(error) => {
                errors.push(error.to_string());
                cancel.cancel();
                break;
            }
        }
    }
    drop(listener);
    while let Some(result) = tasks.join_next().await {
        match result.map_err(fail).and_then(std::convert::identity) {
            Ok(record) => records.push(record),
            Err(error) => {
                errors.push(error.to_string());
                cancel.cancel();
            }
        }
    }
    (records, errors)
}

fn traffic(
    runtime: &tokio::runtime::Runtime,
    listener: Arc<TcpListener>,
    concurrency: usize,
    socks: SocketAddr,
    target: SocketAddr,
    run: &H2AckQualification,
    deadline: Instant,
) -> io::Result<(Vec<TrafficRecord>, Vec<TrafficRecord>)> {
    runtime.block_on(async {
        let cancel = CancellationToken::new();
        let target_owner = tokio::spawn(target_population(listener, concurrency, deadline, cancel.clone()));
        let mut clients = JoinSet::new();
        // Independently admitted tasks: no all-ready barrier, including C1000.
        for ordinal in 0..concurrency {
            let run = run.clone();
            let stop = cancel.clone();
            clients.spawn(async move {
                // The complete exchange, including its own 150-period wait,
                // shares this original IO deadline without per-step renewal.
                let local_deadline = deadline.min(Instant::now() + IO);
                std::pin::pin!(bounded(generator_exchange(ordinal, socks, target, run, local_deadline, stop.clone()), local_deadline, &stop)).await
            });
        }
        let mut records = Vec::new();
        let mut errors = Vec::new();
        while let Some(result) = clients.join_next().await {
            match result.map_err(fail).and_then(std::convert::identity) {
                Ok(record) => records.push(record),
                Err(error) => { errors.push(error.to_string()); cancel.cancel(); }
            }
        }
        let targets = target_owner.await.map_err(fail)?;
        errors.extend(targets.1);
        eprintln!("H2_ACK_CORE_TRAFFIC|generator={records:?}|target={:?}|errors={errors:?}|all_async_tasks_joined=true|fixture_runtime=current_thread|fixture_runtime_workers=0", targets.0);
        require(errors.is_empty(), &format!("original traffic failures: {errors:?}"))?;
        require(records.len() == concurrency && targets.0.len() == concurrency, "traffic population incomplete")?;
        for population in [&records, &targets.0] {
            require(population.iter().map(|record| record.ordinal).collect::<BTreeSet<_>>() == (0..concurrency).collect(), "duplicate/missing traffic ordinal")?;
            require(population.iter().all(|record| record.bytes == BYTES && record.eof && record.sha256 == digest(&payload(record.ordinal))), "traffic bytes/hash/EOF invalid")?;
        }
        Ok((records, targets.0))
    })
}

fn wait_frontends(run: &H2AckQualification, expected: usize, deadline: Instant) -> io::Result<()> {
    let deadline = deadline.min(Instant::now() + IO);
    loop {
        let snapshot = run.snapshot();
        if snapshot.sessions.len() == expected
            && snapshot
                .sessions
                .iter()
                .all(|session| session.frontend_finished_at.is_some())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail("original frontend completion was not observed"));
        }
        std::thread::sleep(POLL);
    }
}

fn core_clean(
    report: &CoreRunReport,
    mode: CoreSocksExecutionMode,
    expected: usize,
) -> io::Result<()> {
    require(
        report.is_clean()
            && report.socks_execution_mode() == mode
            && report.dispatcher().established() == expected,
        "Core terminal status/dispatch population changed",
    )?;
    if mode == CoreSocksExecutionMode::Sync {
        require(
            report.listeners().len() == 1 && report.vless_endpoints().len() == 1,
            "Sync owner population missing",
        )?;
        let listener = report.listeners()[0].report();
        let counts = listener.report();
        require(
            !listener.shutdown_bound_exceeded()
                && counts.accepted() == expected
                && counts.completed() == expected
                && counts.failed() == 0
                && counts.panicked() == 0
                && counts.cancelled() == 0
                && counts.blocked() == 0
                && counts.active() == 0
                && counts.pending() == 0,
            "Sync original sessions did not finish cleanly",
        )?;
        let endpoint = report.vless_endpoints()[0].report();
        require(
            endpoint.sessions_aborted() == 0
                && endpoint.parent_workers_remaining() == 0
                && endpoint.worker_join_error().is_none(),
            "Sync original parent owners unjoined",
        )?;
    } else {
        let native = report
            .native_h2_socks()
            .ok_or_else(|| fail("Native owner report missing"))?;
        let state = native.snapshot;
        require(
            native.clean
                && native.resource_cleanup_clean
                && !native.shutdown_bound_exceeded
                && state.accepted == expected
                && state.reports_completed == expected
                && state.packet_closed == expected
                && state.session_errors == 0
                && state.cancelled == 0
                && state.records_dropped == 0
                && state.tasks_started == expected
                && state.tasks_finished == expected
                && state.tasks_joined == expected
                && state.active == 0
                && state.sockets == 0
                && state.handshakes == 0
                && state.frontend_tasks == 0,
            "Native original frontend completion/cleanup invalid",
        )?;
        let endpoint = native
            .endpoint
            .as_ref()
            .ok_or_else(|| fail("Native endpoint report missing"))?;
        require(
            endpoint.parent.is_quiescent()
                && endpoint.sessions_remaining == 0
                && endpoint.admissions_remaining == 0
                && endpoint.close_errors == 0
                && !endpoint.shutdown_bound_exceeded
                && state.driver.worker_threads == 0
                && state.driver.tasks == 0
                && state.driver.sessions == 0
                && state.driver.admissions == 0
                && state.driver.endpoints == 0
                && state.driver.timer_subscriptions == 0
                && !state.driver.timer_helper_alive,
            "Native endpoint/parent/ACK-helper owners unjoined",
        )?;
    }
    Ok(())
}

fn verify_observation_population(
    snapshot: &H2AckQualificationSnapshot,
    expected: usize,
    mode: CoreSocksExecutionMode,
) -> io::Result<()> {
    require(
        snapshot.expected_sessions == expected
            && snapshot.periods_per_session == PERIODS
            && snapshot.sessions.len() == expected
            && snapshot.ready_sessions == expected
            && snapshot.complete_sessions == expected
            && snapshot.registration_failures == 0
            && snapshot.invalid_core_bindings == 0
            && snapshot.duplicate_core_sessions == 0
            && snapshot.duplicate_protocol_sessions == 0
            && snapshot.core_finished_at.is_some(),
        "ACK/Core bound population invalid",
    )?;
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
        "ACK Core generation execution-mode mismatch",
    )?;
    Ok(())
}

fn observations(
    snapshot: &H2AckQualificationSnapshot,
    expected: usize,
    mode: CoreSocksExecutionMode,
    records: &[TrafficRecord],
    origin: Instant,
    pair: usize,
) -> io::Result<()> {
    verify_observation_population(snapshot, expected, mode)?;
    eprintln!(
        "H2_ACK_CORE_CORE|pair={pair}|mode={mode:?}|concurrency={expected}|generation={}|core_finished_ns={}|sessions={}|registration_failures={}|invalid_core_bindings={}|duplicate_core_sessions={}|duplicate_protocol_sessions={}",
        snapshot.core.as_ref().unwrap().generation,
        stamp(snapshot.core_finished_at, origin),
        snapshot.sessions.len(),
        snapshot.registration_failures,
        snapshot.invalid_core_bindings,
        snapshot.duplicate_core_sessions,
        snapshot.duplicate_protocol_sessions,
    );
    for session in &snapshot.sessions {
        let matching: Vec<_> = records
            .iter()
            .filter(|record| {
                Some(record.peer) == session.socks_peer && record.sequence == Some(session.sequence)
            })
            .collect();
        require(
            matching.len() == 1
                && session.has_complete_periods()
                && session.ack_failures == 0
                && session.ack_join_panicked == Some(false)
                && session.ack_started_at.is_some()
                && session.ack_exited_at.is_some()
                && session.ack_joined_at.is_some()
                && session.session_finished_at.is_some()
                && session.frontend_finished_at.is_some(),
            "actual peer/150 periods/ACK exit+join/session terminal incomplete",
        )?;
        let terminal_order = [
            session.ready_at,
            session.window_started,
            session.window_finished,
            session.ack_exited_at,
            session.ack_joined_at,
            session.session_finished_at,
            session.frontend_finished_at,
            snapshot.core_finished_at,
        ];
        require(
            terminal_order.iter().all(Option::is_some)
                && terminal_order.windows(2).all(|pair| pair[0] <= pair[1]),
            "actual ready/window/ACK/session/frontend/Core completion order changed",
        )?;
        require(
            matches!(
                (mode, session.core_session),
                (
                    CoreSocksExecutionMode::Sync,
                    Some(H2AckCoreSessionSource::SyncListenerAdmission { .. })
                ) | (
                    CoreSocksExecutionMode::NativeH2Experimental,
                    Some(H2AckCoreSessionSource::NativeCore { .. })
                )
            ),
            "wrong original Core source identity",
        )?;
        eprintln!(
            "H2_ACK_CORE_SESSION|pair={pair}|mode={mode:?}|concurrency={expected}|ordinal={}|sequence={}|peer={}|core_source={:?}|protocol={}|ready_ns={}|window_start_ns={}|window_finish_ns={}|ack_exit_ns={}|ack_join_ns={}|session_finish_ns={}|frontend_finish_ns={}|failures={}|extra_periods={}|event_overflow={}|invalid_transitions={}",
            matching[0].ordinal,
            session.sequence,
            matching[0].peer,
            session.core_session,
            session.protocol_session_id.as_deref().unwrap_or("missing"),
            stamp(session.ready_at, origin),
            stamp(session.window_started, origin),
            stamp(session.window_finished, origin),
            stamp(session.ack_exited_at, origin),
            stamp(session.ack_joined_at, origin),
            stamp(session.session_finished_at, origin),
            stamp(session.frontend_finished_at, origin),
            session.ack_failures,
            session.extra_periods,
            session.event_overflow,
            session.invalid_transitions
        );
        for (index, period) in session.periods.iter().enumerate() {
            eprintln!(
                "H2_ACK_CORE_PERIOD|pair={pair}|mode={mode:?}|concurrency={expected}|sequence={}|index={index}|wait_id={}|timer_id={:?}|registered_ns={}|planned_ns={}|started_ns={}|finished_ns={}",
                session.sequence,
                period.wait.id,
                period.wait.timer_registration_id,
                stamp(Some(period.wait.registered), origin),
                stamp(Some(period.wait.planned), origin),
                stamp(Some(period.check_started), origin),
                stamp(period.check_finished, origin)
            );
        }
        for event in &session.events {
            eprintln!(
                "H2_ACK_CORE_EVENT|pair={pair}|mode={mode:?}|sequence={}|event={event:?}",
                session.sequence
            );
        }
    }
    Ok(())
}

fn server_clean(server: &FixtureReport, expected: usize) -> io::Result<()> {
    require(
        server.targets == 0,
        "external target unexpectedly spawned old std-thread fixture",
    )?;
    require(
        server.observations > 0
            && server.server.server().is_some_and(|physical| {
                physical.handshake_failures() == 0
                    && physical.authenticated_failed() == 0
                    && physical.fallback_started() == 0
                    && physical.worker_panics() == 0
            }),
        "real Reality/observation peer did not finish cleanly",
    )?;
    let h2 = server.server.h2();
    require(
        h2.parents_failed() == 0
            && h2.legacy_failures() == 0
            && h2.application_dispatch_failures() == 0
            && h2.requests_aborted() == 0
            && h2.drain_timeouts() == 0
            && h2.completed_requests() == h2.accepted_requests(),
        "original H2 parent/request owners did not finish cleanly",
    )?;
    let endpoint = server
        .server
        .endpoint()
        .ok_or_else(|| fail("server endpoint report absent"))?;
    require(
        endpoint.applications_started() == expected
            && endpoint.applications_received() == expected
            && endpoint.applications_end_of_stream() + endpoint.applications_cancelled()
                == expected
            && endpoint.application_panics() == 0
            && endpoint.application_failures() == 0
            && endpoint.application_cleanup_failures() == 0
            && endpoint.applications_aborted_on_shutdown() == 0
            && !endpoint.shutdown_timed_out()
            && server.server.h2().route_failures() == 0
            && server.server.h2().request_panics() == 0,
        "original real server applications/requests did not join cleanly",
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "immutable fixture identity and owner handles stay explicit at the one variant boundary"
)]
fn variant(
    fixture: &Fixture,
    json: &str,
    reservation: StdListener,
    runtime: &tokio::runtime::Runtime,
    target_listener: Arc<TcpListener>,
    concurrency: usize,
    mode: CoreSocksExecutionMode,
    pair: usize,
    origin: Instant,
    deadline: Instant,
) -> io::Result<()> {
    let socks = reservation.local_addr()?;
    let run = H2AckQualification::new(concurrency, PERIODS, EVENTS)?;
    let network = fixture::core_platform(false);
    let dns = Arc::new(AtomicUsize::new(0));
    let config = weneed_config_adapter::parse_core_config_json(json).map_err(fail)?;
    let prepared = CoreInstanceBuilder::new(
        config,
        NoDns(dns.clone()),
        FirstAddress,
        network.clone(),
        fixture::core_policy()?,
    )
    .with_vless_client(fixture::core_security()?.with_h2_ack_qualification(run.clone()))
    .with_socks_execution_mode(mode)
    .prepare()
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let data = traffic(
        runtime,
        target_listener,
        concurrency,
        socks,
        fixture.target_address,
        &run,
        deadline,
    );
    let settled = if data.is_ok() {
        wait_frontends(&run, concurrency, deadline)
    } else {
        Ok(())
    };
    let report = core.shutdown().map_err(fail);
    let native_records = control.drain_native_h2_socks_sessions();
    let snapshot = run.snapshot();
    eprintln!(
        "H2_ACK_CORE_TERMINAL|pair={pair}|mode={mode:?}|concurrency={concurrency}|config_sha256={}|settled={settled:?}|report={report:?}|native_records={native_records:?}|snapshot={snapshot:?}",
        digest(json.as_bytes())
    );
    let data = data?;
    settled?;
    let report = report?;
    core_clean(&report, mode, concurrency)?;
    observations(&snapshot, concurrency, mode, &data.0, origin, pair)?;
    require(
        dns.load(Ordering::Acquire) == 0 && network.report().failures() == 0,
        "unexpected DNS/platform error",
    )?;
    if mode == CoreSocksExecutionMode::NativeH2Experimental {
        require(
            native_records.len() == concurrency
                && native_records.iter().all(|record| {
                    record.report.payload_progress.is_some_and(|progress| {
                        progress.submitted() == BYTES && progress.uncertain() == 0
                    }) && record.report.counters.uplink.committed_bytes == BYTES as u64
                        && record.report.counters.downlink.committed_bytes == BYTES as u64
                        && record.report.close_error.is_none()
                }),
            "Native exact data/uncertain/close record failure",
        )?;
        require(
            control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|memory| memory.queue_len == 0),
            "Native report queue did not drain",
        )?;
    }
    eprintln!(
        "H2_ACK_CORE_VARIANT_CLIENT_TARGET_DONE|pair={pair}|mode={mode:?}|concurrency={concurrency}|sessions={concurrency}|periods={}|bytes_per_direction=4096|shared_server_terminal=pending",
        concurrency * PERIODS
    );
    Ok(())
}

pub(super) fn normal_pair(concurrency: usize, pair: usize) -> io::Result<()> {
    require(
        !cfg!(debug_assertions),
        "ACK timing fixture requires release lib-test binary",
    )?;
    require(
        [1, 100, 1000].contains(&concurrency) && (1..=3).contains(&pair),
        "unregistered normal matrix coordinate",
    )?;
    let source = std::env::var("WENEED_H2_ACK_SOURCE_SHA256").map_err(fail)?;
    require(
        source.len() == 64 && source.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "runner must supply its source manifest SHA256",
    )?;
    let executable = std::env::current_exe()?;
    let exe_before = digest(&std::fs::read(&executable)?);
    let origin = Instant::now();
    let target = StdListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let target_address = target.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let target = {
        // Register the original listener exactly once with this pair's reactor.
        // Drop the enter guard before any Core prepare/start/shutdown operation.
        let _entered = runtime.enter();
        Arc::new(TcpListener::from_std(target)?)
    };
    let fixture = Fixture::start_external_target("packet-up", target_address)?;
    let reservation = StdListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let original = fixture.core_config(socks, CoreAuth::NoAuth, false);
    let json = normal_packet_config(&original)?;
    eprintln!(
        "H2_ACK_CORE_IDENTITY|pair={pair}|concurrency={concurrency}|pid={}|exe={}|exe_sha256={exe_before}|source_manifest_sha256_declared={source}|config_sha256={}|fixture_runtime=current_thread|timing_claim=ack_qualification_only",
        std::process::id(),
        executable.display(),
        digest(json.as_bytes())
    );
    let order = normal_pair_order(pair);
    // Shared target listener/server are pair owners. Each variant's accepted
    // target sockets/tasks finish before the next Core. The one registered
    // listener and the same current-thread runtime remain alive across S/N.
    let deadline = origin + ROUND;
    let first = variant(
        &fixture,
        &json,
        reservation,
        &runtime,
        Arc::clone(&target),
        concurrency,
        order[0],
        pair,
        origin,
        deadline,
    );
    let second = if first.is_ok() {
        StdListener::bind(socks).and_then(|reservation| {
            variant(
                &fixture,
                &json,
                reservation,
                &runtime,
                Arc::clone(&target),
                concurrency,
                order[1],
                pair,
                origin,
                deadline,
            )
        })
    } else {
        Err(fail("second variant not executed after first failure"))
    };
    let target_references = Arc::strong_count(&target);
    drop(target);
    drop(runtime);
    // The shared server/observation peer shutdown below belongs to this pair,
    // never to either variant's client or target-session completion timestamps.
    let server = fixture.finish();
    let exe_after = digest(&std::fs::read(&executable)?);
    eprintln!(
        "H2_ACK_CORE_PAIR_TERMINAL|pair={pair}|concurrency={concurrency}|first={first:?}|second={second:?}|server={server:?}|target_references_before_drop={target_references}|pair_runtime_dropped=true|exe_after={exe_after}"
    );
    first?;
    second?;
    require(
        target_references == 1,
        "pair target listener still retained by an unfinished task",
    )?;
    require(
        exe_before == exe_after,
        "lib-test executable changed during pair",
    )?;
    server_clean(&server?, concurrency * 2)?;
    eprintln!(
        "H2_ACK_CORE_PAIR_PASS|pair={pair}|concurrency={concurrency}|variants=2|sessions={}|periods={}|shared_server_joined=true|shared_target_listener_dropped=true",
        concurrency * 2,
        concurrency * 2 * PERIODS
    );
    Ok(())
}

#[test]
#[ignore = "real release Core S/N C1, each 150 actual ACK periods; explicit local run"]
fn real_h2_core_ack_normal_smoke_sync_native_150_periods() -> io::Result<()> {
    normal_pair(1, 1)
}

#[test]
#[ignore = "registered future C1/C100/C1000 pair 1..3; explicit release runner parameters required"]
fn real_h2_core_ack_normal_registered_pair_150_periods() -> io::Result<()> {
    let concurrency = std::env::var("WENEED_H2_ACK_CONCURRENCY")
        .map_err(fail)?
        .parse::<usize>()
        .map_err(fail)?;
    let pair = std::env::var("WENEED_H2_ACK_PAIR")
        .map_err(fail)?
        .parse::<usize>()
        .map_err(fail)?;
    normal_pair(concurrency, pair)
}

#[path = "h2_ack_cancel_core_tests.rs"]
mod cancellation;

#[path = "h2_early_vless_cancel38_tests.rs"]
mod early_response;

#[path = "h2_ack_shared_core_tests.rs"]
mod shared;

fn normal_packet_config(original: &str) -> io::Result<String> {
    let marker = "\"scStreamUpServerSecs\":20";
    require(
        original.matches(marker).count() == 1,
        "one client XHTTP config expected",
    )?;
    let json = original.replace(
        marker,
        "\"scStreamUpServerSecs\":20,\"xmux\":{\"hMaxRequestTimes\":1000000}",
    );
    Ok(json)
}

fn normal_pair_order(pair: usize) -> [CoreSocksExecutionMode; 2] {
    if pair % 2 == 1 {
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
