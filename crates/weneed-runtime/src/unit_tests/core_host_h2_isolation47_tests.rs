// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/SOCKS peer-abort isolation and existing endpoint ending contracts.
//! Eight finite cases; fixed fixture runtime, no per-session thread or watcher.
use super::*;
use crate::core_h2_reply_test_gate::{CoreH2ReplyTestGate, ReplyGateSnapshot};
use crate::{SocksRelayDirection, SocksRelayOperation};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncListener, TcpStream as AsyncStream};
use tokio::sync::{Barrier, Notify, oneshot};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    Isolation,
    Reverse,
    Simultaneous,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TargetMode {
    Normal,
    PeerAbort,
    Reverse,
    Simultaneous,
}
#[derive(Clone, Debug, Default)]
struct TargetRecord {
    id: usize,
    listener: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    accepted: Option<Instant>,
    input: Vec<u8>,
    output: Vec<u8>,
    initial_confirmed: Option<Instant>,
    release_seen: Option<Instant>,
    shutdown_invoked: Option<Instant>,
    shutdown_returned: Option<Instant>,
    eof: Option<Instant>,
    finished: Option<Instant>,
    error: Option<String>,
}
struct Targets {
    records: Mutex<Vec<TargetRecord>>,
    changed: Notify,
}
impl Targets {
    fn new(count: usize) -> Self {
        Self {
            records: Mutex::new(
                (1..=count)
                    .map(|id| TargetRecord {
                        id,
                        ..Default::default()
                    })
                    .collect(),
            ),
            changed: Notify::new(),
        }
    }
    fn update(&self, id: usize, change: impl FnOnce(&mut TargetRecord)) {
        change(&mut self.records.lock().unwrap()[id - 1]);
        self.changed.notify_waiters();
    }
    fn snapshot(&self) -> Vec<TargetRecord> {
        self.records.lock().unwrap().clone()
    }
    async fn completed(&self, id: usize, deadline: Instant) -> io::Result<()> {
        bounded(deadline, async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let record = self.snapshot().remove(id - 1);
                if record.finished.is_some() {
                    return require(
                        record.error.is_none(),
                        &format!("target failed: {record:?}"),
                    );
                }
                changed.await;
            }
        })
        .await
    }
}
async fn bounded<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .map_err(|_| fail("original fixture operation deadline exhausted"))?
}
fn bytes(id: usize, tail: bool) -> Vec<u8> {
    vec![u8::try_from(id).unwrap() + if tail { 64 } else { 0 }; 64]
}
async fn read_exact_bytes(socket: &mut AsyncStream, expected: &[u8]) -> io::Result<()> {
    let mut actual = vec![0; expected.len()];
    socket.read_exact(&mut actual).await?;
    require(actual == expected, "target/generator exact bytes changed")
}
async fn read_eof(socket: &mut AsyncStream) -> io::Result<()> {
    let mut byte = [0];
    require(
        socket.read(&mut byte).await? == 0,
        "extra bytes or second SOCKS reply",
    )
}
#[derive(Clone, Copy)]
struct TargetContext {
    id: usize,
    mode: &'static str,
    behavior: TargetMode,
    pair_deadline: Instant,
}
async fn target(
    listener: AsyncListener,
    context: TargetContext,
    gate: Arc<CoreH2ReplyTestGate>,
    log: Arc<Targets>,
    release: oneshot::Receiver<()>,
    simultaneous: Arc<Barrier>,
) -> io::Result<()> {
    let TargetContext {
        id,
        mode,
        behavior,
        pair_deadline,
    } = context;
    // One fixed deadline from this fixture operation start, including accept.
    let deadline = pair_deadline.min(Instant::now() + IO);
    let result = bounded(deadline, async {
        let address = listener.local_addr()?;
        let (mut socket, peer) = listener.accept().await?;
        let accepted = Instant::now();
        log.update(id, |r| {
            r.listener = Some(address);
            r.peer = Some(peer);
            r.accepted = Some(accepted);
        });
        gate.target_accepted(address, peer, accepted);
        let initial = bytes(id, false);
        read_exact_bytes(&mut socket, &initial).await?;
        log.update(id, |r| r.input.extend_from_slice(&initial));
        socket.write_all(&initial).await?;
        log.update(id, |r| {
            r.output.extend_from_slice(&initial);
            r.initial_confirmed = Some(Instant::now());
        });
        match behavior {
            TargetMode::Normal => {
                let tail = bytes(id, true);
                read_exact_bytes(&mut socket, &tail).await?;
                log.update(id, |r| r.input.extend_from_slice(&tail));
                if mode != "packet-up" {
                    read_eof(&mut socket).await?;
                    log.update(id, |r| r.eof = Some(Instant::now()));
                }
                socket.write_all(&tail).await?;
                log.update(id, |r| r.output.extend_from_slice(&tail));
            }
            TargetMode::PeerAbort => {
                // No fixture release or abort: the original client/protocol close
                // must naturally terminate this established target connection.
                read_eof(&mut socket).await?;
                log.update(id, |r| r.eof = Some(Instant::now()));
            }
            TargetMode::Reverse => {
                release.await.map_err(fail)?;
                log.update(id, |r| r.release_seen = Some(Instant::now()));
            }
            TargetMode::Simultaneous => {
                simultaneous.wait().await;
                log.update(id, |r| r.release_seen = Some(Instant::now()));
            }
        }
        if behavior != TargetMode::PeerAbort {
            log.update(id, |r| r.shutdown_invoked = Some(Instant::now()));
            socket.shutdown().await?;
            log.update(id, |r| r.shutdown_returned = Some(Instant::now()));
        }
        if behavior == TargetMode::Reverse
            || behavior == TargetMode::Simultaneous
            || (behavior == TargetMode::Normal && mode == "packet-up")
        {
            read_eof(&mut socket).await?;
            log.update(id, |r| r.eof = Some(Instant::now()));
        }
        drop(socket);
        drop(listener);
        Ok(())
    })
    .await;
    log.update(id, |r| {
        r.finished = Some(Instant::now());
        r.error = result.as_ref().err().map(ToString::to_string);
    });
    result
}
async fn connect(
    socks: SocketAddr,
    target: SocketAddr,
    id: usize,
) -> io::Result<(AsyncStream, SocketAddr)> {
    let mut socket = AsyncStream::connect(socks).await?;
    let peer = socket.local_addr()?;
    socket.write_all(&[5, 1, 0]).await?;
    read_exact_bytes(&mut socket, &[5, 0]).await?;
    socket.write_all(&connect_request(target, 1)).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    require(reply[..4] == [5, 0, 0, 1], "SOCKS success reply absent")?;
    socket.write_all(&bytes(id, false)).await?;
    read_exact_bytes(&mut socket, &bytes(id, false)).await?;
    Ok((socket, peer))
}
async fn finish_normal(mut socket: AsyncStream, id: usize, mode: &str) -> io::Result<()> {
    socket.write_all(&bytes(id, true)).await?;
    if mode != "packet-up" {
        socket.shutdown().await?;
    }
    read_exact_bytes(&mut socket, &bytes(id, true)).await?;
    read_eof(&mut socket).await?;
    drop(socket);
    Ok(())
}
async fn wait_counts(
    control: &crate::CoreControl,
    completed: usize,
    active: usize,
    deadline: Instant,
) -> io::Result<()> {
    bounded(deadline, async {
        loop {
            let s = control
                .native_h2_socks_snapshot()
                .ok_or_else(|| fail("missing Core observer"))?;
            if s.reports_completed == completed
                && s.tasks_finished == completed
                && s.tasks_joined == completed
                && s.active == active
                && s.sockets == active
                && s.frontend_tasks == active
            {
                return Ok(());
            }
            require(
                s.owner_alive && s.listener_alive,
                "Core owner stopped while observing original sessions",
            )?;
            tokio::time::sleep(POLL).await;
        }
    })
    .await
}
#[derive(Debug)]
struct Traffic {
    peers: Vec<SocketAddr>,
    before_abort: Option<Vec<ReplyGateSnapshot>>,
    abort_invoked: Option<Instant>,
    b_ended: Option<Instant>,
    simultaneous_release: Option<Instant>,
    client_shutdown: Option<(Instant, Instant)>,
    client_eof: Option<Instant>,
    local_deadline: Instant,
}
#[derive(Clone, Copy)]
struct TrafficContext {
    case: Case,
    mode: &'static str,
    socks: SocketAddr,
    pair_deadline: Instant,
}
async fn traffic(
    context: TrafficContext,
    addresses: &[SocketAddr],
    gates: &Arc<CoreH2ReplyTestGate>,
    control: &crate::CoreControl,
    log: &Targets,
    mut releases: Vec<Option<oneshot::Sender<()>>>,
    barrier: Arc<Barrier>,
) -> io::Result<Traffic> {
    let TrafficContext {
        case,
        mode,
        socks,
        pair_deadline,
    } = context;
    let deadline = pair_deadline.min(Instant::now() + IO);
    bounded(deadline, async {
        let (mut a, ap) = connect(socks, addresses[0], 1).await?;
        gates
            .for_session(1)
            .unwrap()
            .wait_test_uplink_idle(mode == "packet-up")
            .await?;
        let mut result = Traffic {
            peers: vec![ap],
            before_abort: None,
            abort_invoked: None,
            b_ended: None,
            simultaneous_release: None,
            client_shutdown: None,
            client_eof: None,
            local_deadline: deadline,
        };
        match case {
            Case::Isolation => {
                let (b, bp) = connect(socks, addresses[1], 2).await?;
                gates
                    .for_session(2)
                    .unwrap()
                    .wait_test_uplink_idle(mode == "packet-up")
                    .await?;
                result.peers.push(bp);
                let before = control
                    .native_h2_socks_snapshot()
                    .ok_or_else(|| fail("missing live owner"))?;
                require(
                    before.active == 2 && before.reports_completed == 0,
                    "A/B were not concurrently alive",
                )?;
                result.before_abort = Some(same_parent(gates, 2)?);
                // Convert once, retain one owner, SO_LINGER=0 on the actual
                // connected SOCKS socket. No task abort or Core cancellation.
                let b = b.into_std()?;
                socket2::SockRef::from(&b).set_linger(Some(Duration::ZERO))?;
                result.abort_invoked = Some(Instant::now());
                drop(b);
                wait_counts(control, 1, 1, deadline).await?;
                log.completed(2, deadline).await?;
                result.b_ended = Some(Instant::now());
                let state = control.native_h2_socks_snapshot().unwrap();
                require(
                    state.cancelled == 0 && state.session_errors == 1,
                    "peer RST was relabelled as caller cancellation",
                )?;
                let (c, cp) = connect(socks, addresses[2], 3).await?;
                gates
                    .for_session(3)
                    .unwrap()
                    .wait_test_uplink_idle(mode == "packet-up")
                    .await?;
                result.peers.push(cp);
                same_parent(gates, 3)?;
                finish_normal(c, 3, mode).await?;
                log.completed(3, deadline).await?;
                finish_normal(a, 1, mode).await?;
                log.completed(1, deadline).await?;
                wait_counts(control, 3, 0, deadline).await?;
            }
            Case::Reverse => {
                releases[0]
                    .take()
                    .unwrap()
                    .send(())
                    .map_err(|()| fail("target release owner gone"))?;
                // The real legacy server closes the whole logical application
                // on target/downlink-first EOF. Do not demand later upload data.
                read_eof(&mut a).await?;
                result.client_eof = Some(Instant::now());
                log.completed(1, deadline).await?;
                let invoked = Instant::now();
                a.shutdown().await?;
                result.client_shutdown = Some((invoked, Instant::now()));
                drop(a);
                wait_counts(control, 1, 0, deadline).await?;
            }
            Case::Simultaneous => {
                result.simultaneous_release = Some(Instant::now());
                // Both fixture actors are installed before this shared release.
                // Actual syscall timestamps, not exact simultaneity, are claimed.
                barrier.wait().await;
                let invoked = Instant::now();
                a.shutdown().await?;
                result.client_shutdown = Some((invoked, Instant::now()));
                read_eof(&mut a).await?;
                result.client_eof = Some(Instant::now());
                drop(a);
                log.completed(1, deadline).await?;
                wait_counts(control, 1, 0, deadline).await?;
            }
        }
        Ok(result)
    })
    .await
}
fn same_parent(
    gates: &Arc<CoreH2ReplyTestGate>,
    count: usize,
) -> io::Result<Vec<ReplyGateSnapshot>> {
    let snapshots = (1..=count)
        .map(|id| gates.for_session(id).unwrap().snapshot())
        .collect::<Vec<_>>();
    require(
        snapshots.iter().all(|s| {
            s.ready_at.is_some()
                && !s.invalid
                && s.target.is_some()
                && s.headers.len() == s.expected_responses
        }),
        "original per-session headers/target proof incomplete",
    )?;
    let parents = snapshots
        .iter()
        .flat_map(|s| s.headers.iter().map(|h| h.parent_identity))
        .collect::<std::collections::BTreeSet<_>>();
    let streams = snapshots
        .iter()
        .flat_map(|s| s.headers.iter().map(|h| (h.parent_identity, h.stream_id)))
        .collect::<std::collections::BTreeSet<_>>();
    require(
        parents.len() == 1
            && !parents.contains(&0)
            && streams.len() == snapshots.iter().map(|s| s.headers.len()).sum::<usize>(),
        "SOCKS sessions did not use distinct real streams on one original physical parent",
    )?;
    Ok(snapshots)
}
fn records_check(
    records: &[CoreNativeH2SocksSessionRecord],
    traffic: &Traffic,
    mode: &str,
    case: Case,
) -> io::Result<()> {
    require(
        records.len() == traffic.peers.len(),
        "lost Core session record",
    )?;
    let protocol_ids = records
        .iter()
        .filter_map(|r| r.report.protocol_session_id.as_ref())
        .collect::<std::collections::BTreeSet<_>>();
    assert_record_protocols(records, &protocol_ids, mode)?;
    for (index, peer) in traffic.peers.iter().enumerate() {
        let id = index + 1;
        let r = records
            .iter()
            .find(|r| r.id == id && r.peer_addr == *peer)
            .ok_or_else(|| fail("record lost original peer/id"))?;
        let p = &r.report;
        let aborted = case == Case::Isolation && id == 2;
        let size = if case == Case::Isolation && !aborted {
            128
        } else {
            64
        };
        require(
            p.connect_reply == Some(SocksReplyCode::Succeeded)
                && p.counters.connect_reply_bytes == 10
                && p.close_error.is_none()
                && p.timings.cancellation_observed.is_none(),
            "reply/Close/caller cancellation category changed",
        )?;
        require(
            p.counters.uplink.read_bytes == size
                && p.counters.uplink.committed_bytes == size
                && p.counters.downlink.read_bytes == size
                && p.counters.downlink.committed_bytes == size,
            "committed/observed application prefix changed",
        )?;
        require(
            p.counters.pipeline_committed == p.counters.pipeline_bytes,
            "pipeline accounting changed",
        )?;
        if aborted {
            require(
                matches!(
                    p.result,
                    Err(AsyncSocksSessionError::Session(
                        SocksSessionError::RelayIo {
                            direction: SocksRelayDirection::Uplink,
                            operation: SocksRelayOperation::Read,
                            kind: io::ErrorKind::ConnectionReset
                        }
                    ))
                ),
                "actual SOCKS abort was not original Uplink Read ConnectionReset; preserve this sample",
            )?;
            require(
                r.admitted_at
                    + p.timings
                        .close_finished
                        .ok_or_else(|| fail("B close timestamp missing"))?
                    >= traffic.abort_invoked.unwrap(),
                "B finished before real abort",
            )?;
        } else if mode == "packet-up" {
            require(
                matches!(
                    p.result,
                    Ok(AsyncH2SocksSessionTermination::PacketClosed { .. })
                ) && p.upload_end.is_none(),
                "packet full-session close changed",
            )?;
        } else {
            // Strict candidate expectation. If the existing server's whole-session
            // EOF yields a typed remote error here, retain FAIL and its original
            // source; do not turn arbitrary IO or cancel into normal success.
            require(
                p.result == Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed)
                    && p.upload_end.is_some(),
                "stream ending did not complete both original local directions",
            )?;
        }
        if mode == "packet-up" {
            require(
                p.payload_progress.is_some_and(|v| {
                    usize::try_from(size) == Ok(v.submitted()) && v.uncertain() == 0
                }) && p.exact_ack_observed.is_some(),
                "packet exact confirmed prefix/uncertainty changed",
            )?;
        } else {
            require(
                p.payload_progress.is_none()
                    && p.exact_ack_observed.is_none()
                    && p.timings.first_upload_exact_acked.is_none(),
                "stream Packet fields must remain N/A",
            )?;
        }
    }
    Ok(())
}
fn server_check(
    server: &FixtureReport,
    count: usize,
    aborted: Option<(&ReplyGateSnapshot, Instant)>,
) -> io::Result<()> {
    let h = server.server.h2();
    require(
        server.server.server().is_some_and(|p| {
            p.handshake_failures() == 0
                && p.authenticated_failed() == 0
                && p.fallback_started() == 0
                && p.worker_panics() == 0
        }),
        "Reality original owner failed",
    )?;
    let app = server
        .server
        .endpoint()
        .ok_or_else(|| fail("server endpoint missing"))?;
    require(
        server.targets == 0
            && server.observations > 0
            && h.parents_completed() == 1
            && h.parents_failed() == 0
            && h.route_failures() == 0
            && h.request_panics() == 0
            && h.requests_aborted() == 0
            && h.application_dispatch_failures() == 0
            && h.drain_timeouts() == 0
            && h.accepted_requests() == h.completed_requests(),
        "original server physical/request owners incomplete",
    )?;
    require(
        app.applications_received() == count
            && app.application_panics() == 0
            && app.application_cleanup_failures() == 0
            && app.applications_aborted_on_shutdown() == 0
            && !app.shutdown_timed_out(),
        "server application owners incomplete",
    )?;
    let requests = h.test_reset_requests();
    let failed = requests
        .iter()
        .filter(|r| r.legacy_failed == Some(true))
        .collect::<Vec<_>>();
    eprintln!(
        "H2_CORE47_SERVER_SOURCE|requests={requests:?}|app_sources={:?}",
        app.test_peer_reset_errors()
    );
    require(
        !h.test_reset_overflow() && requests.iter().all(|r| !r.invalid),
        "invalid reset observation",
    )?;
    if let Some((gate, abort)) = aborted {
        for r in &failed {
            let proof = r
                .selected_failure
                .as_ref()
                .ok_or_else(|| fail("selected legacy failure has no exact source"))?;
            let path = match r.identity.method.as_str() {
                "POST" => "streaming_upload",
                "GET" => "streaming_request",
                _ => return Err(fail("unrecognized failed request method")),
            };
            require(
                proof.event.peer_cancel()
                    && proof.event.at >= abort
                    && proof.event.request == r.identity
                    && r.events.contains(&proof.event)
                    && gate
                        .headers
                        .iter()
                        .any(|h| h.stream_id == r.identity.stream_id && h.response_path == path),
                "server failure is not on aborted B's original request",
            )?;
        }
        require(
            h.legacy_failures() == failed.len(),
            "unreconciled legacy failures",
        )?;
        for source in app.test_peer_reset_errors() {
            require(
                source.proof.event.at >= abort
                    && failed.iter().any(|r| {
                        r.identity == source.proof.event.request
                            && r.events.contains(&source.proof.event)
                    }),
                "application failure lacks B-bound exact reset",
            )?;
        }
        // B has already completed real VLESS and application traffic. The
        // establishment AppClosed exception from reply-prefix tests is inapplicable.
        require(
            app.application_failures() == app.test_peer_reset_errors().len()
                && app.test_establishment_response_closed() == 0,
            "unproven post-business application failure",
        )?;
    } else {
        require(
            h.legacy_failures() == 0 && app.application_failures() == 0,
            "normal end cannot use fault exception",
        )?;
    }
    Ok(())
}
fn run(mode: &'static str, case: Case) -> io::Result<()> {
    let count = if case == Case::Isolation { 3 } else { 1 };
    let expected = if mode == "stream-up" { 2 } else { 1 };
    let gates = CoreH2ReplyTestGate::for_population(count, expected);
    let (listeners, addresses) = bind_target_listeners(count)?;
    let fixture = Fixture::start_external_targets(mode, &addresses)?;
    let reserved = reservation()?;
    let address = reserved.local_addr()?;
    let json = fixture.core_config(address, CoreAuth::NoAuth, false);
    let calls = Arc::new(AtomicUsize::new(0));
    let network = fixture::core_platform(false);
    let prepared = prepare_isolation_core(&json, &network, &calls, &gates)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Each original listening socket is registered once on this one fixture
    // reactor. Core prepare/start/shutdown remain outside runtime.enter().
    let listeners = {
        let _entered = runtime.enter();
        listeners
            .into_iter()
            .map(AsyncListener::from_std)
            .collect::<io::Result<Vec<_>>>()?
    };
    drop(reserved);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let pair_deadline = Instant::now() + Duration::from_mins(3);
    let log = Arc::new(Targets::new(count));
    let barrier = Arc::new(Barrier::new(2));
    let TargetTasks { tasks, releases } = start_target_tasks(
        listeners,
        &runtime,
        TargetBatch {
            case,
            mode,
            pair_deadline,
        },
        &gates,
        &log,
        &barrier,
    );
    let outcome = runtime.block_on(traffic(
        TrafficContext {
            case,
            mode,
            socks: address,
            pair_deadline,
        },
        &addresses,
        &gates,
        &control,
        &log,
        releases,
        barrier,
    ));
    // Every target task has the original IO bound, including failures. Await
    // every original handle before Core shutdown; no detach/remote abort path.
    let target_results = runtime.block_on(join_target_tasks(tasks));
    let target_records = log.snapshot();
    let core_shutdown = Instant::now();
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    drop(runtime);
    let gate_snapshots = (1..=count)
        .map(|id| gates.for_session(id).unwrap().snapshot())
        .collect::<Vec<_>>();
    eprintln!(
        "H2_CORE47_RAW|mode={mode}|case={case:?}|traffic={outcome:?}|targets={target_records:?}|target_joins={target_results:?}|Core_shutdown={core_shutdown:?}|Core={report:?}|records={records:?}|gates={gate_snapshots:?}|server={server:?}|remote_exception=false"
    );
    let outcome = outcome?;
    for result in target_results {
        result?;
    }
    let report = report?;
    owners(&report, count)?;
    records_check(&records, &outcome, mode, case)?;
    same_parent(&gates, count)?;
    assert_isolation_population(&report, case, &calls, &network, &control)?;
    assert_target_end(
        &target_records,
        &records,
        &outcome,
        mode,
        case,
        core_shutdown,
    )?;
    let server = server?;
    assert_isolation_server(&server, count, case, &gate_snapshots, &outcome)?;
    drop(TcpListener::bind(address)?);
    for target in addresses {
        drop(TcpListener::bind(target)?);
    }
    eprintln!(
        "H2_CORE47_PASS|mode={mode}|case={case:?}|sessions={count}|physical=1|target_tasks_joined={count}|Core_joined=true|server_joined=true|fixture_runtime_dropped_after_task_joins=true"
    );
    Ok(())
}
#[test]
#[ignore = "three modes, real same-parent SOCKS peer RST isolation; source-bound execution"]
fn native_h2_core_same_physical_socks_peer_abort_preserves_siblings() -> io::Result<()> {
    for mode in MODES {
        run(mode, Case::Isolation)?;
    }
    Ok(())
}
#[test]
#[ignore = "two streaming modes; existing server downlink-first whole-session ending, no new half-close contract"]
fn native_h2_core_target_downlink_first_preserves_existing_server_full_close() -> io::Result<()> {
    for mode in ["stream-one", "stream-up"] {
        run(mode, Case::Reverse)?;
    }
    Ok(())
}
#[test]
#[ignore = "three modes, gated concurrent endpoint ending after exact acknowledged prefixes"]
fn native_h2_core_simultaneous_peer_end_preserves_mode_and_owner_contracts() -> io::Result<()> {
    for mode in MODES {
        run(mode, Case::Simultaneous)?;
    }
    Ok(())
}

#[path = "core_host_h2_admission50_tests.rs"]
mod admission50;

#[path = "core_host_h2_complete_response63_tests.rs"]
mod complete_response63;

#[path = "core_host_h2_window69_tests.rs"]
mod window69;

#[path = "core_host_h2_remote54_tests.rs"]
mod remote54;

fn assert_record_protocols(
    records: &[CoreNativeH2SocksSessionRecord],
    protocol_ids: &std::collections::BTreeSet<&String>,
    mode: &str,
) -> io::Result<()> {
    require(
        records
            .iter()
            .all(|r| !r.report.protocol_session_id_omitted)
            && protocol_ids.len()
                == if mode == "stream-one" {
                    0
                } else {
                    records.len()
                },
        "mode-specific protocol identities lost or conflated",
    )?;
    Ok(())
}

fn assert_isolation_population(
    report: &CoreRunReport,
    case: Case,
    calls: &AtomicUsize,
    network: &crate::PlatformNetwork,
    control: &crate::CoreControl,
) -> io::Result<()> {
    let n = report.native_h2_socks().unwrap();
    require(
        n.endpoint.as_ref().is_some_and(|e| {
            e.parent.h2_connections == 1 && e.parent.reality_authenticated_connections == 1
        }) && n.snapshot.cancelled == 0
            && n.snapshot.session_errors == usize::from(case == Case::Isolation),
        "physical connections or original termination population changed",
    )?;
    require(
        calls.load(Ordering::Acquire) == 0
            && network.report().failures() == 0
            && control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|m| m.queue_len == 0),
        "DNS/platform/Q2 owner mismatch",
    )?;
    Ok(())
}

fn assert_target_end(
    target_records: &[TargetRecord],
    records: &[CoreNativeH2SocksSessionRecord],
    outcome: &Traffic,
    mode: &str,
    case: Case,
    core_shutdown: Instant,
) -> io::Result<()> {
    for t in target_records {
        let extended = case == Case::Isolation && t.id != 2;
        let mut expected = bytes(t.id, false);
        if extended {
            expected.extend(bytes(t.id, true));
        }
        require(
            t.input == expected
                && t.output == expected
                && t.eof.is_some()
                && t.error.is_none()
                && t.finished
                    .is_some_and(|at| at <= core_shutdown && at <= outcome.local_deadline),
            "target bytes/EOF did not naturally complete before Core shutdown/original deadline",
        )?;
    }
    if case == Case::Isolation {
        let before = outcome
            .before_abort
            .as_ref()
            .ok_or_else(|| fail("pre-abort source snapshot missing"))?;
        require(
            before.len() == 2
                && before.iter().all(|s| {
                    s.uplink_read_pending
                        && s.first_uplink_committed.is_some()
                        && (mode != "packet-up" || s.first_exact_ack.is_some())
                }),
            "abort began without original idle upload/ACK proof",
        )?;
        let a = records.iter().find(|r| r.id == 1).unwrap();
        let c = records.iter().find(|r| r.id == 3).unwrap();
        require(
            c.admitted_at >= outcome.b_ended.unwrap()
                && a.admitted_at
                    + a.report
                        .timings
                        .close_finished
                        .ok_or_else(|| fail("A close missing"))?
                    >= outcome.b_ended.unwrap(),
            "A/C did not span B's completed local/target termination",
        )?;
    }
    if case == Case::Reverse {
        let t = &target_records[0];
        require(
            t.shutdown_returned.unwrap() <= t.eof.unwrap()
                && t.eof.unwrap() <= outcome.client_shutdown.unwrap().0,
            "reverse target EOF was manufactured by later client/Core close",
        )?;
    }
    if case == Case::Simultaneous {
        let release = outcome.simultaneous_release.unwrap();
        require(
            target_records[0].shutdown_invoked.unwrap() >= release
                && outcome.client_shutdown.unwrap().0 >= release,
            "simultaneous actors ran before common release",
        )?;
    }
    Ok(())
}

fn bind_target_listeners(count: usize) -> io::Result<(Vec<TcpListener>, Vec<SocketAddr>)> {
    let mut listeners = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..count {
        let listener = reservation()?;
        listener.set_nonblocking(true)?;
        addresses.push(listener.local_addr()?);
        listeners.push(listener);
    }
    Ok((listeners, addresses))
}

fn prepare_isolation_core(
    json: &str,
    network: &crate::PlatformNetwork,
    calls: &Arc<AtomicUsize>,
    gates: &Arc<CoreH2ReplyTestGate>,
) -> io::Result<crate::PreparedCorePlan> {
    let prepared = fixture::prepare_core(
        parse_core_config_json(json).map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        Arc::clone(calls),
    )
    .map_err(fail)?
    .with_native_h2_reply_test_gate(Arc::clone(gates));
    Ok(prepared)
}

#[derive(Clone, Copy)]
struct TargetBatch {
    case: Case,
    mode: &'static str,
    pair_deadline: Instant,
}
struct TargetTasks {
    tasks: Vec<tokio::task::JoinHandle<io::Result<()>>>,
    releases: Vec<Option<oneshot::Sender<()>>>,
}
async fn join_target_tasks(
    tasks: Vec<tokio::task::JoinHandle<io::Result<()>>>,
) -> Vec<io::Result<()>> {
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.await.map_err(fail).and_then(|r| r));
    }
    results
}
fn start_target_tasks(
    listeners: Vec<AsyncListener>,
    runtime: &tokio::runtime::Runtime,
    context: TargetBatch,
    gates: &Arc<CoreH2ReplyTestGate>,
    log: &Arc<Targets>,
    barrier: &Arc<Barrier>,
) -> TargetTasks {
    let TargetBatch {
        case,
        mode,
        pair_deadline,
    } = context;
    let mut tasks = Vec::new();
    let mut releases = Vec::new();
    for (index, listener) in listeners.into_iter().enumerate() {
        let id = index + 1;
        let behavior = match case {
            Case::Isolation if id == 2 => TargetMode::PeerAbort,
            Case::Isolation => TargetMode::Normal,
            Case::Reverse => TargetMode::Reverse,
            Case::Simultaneous => TargetMode::Simultaneous,
        };
        let (tx, rx) = oneshot::channel();
        releases.push(Some(tx));
        tasks.push(runtime.spawn(target(
            listener,
            TargetContext {
                id,
                mode,
                behavior,
                pair_deadline,
            },
            gates.for_session(id).unwrap(),
            Arc::clone(log),
            rx,
            Arc::clone(barrier),
        )));
    }

    TargetTasks { tasks, releases }
}

fn assert_isolation_server(
    server: &FixtureReport,
    count: usize,
    case: Case,
    gate_snapshots: &[ReplyGateSnapshot],
    outcome: &Traffic,
) -> io::Result<()> {
    server_check(
        server,
        count,
        if case == Case::Isolation {
            Some((&gate_snapshots[1], outcome.abort_invoked.unwrap()))
        } else {
            None
        },
    )
}
