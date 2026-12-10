// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A separate, deliberately cancelled product cohort. Never a throughput sample.
//! Every repeat owns a fresh native driver, endpoint, default bridge and target.
//! Frozen topology and budgets: ack-product-design01/global-active-cancel-plan.md.
//! Correction after global-active01: retire the explicit server application
//! owners while their runtime runs, before starting transport drain. The original
//! timeout, application-error and target-non-EOF evidence remains unchanged.

use super::*;

#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_native_shared_tests.rs"]
mod shared;
use crate::xhttp_h1_ack_qualification::{
    H1AckQualification, H1AckQualificationEventKind, H1AckQualificationSession,
    H1AckQualificationSessionSnapshot, H1AckQualificationWait,
};
use crate::xhttp_reliable_downlink_server::ReliableDownlinkServerTermination;
use crate::xhttp_vless_application::bridge_observation::{
    BridgeEvent, BridgeEventKind, BridgeProbe, BridgeResult, BridgeSnapshot, EVENT_LIMIT,
};
use std::num::NonZeroUsize;
use tokio::task::JoinSet;

const GLOBAL_START: Duration = Duration::from_secs(30);
const GLOBAL_DRAIN: Duration = Duration::from_secs(10);
const GLOBAL_LIFETIME: Duration = Duration::from_mins(1);
const GLOBAL_BANNER: &[u8; 8] = b"H1READY!";
const GLOBAL_DRIVER_CAPACITY: usize = 2048;

fn global_outbound(server: SocketAddr, count: usize) -> weneed_config_adapter::OutboundHandlerPlan {
    let parents = count.div_ceil(3).max(2);
    parse_outbound_handler_json(&format!(
        r#"{{"protocol":"vless","tag":"global-active-cancel","settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"host":"www.microsoft.com","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}},"xPaddingBytes":100,"uplinkDataPlacement":"body","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20,"xmux":{{"maxConcurrency":3,"maxConnections":{parents},"cMaxReuseTimes":0,"hMaxRequestTimes":100000,"hMaxReusableSecs":600}}}}}}}}"#,
        server.ip(), server.port(),
    )).expect("fixed global-cancel outbound")
}

fn global_client_policy() -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::new(
            None,
            GLOBAL_START,
            GLOBAL_START,
            GLOBAL_LIFETIME,
            GLOBAL_DRAIN,
            GLOBAL_DRAIN,
            H1CodecLimits::default(),
        )
        .unwrap(),
        GLOBAL_START,
        Duration::from_millis(1),
    )
    .unwrap()
}

fn global_server_policy(count: usize) -> H1ServerPolicy {
    H1ServerPolicy::new(
        count * 3 + 64,
        256,
        H1ServerTimeouts::new(
            GLOBAL_START,
            GLOBAL_START,
            GLOBAL_LIFETIME,
            GLOBAL_DRAIN,
            Duration::from_secs(2),
            GLOBAL_DRAIN,
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

#[derive(Default)]
struct GlobalThreads {
    live: AtomicUsize,
    peak: AtomicUsize,
    started: AtomicUsize,
    finished: AtomicUsize,
}

impl GlobalThreads {
    fn start(&self) {
        let live = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(live, Ordering::SeqCst);
        self.started.fetch_add(1, Ordering::SeqCst);
    }

    fn finish(&self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
        self.finished.fetch_add(1, Ordering::SeqCst);
    }

    fn snapshot(&self) -> [usize; 4] {
        [
            self.live.load(Ordering::SeqCst),
            self.peak.load(Ordering::SeqCst),
            self.started.load(Ordering::SeqCst),
            self.finished.load(Ordering::SeqCst),
        ]
    }
}

struct GlobalLive<'a>(&'a GlobalThreads);

impl<'a> GlobalLive<'a> {
    fn new(gauge: &'a GlobalThreads) -> Self {
        gauge.start();
        Self(gauge)
    }
}

impl Drop for GlobalLive<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

struct GlobalDialer {
    address: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for GlobalDialer {
    type Connection = TcpStream;

    fn dial(&self, destination: &weneed_routing_core::Destination) -> Result<TcpStream, DialError> {
        if destination.network() != Network::Tcp
            || destination.port() != self.address.port()
            || destination.host() != &Host::Ip(self.address.ip())
        {
            return Err(DialError::new("global target identity changed"));
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let socket = TcpStream::connect_timeout(&self.address, GLOBAL_START)
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_read_timeout(Some(GLOBAL_START))
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_write_timeout(Some(GLOBAL_START))
            .map_err(|error| DialError::new(error.to_string()))?;
        Ok(socket)
    }
}

#[derive(Debug, Default)]
struct GlobalApplicationReport {
    started: usize,
    finished: usize,
    completed_before_server_stop: usize,
    eof: usize,
    cancelled: usize,
    close_controls: usize,
    close_started: usize,
    close_finished: usize,
    close_ok: usize,
    strict_close_ok: usize,
    actors_closed: usize,
    actors_recovery_expired: usize,
    close_peak_elapsed: Duration,
    sessions_before_transport_shutdown: usize,
    failures: Vec<String>,
    shutdown: Option<Result<XhttpH1PacketEndpointReport, String>>,
    shutdown_elapsed: Duration,
    drain_elapsed: Duration,
    runtime_join_elapsed: Duration,
    drain_overrun: bool,
}

struct GlobalApplicationClose {
    session_id: String,
    compatible: Result<(), String>,
    strict: Result<(), String>,
    terminal: Option<ReliableDownlinkServerTermination>,
    elapsed: Duration,
}

async fn global_close_application(
    control: crate::XhttpH2ApplicationDownlink,
    observation: BridgeProbe,
) -> GlobalApplicationClose {
    let session_id = control.session_id().to_owned();
    // This existing probe is compiled with the server qualification feature;
    // it does not select the server candidate bridge or change actor budgets.
    #[cfg(any(feature = "experimental-h1-async", feature = "experimental-h3"))]
    let actor = control.server_for_test();
    let started = Instant::now();
    let compatible = control
        .close_application()
        .await
        .map_err(|error| error.to_string());
    observation.application_result(
        BridgeEventKind::ApplicationCloseReturned,
        Instant::now(),
        compatible.as_ref().copied().map_err(String::as_str),
    );
    #[cfg(any(feature = "experimental-h1-async", feature = "experimental-h3"))]
    let (strict, terminal) = {
        let result = actor
            .close_gracefully()
            .await
            .map_err(|error| error.to_string());
        // A timeout/error must retain the original actor owner until its actual
        // terminal event; no abort or dropped JoinHandle completes this fixture.
        let terminal = actor.wait_terminated().await;
        (result, Some(terminal))
    };
    #[cfg(not(any(feature = "experimental-h1-async", feature = "experimental-h3")))]
    let (strict, terminal) = (
        Err("strict actor observation requires the server qualification feature".to_owned()),
        None,
    );
    observation.application_result(
        BridgeEventKind::StrictActorCloseReturned,
        Instant::now(),
        strict.as_ref().copied().map_err(String::as_str),
    );
    GlobalApplicationClose {
        session_id,
        compatible,
        strict,
        terminal,
        elapsed: started.elapsed(),
    }
}

fn global_application_close_done(
    report: &mut GlobalApplicationReport,
    outcome: Result<GlobalApplicationClose, tokio::task::JoinError>,
) {
    report.close_finished += 1;
    let outcome = match outcome {
        Ok(value) => value,
        Err(error) => {
            report
                .failures
                .push(format!("server application-close join: {error}"));
            return;
        }
    };
    report.close_ok += usize::from(outcome.compatible.is_ok());
    report.strict_close_ok += usize::from(outcome.strict.is_ok());
    report.close_peak_elapsed = report.close_peak_elapsed.max(outcome.elapsed);
    match outcome.terminal {
        Some(ReliableDownlinkServerTermination::Closed) => report.actors_closed += 1,
        Some(ReliableDownlinkServerTermination::RecoveryExpired) => {
            report.actors_recovery_expired += 1;
        }
        _ => {}
    }
    if outcome.compatible.is_err()
        || outcome.strict.is_err()
        || outcome.terminal != Some(ReliableDownlinkServerTermination::Closed)
    {
        report.failures.push(format!(
            "server application {} compatible_close={:?} strict_close={:?} terminal={:?} elapsed={:?}",
            outcome.session_id, outcome.compatible, outcome.strict, outcome.terminal, outcome.elapsed,
        ));
    }
}

#[derive(Debug)]
struct GlobalApplicationWait {
    elapsed: Duration,
    overrun: bool,
}

fn global_application_done(
    report: &mut GlobalApplicationReport,
    result: Result<Result<XhttpVlessApplicationTermination, String>, tokio::task::JoinError>,
    before_stop: bool,
) {
    report.finished += 1;
    report.completed_before_server_stop += usize::from(before_stop);
    match result {
        Ok(Ok(XhttpVlessApplicationTermination::EndOfStream)) => report.eof += 1,
        Ok(Ok(XhttpVlessApplicationTermination::Cancelled)) => report.cancelled += 1,
        other => report.failures.push(format!("{other:?}")),
    }
}

struct GlobalServer {
    address: SocketAddr,
    stop: CancellationToken,
    transport_release: CancellationToken,
    applications_done: mpsc::Receiver<Instant>,
    worker: Option<JoinHandle<io::Result<GlobalApplicationReport>>>,
    dials: Arc<AtomicUsize>,
    threads: Arc<GlobalThreads>,
    applications: Arc<GlobalThreads>,
    observations: Arc<std::sync::Mutex<Vec<BridgeProbe>>>,
}

impl GlobalServer {
    #[allow(clippy::too_many_lines, reason = "test fixture startup initializes listeners, mock proxy server, and runtime handles in one constructor")] // Keep fixture admission, registry shutdown and real worker joins in their declared order.
    fn start(target: SocketAddr, count: usize) -> io::Result<Self> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let transport_release = CancellationToken::new();
        let worker_transport_release = transport_release.clone();
        let (applications_done_tx, applications_done) = mpsc::sync_channel(1);
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let threads = Arc::new(GlobalThreads::default());
        let on_start = Arc::clone(&threads);
        let on_stop = Arc::clone(&threads);
        let applications = Arc::new(GlobalThreads::default());
        let worker_applications = Arc::clone(&applications);
        let observations = Arc::new(std::sync::Mutex::new(Vec::with_capacity(count)));
        let worker_observations = Arc::clone(&observations);
        let worker = thread::Builder::new().name("global-cancel-default-server-owner".to_owned())
            .spawn(move || {
                // Explicit fixture capacity for C simultaneously retained default
                // applications, each with its original two blocking directions.
                // Registered independently of four-role runtime's default 512.
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .max_blocking_threads(count * 2 + 64)
                    .thread_name("global-cancel-default-bridge")
                    .on_thread_start(move || on_start.start())
                    .on_thread_stop(move || on_stop.finish())
                    .enable_all().build()?;
                let plan = parse_core_config_json(&format!(
                    r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}]}}"#,
                )).map_err(failure)?;
                let service = Arc::new(VlessTcpService::from_plans(
                    &plan.inbounds()[0], plan.outbounds(), plan.routing(), LiteralResolver,
                    GlobalDialer { address: target, calls: worker_dials }, FirstAddress,
                ).map_err(failure)?);
                let template = global_outbound("127.0.0.1:1".parse().unwrap(), count);
                let server = XhttpH1PacketApplicationRouter::spawn_endpoint_with_registry_policy(
                    "127.0.0.1:0".parse().unwrap(), template.stream().unwrap().xhttp().unwrap(),
                    global_server_policy(count),
                    crate::ReliableDownlinkRegistryPolicy::new(
                        NonZeroUsize::new(count + 64).unwrap(), NonZeroUsize::new(256).unwrap(),
                    ),
                ).map_err(failure)?;
                let address = server.local_address();
                if ready_tx.send(address).is_err() {
                    let _ = server.shutdown();
                    return Err(failure("global server readiness receiver disappeared"));
                }
                let mut report = GlobalApplicationReport::default();
                let mut tasks = JoinSet::new();
                let mut controls = Vec::with_capacity(count);
                runtime.block_on(async {
                    let mut tick = tokio::time::interval(Duration::from_millis(1));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            biased;
                            () = worker_stop.cancelled() => break,
                            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                                global_application_done(&mut report, result, true);
                            }
                            _ = tick.tick() => {
                                // The native cohort has negotiated reliable H1.
                                // Keep the original generation-bound shutdown
                                // handle before transferring the same application
                                // into the unchanged default H1 bridge.
                                match server.take_ready_application() {
                                    Ok(Some(application)) => {
                                        report.started += 1;
                                        let observation = BridgeProbe::new(report.started, application.session_id().to_owned());
                                        worker_observations.lock().unwrap().push(observation.clone());
                                        controls.push((application.downlink(), observation.clone()));
                                        let application = crate::XhttpH1VlessApplication::reliable(application);
                                        let service = Arc::clone(&service);
                                        let applications = Arc::clone(&worker_applications);
                                        tasks.spawn(async move {
                                            let _live = GlobalLive::new(&applications);
                                            // Socket I/O has the frozen 30s safety
                                            // budget. Keep the application owner
                                            // until its real result, including RED.
                                            let result = service.handle_xhttp_h1_application_observed_for_test(application, observation.clone())
                                                .await.map_err(|error| format!("{error:?}"));
                                            observation.application_result(BridgeEventKind::ApplicationReturned, Instant::now(),
                                                result.as_ref().map(|_| ()).map_err(String::as_str));
                                            result
                                        });
                                        if report.started > count {
                                            report.failures.push("more applications than the finite cohort".to_owned());
                                            break;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(error) => {
                                        report.failures.push(format!("claim: {error}"));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
                // The parent signals only after native owned resources stop.
                // The original server.shutdown drains HTTP before closing its
                // registry. Explicitly close every claimed logical application
                // first, while its default bridge runtime continues to run.
                let drain_started = Instant::now();
                report.close_controls = controls.len();
                let drain_overrun = runtime.block_on(async {
                    let drain = async {
                        let mut closing = JoinSet::new();
                        for (control, observation) in controls {
                            report.close_started += 1;
                            closing.spawn(global_close_application(control, observation));
                        }
                        while !closing.is_empty() || !tasks.is_empty() {
                            tokio::select! {
                                Some(result) = closing.join_next(), if !closing.is_empty() => {
                                    global_application_close_done(&mut report, result);
                                }
                                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                                    global_application_done(&mut report, result, false);
                                }
                            }
                        }
                    };
                    tokio::pin!(drain);
                    let overrun = tokio::time::timeout(GLOBAL_DRAIN, drain.as_mut()).await.is_err();
                    if overrun { drain.await; }
                    overrun
                });
                report.drain_overrun = drain_overrun;
                report.drain_elapsed = drain_started.elapsed();
                report.sessions_before_transport_shutdown = server.session_count();
                if applications_done_tx.send(Instant::now()).is_err() {
                    report.failures.push("application completion receiver disappeared".to_owned());
                }
                // A separate parent gate waits for actual target EOF before
                // allowing transport shutdown. No service/actor handle is left
                // unjoined at this point. On parent Drop both gates are released,
                // preserving real cleanup even for an earlier fixture error.
                runtime.block_on(worker_transport_release.cancelled());
                let runtime_join_started = Instant::now();
                drop(runtime); // Really joins every original blocking worker.
                report.runtime_join_elapsed = runtime_join_started.elapsed();
                let shutdown_started = Instant::now();
                report.shutdown = Some(server.shutdown().map_err(|error| error.to_string()));
                report.shutdown_elapsed = shutdown_started.elapsed();
                Ok(report)
            })?;
        let mut owner = Self {
            address: "127.0.0.1:0".parse().unwrap(),
            stop,
            transport_release,
            applications_done,
            worker: Some(worker),
            dials,
            threads,
            applications,
            observations,
        };
        owner.address = ready_rx.recv_timeout(GLOBAL_START).map_err(failure)?;
        Ok(owner)
    }

    fn close_applications_until(&self, deadline: Instant) -> io::Result<GlobalApplicationWait> {
        let started = Instant::now();
        self.stop.cancel();
        let (completed, timed_out) = match self
            .applications_done
            .recv_timeout(deadline.saturating_duration_since(started))
        {
            Ok(completed) => (completed, false),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Record the original global deadline, then retain the owner
                // and receive its eventual real completion without forcing it.
                (self.applications_done.recv().map_err(failure)?, true)
            }
            Err(error) => return Err(failure(error)),
        };
        Ok(GlobalApplicationWait {
            elapsed: started.elapsed(),
            overrun: timed_out || completed > deadline,
        })
    }

    fn finish(mut self) -> io::Result<GlobalApplicationReport> {
        self.stop.cancel();
        self.transport_release.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("global server already joined"))?
            .join()
            .map_err(|_| failure("global server owner panicked"))?
    }
}

impl Drop for GlobalServer {
    fn drop(&mut self) {
        self.stop.cancel();
        self.transport_release.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Debug, Default)]
struct GlobalTargetReport {
    accepted: usize,
    started: usize,
    finished: usize,
    banners: usize,
    eof: usize,
    application_payload: usize,
    failures: Vec<String>,
    drain_elapsed: Duration,
    drain_overrun: bool,
}

struct GlobalTargetTrace {
    ordinal: usize,
    local: SocketAddr,
    peer: SocketAddr,
    started: Instant,
    banner_returned: Option<(Instant, BridgeResult)>,
    read_invoked: Option<Instant>,
    read_returned: Option<(Instant, BridgeResult)>,
    shutdown_invoked: Option<Instant>,
    shutdown_returned: Option<(Instant, BridgeResult)>,
    completed: Option<(Instant, BridgeResult)>,
}

struct GlobalTargets {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<GlobalTargetReport>>>,
    io_tasks: Arc<GlobalThreads>,
    observations: Arc<std::sync::Mutex<Vec<GlobalTargetTrace>>>,
}

impl GlobalTargets {
    fn start(count: usize) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let io_tasks = Arc::new(GlobalThreads::default());
        let worker_io = Arc::clone(&io_tasks);
        let observations = Arc::new(std::sync::Mutex::new(Vec::with_capacity(count)));
        let worker_observations = Arc::clone(&observations);
        let worker = thread::Builder::new().name("global-cancel-target-owner".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                runtime.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    let mut report = GlobalTargetReport::default();
                    let mut tasks = JoinSet::new();
                    loop {
                        tokio::select! {
                            biased;
                            () = worker_stop.cancelled() => break,
                            accepted = listener.accept() => {
                                let (mut socket, peer) = match accepted {
                                    Ok(value) => value,
                                    Err(error) => { report.failures.push(error.to_string()); break; }
                                };
                                report.accepted += 1;
                                report.started += 1;
                                let io = Arc::clone(&worker_io);
                                let observations = Arc::clone(&worker_observations);
                                let ordinal = report.accepted;
                                tasks.spawn(async move {
                                    let _live = GlobalLive::new(&io);
                                    let mut trace = GlobalTargetTrace { ordinal, local: address, peer, started: Instant::now(),
                                        banner_returned: None, read_invoked: None, read_returned: None,
                                        shutdown_invoked: None, shutdown_returned: None, completed: None };
                                    let operation = async {
                                        let result = socket.write_all(GLOBAL_BANNER).await;
                                        trace.banner_returned = Some((Instant::now(), BridgeResult::from_unit(&result)));
                                        result?;
                                        let mut extra = [0; 1];
                                        trace.read_invoked = Some(Instant::now());
                                        let result = socket.read(&mut extra).await;
                                        trace.read_returned = Some((Instant::now(), BridgeResult::from_read(&result)));
                                        let received = result?;
                                        trace.shutdown_invoked = Some(Instant::now());
                                        let result = socket.shutdown().await;
                                        trace.shutdown_returned = Some((Instant::now(), BridgeResult::from_unit(&result)));
                                        result?;
                                        Ok::<_, io::Error>(received)
                                    };
                                    let result = tokio::time::timeout(GLOBAL_START, operation).await
                                        .map_err(failure).and_then(|result| result.map_err(failure));
                                    trace.completed = Some((Instant::now(), BridgeResult::from_read(&result)));
                                    observations.lock().unwrap().push(trace);
                                    result
                                });
                                if report.accepted > count {
                                    report.failures.push("duplicate target connection".to_owned());
                                    break;
                                }
                            }
                        }
                    }
                    drop(listener);
                    let started = Instant::now();
                    let overrun = {
                        let drain = async {
                            while let Some(result) = tasks.join_next().await {
                                report.finished += 1;
                                match result {
                                    Ok(Ok(received)) => {
                                        report.banners += 1;
                                        report.eof += usize::from(received == 0);
                                        report.application_payload += received;
                                    }
                                    other => report.failures.push(format!("{other:?}")),
                                }
                            }
                        };
                        tokio::pin!(drain);
                        let overrun = tokio::time::timeout(GLOBAL_DRAIN, drain.as_mut()).await.is_err();
                        if overrun { drain.await; }
                        overrun
                    };
                    report.drain_overrun = overrun;
                    report.drain_elapsed = started.elapsed();
                    Ok(report)
                })
            })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
            io_tasks,
            observations,
        })
    }

    fn finish(mut self) -> io::Result<GlobalTargetReport> {
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("global target already joined"))?
            .join()
            .map_err(|_| failure("global target owner panicked"))?
    }
}

impl Drop for GlobalTargets {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn global_bridge_result(result: &BridgeResult) -> String {
    format!(
        "success={} bytes={:?} io_kind={:?} raw_os_error={:?} detail={:?}",
        result.success, result.bytes, result.io_kind, result.raw_os_error, result.detail
    )
}

fn emit_global_handle_observation(
    count: usize,
    repeat: usize,
    origin: Instant,
    application: &BridgeSnapshot,
    index: usize,
    event: &BridgeEvent,
) {
    if let Some(handle) = &event.handle {
        let local = handle
            .local
            .as_ref()
            .map(ToString::to_string)
            .map_err(global_bridge_result);
        let peer = handle
            .peer
            .as_ref()
            .map(ToString::to_string)
            .map_err(global_bridge_result);
        eprintln!(
            "H1_GLOBAL_HANDLE_EVENT c={count} repeat={repeat} app={} session={} event_index={index} kind={:?} role={} raw_socket={:?} getters_invoked_us={:?} getters_returned_us={} local={local:?} peer={peer:?}",
            application.ordinal,
            application.session_id,
            event.kind,
            handle.role,
            handle.raw_socket,
            event
                .invoked
                .map(|at| at.saturating_duration_since(origin).as_micros()),
            event.at.saturating_duration_since(origin).as_micros()
        );
    }
}

fn emit_global_bridge_observations(
    count: usize,
    repeat: usize,
    origin: Instant,
    applications: &[BridgeSnapshot],
    targets: &[GlobalTargetTrace],
) -> io::Result<()> {
    let mut complete = applications.len() == count && targets.len() == count;
    let mut seen_sessions = std::collections::BTreeSet::new();
    let mut matched_targets = std::collections::BTreeSet::new();
    for application in applications {
        let local = application
            .target
            .as_ref()
            .and_then(|target| target.local.as_ref().ok())
            .copied();
        let peer = application
            .target
            .as_ref()
            .and_then(|target| target.peer.as_ref().ok())
            .copied();
        let matching = targets
            .iter()
            .filter(|target| Some(target.peer) == local && Some(target.local) == peer)
            .map(|target| target.ordinal)
            .collect::<Vec<_>>();
        complete &= application.dropped == 0
            && matching.len() == 1
            && seen_sessions.insert(&application.session_id);
        for ordinal in &matching {
            complete &= matched_targets.insert(*ordinal);
        }
        eprintln!(
            "H1_GLOBAL_BRIDGE_ID c={count} repeat={repeat} app={} session={} actual_target={:?} target_ordinals={matching:?} events={} event_cap={EVENT_LIMIT} dropped={}",
            application.ordinal,
            application.session_id,
            application.target,
            application.events.len(),
            application.dropped
        );
        for (index, event) in application.events.iter().enumerate() {
            eprintln!(
                "H1_GLOBAL_BRIDGE_EVENT c={count} repeat={repeat} app={} session={} event_index={index} kind={:?} at_us={} invoked_us={:?} completed_before_shutdown={:?} result={:?}",
                application.ordinal,
                application.session_id,
                event.kind,
                event.at.saturating_duration_since(origin).as_micros(),
                event
                    .invoked
                    .map(|value| value.saturating_duration_since(origin).as_micros()),
                event.completed_before_shutdown,
                event.result.as_ref().map(global_bridge_result)
            );
            emit_global_handle_observation(count, repeat, origin, application, index, event);
        }
    }
    for target in targets {
        let returned = |value: &Option<(Instant, BridgeResult)>| {
            value.as_ref().map(|(at, result)| {
                (
                    at.saturating_duration_since(origin).as_micros(),
                    global_bridge_result(result),
                )
            })
        };
        eprintln!(
            "H1_GLOBAL_TARGET_EVENT c={count} repeat={repeat} target={} local={} peer={} started_us={} banner_returned={:?} read_invoked_us={:?} read_returned={:?} shutdown_invoked_us={:?} shutdown_returned={:?} completed={:?}",
            target.ordinal,
            target.local,
            target.peer,
            target.started.saturating_duration_since(origin).as_micros(),
            returned(&target.banner_returned),
            target
                .read_invoked
                .map(|at| at.saturating_duration_since(origin).as_micros()),
            returned(&target.read_returned),
            target
                .shutdown_invoked
                .map(|at| at.saturating_duration_since(origin).as_micros()),
            returned(&target.shutdown_returned),
            returned(&target.completed)
        );
    }
    require(
        complete && matched_targets.len() == count,
        "bounded bridge observation overflowed or application/target identity was not one-to-one",
    )
}

struct GlobalSession {
    sequence: usize,
    reader: VlessXhttpH1AsyncReadHalf,
    writer: VlessXhttpH1AsyncWriteHalf,
}

#[derive(Debug)]
struct GlobalBefore {
    started: Instant,
    finished: Instant,
    wait: H1AckQualificationWait,
    snapshot: H1AckQualificationSessionSnapshot,
}

#[derive(Default)]
struct GlobalClientReport {
    sessions: Vec<GlobalSession>,
    before: Vec<GlobalBefore>,
    before_started: Option<Instant>,
    before_finished: Option<Instant>,
    before_driver: Option<VlessXhttpH1AsyncDriverSnapshot>,
    after_driver: Option<VlessXhttpH1AsyncDriverSnapshot>,
    before_counters: Option<VlessXhttpH1AsyncCounters>,
    before_platform: Option<crate::PlatformNetworkReport>,
    before_native_platform: Option<crate::NativeH1ConnectSnapshot>,
    before_xmux: Option<crate::H2XmuxManagerStatus>,
    before_pools: Vec<crate::xhttp_h1_client::H1PacketPoolSnapshot>,
    endpoint: Option<VlessXhttpH1AsyncEndpointReport>,
    cancel_requested: Option<Instant>,
    shutdown_elapsed: Duration,
    shutdown_overrun: bool,
    public_reads: Vec<(usize, String)>,
    failures: Vec<String>,
}

async fn global_establish(
    endpoint: VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    sequence: usize,
    qualification: H1AckQualificationSession,
    request: CancellationToken,
    deadline: Instant,
) -> io::Result<GlobalSession> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let session = endpoint
        .experimental_establish_with_ack_qualification(
            &destination,
            deadline,
            &request,
            qualification.clone(),
        )
        .await
        .map_err(failure)?;
    let (mut reader, writer) = session.into_parts();
    let mut banner = [0; GLOBAL_BANNER.len()];
    read_exact_native(&mut reader, &mut banner).await?;
    require(&banner == GLOBAL_BANNER, "global target banner changed")?;
    qualification.mark_ready(Instant::now());
    Ok(GlobalSession {
        sequence,
        reader,
        writer,
    })
}

#[allow(clippy::too_many_lines, reason = "global-cancel active client helper drives phased reads, writes, and cancellation checks sequentially")] // One finite cohort retains its phase observations and public owners across the same cancellation source.
async fn global_active_client(
    driver: &VlessXhttpH1AsyncDriver,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    count: usize,
    run: &H1AckQualification,
    platform: &PlatformNetwork,
) -> GlobalClientReport {
    let mut report = GlobalClientReport::default();
    let request = CancellationToken::new();
    let deadline = Instant::now() + GLOBAL_START;
    let mut establishing = JoinSet::new();
    for sequence in 0..count {
        let qualification = match run.session(sequence) {
            Ok(value) => value,
            Err(error) => {
                report.failures.push(error.to_string());
                break;
            }
        };
        let endpoint = endpoint.clone();
        let request = request.clone();
        establishing.spawn(async move {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                global_establish(endpoint, target, sequence, qualification, request, deadline),
            )
            .await
            .map_err(failure)?
        });
    }
    while let Some(result) = establishing.join_next().await {
        match result {
            Ok(Ok(session)) => report.sessions.push(session),
            Ok(Err(error)) => report.failures.push(format!("establish: {error:?}")),
            Err(error) => report.failures.push(format!("establish join: {error:?}")),
        }
    }
    report.sessions.sort_by_key(|session| session.sequence);
    if report.sessions.len() != count {
        report
            .failures
            .push(format!("banner-ready {} != {count}", report.sessions.len()));
    }
    let handles = run.session_handles(); // Registry lock is no longer held.
    report.before_started = Some(Instant::now());
    if report.failures.is_empty() {
        let mut waiting = JoinSet::new();
        for handle in handles {
            let request = request.clone();
            waiting.spawn(async move {
                let started = Instant::now();
                // Observe all owners concurrently. A missing current wait awaits
                // a real source registration; no synthetic sleep is evidence.
                let wait = match handle.latest_wait() {
                    Some(wait) => Ok(wait),
                    None => tokio::time::timeout_at(
                        tokio::time::Instant::from_std(deadline),
                        handle.wait_after(0, &request),
                    )
                    .await
                    .map_err(failure)?,
                }?;
                let snapshot = handle.snapshot();
                Ok::<_, io::Error>(GlobalBefore {
                    started,
                    finished: Instant::now(),
                    wait,
                    snapshot,
                })
            });
        }
        while let Some(result) = waiting.join_next().await {
            match result {
                Ok(Ok(before)) => report.before.push(before),
                other => report
                    .failures
                    .push(format!("active ACK registration: {other:?}")),
            }
        }
    }
    report.before.sort_by_key(|before| before.snapshot.sequence);
    let before = driver.snapshot();
    report.before_driver = Some(before);
    report.before_counters = Some(endpoint.counters());
    report.before_platform = Some(platform.report());
    report.before_native_platform = Some(platform.experimental_native_h1_connect_snapshot());
    match endpoint.xmux_status() {
        Ok(status) => report.before_xmux = Some(status),
        Err(error) => report.failures.push(format!("pre-cancel XMUX: {error:?}")),
    }
    let pools = endpoint
        .inner
        .pools
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active();
    report.before_pools = pools.iter().map(AsyncH1Pool::snapshot).collect();
    drop(pools); // Snapshot copies cannot keep any physical owner alive.
    report.before_finished = Some(Instant::now());
    if report.before.len() != count
        || report.before.iter().any(|before| {
            !before.snapshot.ack_alive
                || !before.snapshot.ready
                || before.wait.id == 0
                || before.wait.planned < before.wait.registered
        })
        || before.sessions != count
        || before.admissions != 0
        || before.timer_subscriptions == 0
    {
        report.failures.push(
            "cancel precondition lacks C live ACK owners, sessions, or real timer subscriptions"
                .to_owned(),
        );
    }

    // This public operation reaches the original endpoint cancellation source.
    // Product instrumentation records its invocation/return before probe writes.
    let started = Instant::now();
    report.cancel_requested = Some(started);
    let shutdown = endpoint.shutdown();
    tokio::pin!(shutdown);
    report.endpoint = Some(
        if let Ok(value) = tokio::time::timeout(GLOBAL_DRAIN, shutdown.as_mut()).await {
            value
        } else {
            report.shutdown_overrun = true;
            shutdown.await
        },
    );
    report.shutdown_elapsed = started.elapsed();
    // Retain both public halves across endpoint and driver shutdown. The real
    // closed/cancelled result must be returned without replaying the banner or
    // starting an upload operation; no write is issued in this fixture.
    for session in &mut report.sessions {
        let mut byte = [0xA5];
        let result = session.reader.read(&mut byte).await;
        let acceptable = result.as_ref().is_err_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::ConnectionAborted
            )
        });
        report
            .public_reads
            .push((session.sequence, format!("{result:?}")));
        if !acceptable || byte != [0xA5] {
            report.failures.push(format!(
                "session {} post-cancel read exposed data or non-cancellation result",
                session.sequence
            ));
        }
        let progress = session.writer.progress();
        if progress.submitted() != 0 || progress.acknowledged() != 0 || progress.uncertain() != 0 {
            report.failures.push(format!(
                "session {} unexpectedly uploaded application payload",
                session.sequence
            ));
        }
    }
    report.after_driver = Some(driver.snapshot());
    report
}

fn global_percentile(values: &[u128], percent: usize) -> u128 {
    if values.is_empty() {
        return 0;
    }
    let index = values
        .len()
        .saturating_mul(percent)
        .div_ceil(100)
        .saturating_sub(1);
    values[index.min(values.len() - 1)]
}

#[allow(clippy::too_many_lines, reason = "end-to-end global cancellation scenario coordinates concurrent sessions, cancellation trigger, and full resource assertions")] // Retain one auditable cleanup/report/assert sequence for the complete finite product fixture.
fn global_cancel_one(count: usize, repeat: usize) -> io::Result<()> {
    let observation_origin = Instant::now();
    if !cfg!(any(
        feature = "experimental-h1-async",
        feature = "experimental-h3"
    )) {
        return Err(failure(
            "global cancellation qualification requires the existing strict server actor test probe",
        ));
    }
    eprintln!(
        "H1_GLOBAL_CANCEL_MANIFEST c={count} repeat={repeat} fresh=true client=native_async server=default_sync logical_per_parent=3 parent_cap={} physical_per_parent=6 server_connection_cap={} registry_cap={} driver_capacity={GLOBAL_DRIVER_CAPACITY} driver_workers=2 timer_helpers=1 default_bridge_blocking_cap={} establish_s=30 io_s=30 max_lifetime_s=60 drain_report_s=10 ack_rule=unchanged_20ms endpoint_poll_ms=1 banner_bytes=8 application_payload_bytes=0 repeats_per_c=3 server_close_order=owned_application_close_then_target_eof_then_transport strict_actor_close=true bridge_observation=true bridge_event_cap={EVENT_LIMIT} bridge_time_origin=run_start",
        count.div_ceil(3).max(2),
        count * 3 + 64,
        count + 64,
        count * 2 + 64
    );
    let targets = GlobalTargets::start(count)?;
    let target_address = targets.address;
    let target_io = Arc::clone(&targets.io_tasks);
    let target_observations = Arc::clone(&targets.observations);
    let server = GlobalServer::start(target_address, count)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let bridge_threads = Arc::clone(&server.threads);
    let application_tasks = Arc::clone(&server.applications);
    let bridge_observations = Arc::clone(&server.observations);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let run = H1AckQualification::new(count, 1, 64)?;
    let mut driver = VlessXhttpH1AsyncDriver::new(GLOBAL_DRIVER_CAPACITY)?;
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &global_outbound(server_address, count),
        platform.clone(),
        global_client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, server_address)
    .map_err(failure)?;
    let mut client = driver.block_on(global_active_client(
        &driver,
        &endpoint,
        target_address,
        count,
        &run,
        &platform,
    ));
    let counters = endpoint.counters();
    let driver_report = driver.shutdown(); // Real owned task, timer and worker join.
    let final_snapshot = driver.snapshot();
    let final_sessions = run.snapshot();
    let applications_before_server_stop = application_tasks.snapshot();
    // Deliberately keep the idle endpoint and public I/O halves alive while
    // proving all native resources have independently retired.
    let global_deadline = client
        .cancel_requested
        .map_or_else(Instant::now, |start| start + GLOBAL_DRAIN);
    let application_wait = server.close_applications_until(global_deadline);
    let target_report = targets.finish();
    let server_report = server.finish();
    let end_to_end_elapsed = client.cancel_requested.map(|start| start.elapsed());
    let platform_report = platform.report();
    let platform_native = platform.experimental_native_h1_connect_snapshot();
    let bridge = bridge_threads.snapshot();
    let applications = application_tasks.snapshot();
    let target_io = target_io.snapshot();
    let bridge_observations = bridge_observations
        .lock()
        .unwrap()
        .iter()
        .map(BridgeProbe::snapshot)
        .collect::<Vec<_>>();
    if let Err(error) = emit_global_bridge_observations(
        count,
        repeat,
        observation_origin,
        &bridge_observations,
        &target_observations.lock().unwrap(),
    ) {
        client.failures.push(error.to_string());
    }
    eprintln!(
        "H1_GLOBAL_CANCEL_RAW c={count} repeat={repeat} before_driver={:?} after_endpoint_driver={:?} endpoint={:?} endpoint_elapsed_us={} endpoint_overrun={} driver={driver_report:?} final_driver={final_snapshot:?} before_counters={:?} counters={counters:?} platform={platform_report:?} native_platform={platform_native:?} server={server_report:?} target={target_report:?} default_bridge_live_peak_started_finished={bridge:?} dials={} failures={:?}",
        client.before_driver,
        client.after_driver,
        client.endpoint,
        client.shutdown_elapsed.as_micros(),
        client.shutdown_overrun,
        client.before_counters,
        dials.load(Ordering::SeqCst),
        client.failures
    );
    eprintln!(
        "H1_GLOBAL_CANCEL_PLATFORM_BEFORE c={count} repeat={repeat} platform={:?} native_platform={:?}",
        client.before_platform, client.before_native_platform
    );
    eprintln!(
        "H1_GLOBAL_CANCEL_SERVER_PHASE c={count} repeat={repeat} application_wait={application_wait:?} target_join_precedes_transport_shutdown=true strict_actor_observation=true"
    );
    let xmux_summary = client.before_xmux.as_ref().map(|status| {
        (
            status.physical_clients(),
            status
                .clients()
                .iter()
                .map(|parent| {
                    (
                        parent.id(),
                        parent.running(),
                        parent.inflight_requests(),
                        parent.retired(),
                    )
                })
                .collect::<Vec<_>>(),
        )
    });
    let pool_summary = client
        .before_pools
        .iter()
        .map(|pool| {
            (
                pool.connection_limit(),
                pool.live_connections(),
                pool.live_requests(),
                pool.connecting(),
                pool.queued_waiters(),
            )
        })
        .collect::<Vec<_>>();
    eprintln!(
        "H1_GLOBAL_CANCEL_TOPOLOGY c={count} repeat={repeat} before_xmux_physical_parents_id_running_inflight_retired={xmux_summary:?} before_pool_cap_connections_requests_connecting_queued={pool_summary:?} applications_before_server_stop_live_peak_started_finished={applications_before_server_stop:?} applications_final_live_peak_started_finished={applications:?} target_io_final_live_peak_started_finished={target_io:?} server_io_peak_scope=transport_snapshot_peak_connections end_to_end_cleanup_us={:?}",
        end_to_end_elapsed.map(|value| value.as_micros())
    );

    let mut latencies = Vec::with_capacity(count);
    let mut global_source = None;
    for snapshot in &final_sessions.sessions {
        let source_events = snapshot
            .events
            .iter()
            .filter(|event| {
                event.kind == H1AckQualificationEventKind::CancellationInvoked
                    && event.detail == "endpoint"
            })
            .collect::<Vec<_>>();
        let returns = snapshot
            .events
            .iter()
            .filter(|event| {
                event.kind == H1AckQualificationEventKind::CancellationReturned
                    && event.detail == "endpoint"
            })
            .collect::<Vec<_>>();
        let done = snapshot
            .events
            .iter()
            .filter(|event| event.kind == H1AckQualificationEventKind::AckTaskFinished)
            .collect::<Vec<_>>();
        let before = client
            .before
            .iter()
            .find(|before| before.snapshot.sequence == snapshot.sequence);
        if source_events.len() != 1 || returns.len() != 1 || done.len() != 1 {
            client.failures.push(format!(
                "session {} source/done events are missing or repeated: {}/{}/{}",
                snapshot.sequence,
                source_events.len(),
                returns.len(),
                done.len()
            ));
            eprintln!(
                "H1_GLOBAL_CANCEL_SESSION c={count} repeat={repeat} sequence={} invalid_events={:?}",
                snapshot.sequence, snapshot.events
            );
            continue;
        }
        let invoked = source_events[0].at;
        let returned = returns[0].at;
        let finished = done[0].at;
        let latency = finished.checked_duration_since(invoked);
        if global_source.is_some_and(|source| source != invoked)
            || returned < invoked
            || latency.is_none()
        {
            client.failures.push(format!(
                "session {} global source ordering mismatch",
                snapshot.sequence
            ));
        }
        global_source = Some(invoked);
        if let Some(latency) = latency {
            latencies.push(latency.as_micros());
        }
        if snapshot.ack_alive || snapshot.event_overflow != 0 || snapshot.invalid_transitions != 0 {
            client.failures.push(format!(
                "session {} ACK owner or qualification observation invalid",
                snapshot.sequence
            ));
        }
        let before_fields = before.map(|before| {
            (
                before.snapshot.ack_alive,
                before.snapshot.ready,
                before.wait.id,
                invoked
                    .saturating_duration_since(before.started)
                    .as_micros(),
                invoked
                    .saturating_duration_since(before.finished)
                    .as_micros(),
                invoked
                    .saturating_duration_since(before.wait.registered)
                    .as_micros(),
                before
                    .wait
                    .planned
                    .saturating_duration_since(before.wait.registered)
                    .as_micros(),
            )
        });
        let public_read = client
            .public_reads
            .iter()
            .find(|(sequence, _)| *sequence == snapshot.sequence);
        eprintln!(
            "H1_GLOBAL_CANCEL_SESSION c={count} repeat={repeat} sequence={} protocol_session={:?} before_alive_ready_wait_sample_start_before_us_sample_end_before_us_registered_before_us_planned_delay_us={before_fields:?} cancel_call_us={} ack_done_after_invoked_us={:?} ack_alive_after={} waits={} event_overflow={} invalid_transitions={} public_read={public_read:?}",
            snapshot.sequence,
            snapshot.protocol_session_id,
            returned.saturating_duration_since(invoked).as_micros(),
            latency.map(|value| value.as_micros()),
            snapshot.ack_alive,
            snapshot.waits_registered,
            snapshot.event_overflow,
            snapshot.invalid_transitions
        );
    }
    latencies.sort_unstable();
    eprintln!(
        "H1_GLOBAL_BRIDGE_ORIGIN c={count} repeat={repeat} actual_native_cancel_us={:?} caller_cancel_request_us={:?}",
        global_source.map(|at| at.saturating_duration_since(observation_origin).as_micros()),
        client
            .cancel_requested
            .map(|at| at.saturating_duration_since(observation_origin).as_micros())
    );
    let snapshot_window = client
        .before_started
        .zip(client.before_finished)
        .map(|(start, end)| end.saturating_duration_since(start).as_micros());
    let source_after_snapshot = global_source
        .zip(client.before_finished)
        .map(|(source, end)| {
            source
                .checked_duration_since(end)
                .map(|value| value.as_micros())
        });
    eprintln!(
        "H1_GLOBAL_CANCEL_DISTRIBUTION c={count} repeat={repeat} n={} ack_p50_us={} ack_p95_us={} ack_max_us={} before_snapshot_window_us={snapshot_window:?} source_after_snapshot_us={source_after_snapshot:?} snapshot_is_atomic=false batch_limit_us={} idle_endpoint_handles={} failures={:?}",
        latencies.len(),
        global_percentile(&latencies, 50),
        global_percentile(&latencies, 95),
        latencies.last().copied().unwrap_or(0),
        GLOBAL_DRAIN.as_micros(),
        final_snapshot.endpoints,
        client.failures
    );
    drop(client.sessions); // Idle handle destruction is not the native cleanup mechanism.
    drop(endpoint);

    // All mandatory cleanup has really completed before any qualification error
    // is returned. Raw abort/request/platform counts above are never zeroed.
    require(
        client.failures.is_empty(),
        &format!("global active cancel failures: {:?}", client.failures),
    )?;
    let endpoint_report = client
        .endpoint
        .ok_or_else(|| failure("missing endpoint report"))?;
    let joined = driver_report?;
    require(
        !client.shutdown_overrun
            && client.shutdown_elapsed <= GLOBAL_DRAIN
            && endpoint_report.duration <= GLOBAL_DRAIN
            && joined.duration <= GLOBAL_DRAIN
            && end_to_end_elapsed.is_some_and(|value| value <= GLOBAL_DRAIN),
        "global cancellation exceeded the fixed 10s batch report boundary",
    )?;
    require(
        latencies.len() == count
            && latencies
                .last()
                .copied()
                .is_some_and(|value| value <= GLOBAL_DRAIN.as_micros()),
        "ACK task completion distribution missing or outside the fixed batch boundary",
    )?;
    require(
        source_after_snapshot.is_some_and(|value| value.is_some()),
        "global cancellation source preceded its precondition snapshot",
    )?;
    require(
        client.before_xmux.as_ref().is_some_and(|status| {
            status.physical_clients() <= count.div_ceil(3).max(2)
                && status
                    .clients()
                    .iter()
                    .map(|parent| parent.running())
                    .sum::<usize>()
                    == count
                && status
                    .clients()
                    .iter()
                    .all(|parent| parent.running() <= 3 && !parent.retired())
        }) && !client.before_pools.is_empty()
            && client
                .before_pools
                .iter()
                .all(|pool| pool.connection_limit() == 6)
            && client
                .before_pools
                .iter()
                .map(|pool| pool.live_connections())
                .sum::<usize>()
                >= count,
        "global cancel did not retain the frozen three-logical/six-physical topology",
    )?;
    require(
        endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.close_errors == 0
            && endpoint_report.pool_shutdown_overruns == 0
            && endpoint_report.parent_pools_closed == endpoint_report.parent_pools_observed,
        "global endpoint retained owned session/request/connection resources",
    )?;
    require(
        final_snapshot.worker_threads == 0
            && final_snapshot.sessions == 0
            && final_snapshot.admissions == 0
            && final_snapshot.tasks == 0
            && final_snapshot.tasks_started == final_snapshot.tasks_finished
            && final_snapshot.cleanup_panics == 0
            && final_snapshot.cleanup_failures == 0
            && final_snapshot.timer_subscriptions == 0
            && !final_snapshot.timer_helper_alive
            && final_snapshot.timer_registered
                == final_snapshot.timer_completed + final_snapshot.timer_cancelled
            && !joined.external_shutdown_helper,
        "global native tasks, permits, timer registrations or workers did not really retire",
    )?;
    require(
        counters.packet_attempts == count as u64
            && counters.packet_exact_acked == count as u64
            && counters.packet_active == 0
            && counters.packet_retries == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_failures == 0
            && counters.h1_deadlines == 0
            && counters.h1_stream_lifetime_expiries == 0
            && counters.h1_framing_failures == 0,
        "global fixture changed VLESS-header-only Packet traffic or hit an unrelated failure",
    )?;
    require(
        client.before_counters.is_some_and(|before| {
            before.ack_http_failures == 0
                && before.h1_cancellations == 0
                && before.h1_deadlines == 0
                && before.h1_stream_lifetime_expiries == 0
                && before.h1_framing_failures == 0
        }) && client
            .before_platform
            .is_some_and(|before| before.failures() == 0),
        "global cohort had unrelated cancellation/platform/ACK failures before its deliberate source cancellation",
    )?;
    require(
        platform_native
            .roles
            .iter()
            .all(|role| role.active == 0 && role.started == role.terminal_count()),
        "global native platform invocations lack terminal ownership accounting",
    )?;
    let server_report = server_report?;
    let application_wait = application_wait?;
    require(
        server_report.started == count
            && server_report.finished == count
            && server_report.close_controls == count
            && server_report.close_started == count
            && server_report.close_finished == count
            && server_report.close_ok == count
            && server_report.strict_close_ok == count
            && server_report.actors_closed == count
            && server_report.actors_recovery_expired == 0
            && server_report.sessions_before_transport_shutdown == 0
            && server_report.failures.is_empty()
            && !server_report.drain_overrun
            && !application_wait.overrun
            && application_wait.elapsed <= GLOBAL_DRAIN
            && server_report.shutdown_elapsed <= GLOBAL_DRAIN
            && server_report.drain_elapsed <= GLOBAL_DRAIN
            && server_report.runtime_join_elapsed <= GLOBAL_DRAIN
            && server_report.eof + server_report.cancelled == count,
        "explicit server application/strict actor closes or real default bridge joins did not complete within the unchanged global boundary",
    )?;
    let server_shutdown = server_report
        .shutdown
        .ok_or_else(|| failure("missing server shutdown"))?
        .map_err(failure)?;
    let transport = server_shutdown.transport();
    let server_snapshot = transport.snapshot();
    require(
        server_shutdown.live_sessions() == 0
            && server_snapshot.live_connections() == 0
            && server_snapshot.live_requests() == 0
            && server_snapshot.live_workers() == 0
            && server_snapshot.accepted_connections() == server_snapshot.completed_connections()
            && server_snapshot.accept_failures() == 0
            && server_snapshot.connection_panics() == 0
            && server_snapshot.forced_aborts() == 0
            && !transport.drain_timed_out()
            && !transport.report_threshold_exceeded(),
        "default server shutdown retained ownership or forced aborts",
    )?;
    let target = target_report?;
    require(
        target.accepted == count
            && target.started == count
            && target.finished == count
            && target.banners == count
            && target.eof == count
            && target.application_payload == 0
            && target.failures.is_empty()
            && !target.drain_overrun
            && target.drain_elapsed <= GLOBAL_DRAIN
            && dials.load(Ordering::SeqCst) == count,
        "real target banner/zero-upload/EOF identity failed",
    )?;
    require(
        bridge[0] == 0 && bridge[2] == bridge[3],
        "default blocking bridge workers remain",
    )?;
    require(
        applications[0] == 0
            && applications[1] == count
            && applications[2] == count
            && applications[3] == count
            && target_io[0] == 0
            && target_io[1] == count
            && target_io[2] == count
            && target_io[3] == count,
        "default application/target IO actual task peaks or terminal ownership differ from the all-active cohort",
    )?;
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
#[ignore = "serial process-scale C100/C1000 qualification; execute explicitly on the archived test binary"]
fn native_global_active_endpoint_cancel_c100_c1000_retires_real_ack_and_io_owners() {
    let mut failures = Vec::new();
    for count in [100, 1000] {
        for repeat in 0..REPEATS {
            if let Err(error) = global_cancel_one(count, repeat) {
                failures.push(format!("c={count} repeat={repeat}: {error}"));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
