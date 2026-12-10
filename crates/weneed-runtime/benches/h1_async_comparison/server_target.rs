// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as AsyncTcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
#[cfg(feature = "experimental-h1-async-client")]
#[path = "server_diagnostics.rs"]
mod server_diagnostics;
use weneed_config_adapter::parse_core_config_json;
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};
use weneed_runtime::{
    CancellationToken, H1AsyncApplicationDriver, H1AsyncApplicationPolicy, H1ServerLifecycle,
    H1ServerSnapshot, PlatformNetwork, PlatformNetworkPurpose, PlatformNetworkReport,
    VlessTcpService, XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint, XhttpH1VlessApplication, XhttpVlessApplicationTermination,
};

use super::common::{
    self, Context, Control, Gauge, IO_TIMEOUT, LiveGuard, POLL_INTERVAL, RoundSummary, SLOW_CHUNK,
    SLOW_DELAY, Shape, TARGET_READY, VLESS_UUID, Variant, emit, failure,
};

fn blocking_capacity(context: &Context) -> usize {
    if context.phase == "measure"
        && matches!(
            context.config.ack_qualification,
            common::AckQualificationMode::Normal | common::AckQualificationMode::Shared
        )
    {
        // The diagnostic holds the entire READY cohort simultaneously. Each
        // unchanged default bridge needs two blocking workers; the ordinary
        // benchmark lets sessions complete while later ones are admitted.
        512.max(context.config.concurrency * 2 + 64)
    } else {
        512
    }
}

struct NeverResolver;
impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("the fixed IP-only H1 comparison must not perform DNS resolution")
    }
}

struct BenchmarkDialer {
    platform: PlatformNetwork,
    cancellation: CancellationToken,
    attempts: Arc<AtomicUsize>,
    fixture_io_timeout: Duration,
}
impl Dialer for BenchmarkDialer {
    type Connection = TcpStream;
    fn dial(&self, target: &Destination) -> Result<TcpStream, DialError> {
        let Host::Ip(ip) = target.host() else {
            return Err(DialError::new("comparison target must be an IP address"));
        };
        if target.network() != Network::Tcp || !ip.is_loopback() {
            return Err(DialError::new("comparison target must be loopback TCP"));
        }
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let socket = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                SocketAddr::new(*ip, target.port()),
                None,
                Instant::now() + IO_TIMEOUT,
                Duration::from_millis(20),
                &self.cancellation,
            )
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_read_timeout(Some(self.fixture_io_timeout))
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_write_timeout(Some(self.fixture_io_timeout))
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_nodelay(true)
            .map_err(|error| DialError::new(error.to_string()))?;
        Ok(socket)
    }
}

type BenchmarkService = VlessTcpService<NeverResolver, BenchmarkDialer, FirstAddress>;

fn service(
    platform: PlatformNetwork,
    cancellation: CancellationToken,
    attempts: Arc<AtomicUsize>,
    fixture_io_timeout: Duration,
) -> io::Result<Arc<BenchmarkService>> {
    let core = parse_core_config_json(&format!(r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{VLESS_UUID}","email":"h1-bench@example.com"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"direct","tag":"selected"}}]}}"#)).map_err(|error| failure(error.to_string()))?;
    VlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverResolver,
        BenchmarkDialer {
            platform,
            cancellation,
            attempts,
            fixture_io_timeout,
        },
        FirstAddress,
    )
    .map(Arc::new)
    .map_err(|error| failure(error.to_string()))
}

struct ApplicationResult {
    ordinal: usize,
    protocol_session_id: String,
    elapsed_us: u128,
    result: Result<XhttpVlessApplicationTermination, String>,
    timed_out: bool,
    handle_polls: Option<HandlePollCounts>,
}

#[derive(Clone, Copy, Default)]
struct HandlePollCounts {
    total: u64,
    pending: u64,
    ready: u64,
}

fn diagnostic_poll_counts() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("WENEED_H1_DIAGNOSTIC_POLLS").is_some_and(|value| value == "1")
    })
}

async fn observe_handle<F: Future>(
    future: F,
    enabled: bool,
    counts: &mut HandlePollCounts,
) -> F::Output {
    if !enabled {
        return future.await;
    }
    tokio::pin!(future);
    poll_fn(|context| {
        counts.total += 1;
        let result = future.as_mut().poll(context);
        if result.is_pending() {
            counts.pending += 1;
        } else {
            counts.ready += 1;
        }
        result
    })
    .await
}

#[derive(Default)]
struct ApplicationTotals {
    claimed: usize,
    completed: usize,
    cancelled: usize,
    blocked: usize,
    errors: usize,
    timeouts: usize,
    panics: usize,
    claim_errors: usize,
    claim_polls: usize,
    empty_claims: usize,
    claim_us: u128,
    ready_wait_us: Vec<u128>,
    diagnostic_polls: bool,
    polled_applications: usize,
    handle_polls: HandlePollCounts,
    absolute_claim_clock: bool,
    claim_late_ticks: usize,
    claim_lateness_max_us: u128,
}

impl ApplicationTotals {
    fn claim_clock_fields(&self) -> String {
        format!(
            "claim_clock={}|claim_late_ticks={}|claim_lateness_max_us={}",
            if self.absolute_claim_clock {
                "absolute_scheduled_1ms_v1"
            } else {
                "relative_sleep_legacy"
            },
            self.claim_late_ticks,
            self.claim_lateness_max_us
        )
    }
    fn poll_fields(&self) -> String {
        if !self.diagnostic_polls {
            return "handle_poll_counts=disabled|handle_poll_applications=not_observed|handle_poll_total=not_observed|handle_poll_pending=not_observed|handle_poll_ready=not_observed".to_owned();
        }
        format!(
            "handle_poll_counts=enabled|handle_poll_applications={}|handle_poll_total={}|handle_poll_pending={}|handle_poll_ready={}",
            self.polled_applications,
            self.handle_polls.total,
            self.handle_polls.pending,
            self.handle_polls.ready,
        )
    }
}

fn record_application(
    context: &Context,
    joined: Result<ApplicationResult, tokio::task::JoinError>,
    totals: &mut ApplicationTotals,
    gauge: &Gauge,
) {
    let previous_completed = totals.completed;
    match joined {
        Ok(attempt) => {
            if let Some(polls) = attempt.handle_polls {
                totals.polled_applications += 1;
                totals.handle_polls.total += polls.total;
                totals.handle_polls.pending += polls.pending;
                totals.handle_polls.ready += polls.ready;
            }
            let (status, detail) = match attempt.result {
                Ok(XhttpVlessApplicationTermination::EndOfStream) => {
                    totals.completed += 1;
                    ("eof", "none".to_owned())
                }
                Ok(XhttpVlessApplicationTermination::Cancelled) => {
                    totals.cancelled += 1;
                    ("cancelled", "none".to_owned())
                }
                Ok(XhttpVlessApplicationTermination::Blocked) => {
                    totals.blocked += 1;
                    ("blocked", "none".to_owned())
                }
                Err(error) if attempt.timed_out => {
                    totals.timeouts += 1;
                    ("timeout", common::field(&error))
                }
                Err(error) => {
                    totals.errors += 1;
                    ("error", common::field(&error))
                }
            };
            emit(
                context,
                "APPLICATION",
                &format!(
                    "claim_ordinal={}|protocol_session_id={}|status={status}|elapsed_us={}|detail={detail}",
                    attempt.ordinal, attempt.protocol_session_id, attempt.elapsed_us
                ),
            );
        }
        Err(error) => {
            totals.panics += 1;
            emit(
                context,
                "ERROR",
                &format!(
                    "stage=application-join|detail={}",
                    common::field(&error.to_string())
                ),
            );
        }
    }
    gauge.joined();
    if totals.completed != previous_completed
        && let Err(error) = common::memory_experiment::remote_progress(context, totals.completed)
    {
        totals.errors += 1;
        emit(
            context,
            "ERROR",
            &format!(
                "stage=memory-progress|detail={}",
                common::field(&error.to_string())
            ),
        );
    }
}

struct ServerOwner {
    runtime: tokio::runtime::Runtime,
    work: ServerWork,
}

struct ServerWork {
    platform: PlatformNetwork,
    dial_attempts: Arc<AtomicUsize>,
    service: Arc<BenchmarkService>,
    server: Arc<XhttpH1PacketServerEndpoint>,
    blocking: Arc<Gauge>,
    driver: Option<H1AsyncApplicationDriver>,
    applications: Arc<Gauge>,
    totals: ApplicationTotals,
    phase_started: Instant,
}

fn prepare_server(context: &Context, control: &Control) -> io::Result<ServerOwner> {
    let platform = common::platform();
    let dial_attempts = Arc::new(AtomicUsize::new(0));
    let service = service(
        platform.clone(),
        control.abort.clone(),
        Arc::clone(&dial_attempts),
        context.fixture_io_timeout(),
    )?;
    let placeholder = common::outbound(
        "127.0.0.1:1".parse().expect("fixed loopback address"),
        &context.config,
    );
    let xhttp = placeholder
        .stream()
        .expect("fixed stream plan")
        .xhttp()
        .expect("fixed XHTTP plan")
        .clone();
    let server = Arc::new(
        XhttpH1PacketApplicationRouter::spawn_endpoint_with_registry_policy(
            "127.0.0.1:0".parse().expect("fixed loopback address"),
            &xhttp,
            common::server_policy(&context.config),
            common::registry_policy(&context.config),
        )
        .map_err(|error| failure(error.to_string()))?,
    );
    let blocking = Arc::new(Gauge::default());
    let thread_start = Arc::clone(&blocking);
    let thread_stop = Arc::clone(&blocking);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(blocking_capacity(context))
        .enable_io()
        .enable_time()
        .thread_name("h1-application-blocking")
        .on_thread_start(move || thread_start.start())
        .on_thread_stop(move || {
            thread_stop.stop();
            thread_stop.joined();
        })
        .build()?;
    let driver = if context.config.variant == Variant::Async {
        Some(
            H1AsyncApplicationDriver::new(
                platform.clone(),
                H1AsyncApplicationPolicy::new(IO_TIMEOUT, common::DRAIN_TIMEOUT)
                    .map_err(|error| failure(error.to_string()))?,
            )
            .map_err(|error| failure(error.to_string()))?,
        )
    } else {
        None
    };
    let applications = Arc::new(Gauge::default());
    let totals = ApplicationTotals {
        diagnostic_polls: diagnostic_poll_counts(),
        ..ApplicationTotals::default()
    };
    let phase_started = Instant::now();
    Ok(ServerOwner {
        runtime,
        work: ServerWork {
            platform,
            dial_attempts,
            service,
            server,
            blocking,
            driver,
            applications,
            totals,
            phase_started,
        },
    })
}

#[allow(
    dead_code,
    reason = "used by the direct-API benchmark sharing this module"
)]
pub fn run_server(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
) -> io::Result<RoundSummary> {
    run_server_with_claim_clock(context, control, ready, false)
}

#[cfg(feature = "experimental-h1-async-socks")]
#[allow(dead_code, reason = "used by the SOCKS benchmark sharing this module")]
pub fn run_server_socks(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
) -> io::Result<RoundSummary> {
    run_server_with_claim_clock(context, control, ready, true)
}

fn run_server_with_claim_clock(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
    absolute_claim_clock: bool,
) -> io::Result<RoundSummary> {
    let ServerOwner { runtime, mut work } = prepare_server(context, control)?;
    work.totals.absolute_claim_clock = absolute_claim_clock;
    #[cfg(feature = "experimental-h1-async-client")]
    let diagnostics = server_diagnostics::ServerDiagnostics::prepare(&work.server, context)?;
    ready
        .send(Ok(work.server.local_address()))
        .map_err(|_| failure("supervisor dropped ready receiver"))?;
    runtime.block_on(work.run(context, control));
    let shutdown_started = Instant::now();
    drop(runtime);
    let summary = work.finish(context, control, shutdown_started)?;
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(diagnostics) = diagnostics {
        diagnostics.finish(context)?;
    }
    Ok(summary)
}

impl ServerWork {
    async fn run(&mut self, context: &Context, control: &Control) {
        let mut tasks = JoinSet::new();
        let mut forced = false;
        let mut claim_ticks = self.totals.absolute_claim_clock.then(|| {
            let mut ticks =
                tokio::time::interval_at((Instant::now() + POLL_INTERVAL).into(), POLL_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
            ticks
        });
        while self.totals.claimed < context.config.sessions() {
            tokio::select! {
                () = control.abort.cancelled() => { self.server.force_shutdown(); forced = true; break; }
                () = control.drain.cancelled() => break,
                scheduled = async {
                    if let Some(ticks) = &mut claim_ticks { Some(ticks.tick().await.into_std()) }
                    else { sleep(POLL_INTERVAL).await; None }
                } => {
                    // SOCKS uses one claim per absolute scheduled tick for both
                    // client modes. Empty ticks are consumed, never banked.
                    // Late OS wakes may process past ticks in a burst; their
                    // actual times and lateness stay explicit in the raw log.
                    if !self.claim(context, control, &mut tasks, scheduled) { break; }
                    while let Some(joined) = tasks.try_join_next() {
                        record_application(context, joined, &mut self.totals, &self.applications);
                    }
                }
            }
        }
        while !tasks.is_empty() {
            tokio::select! {
                () = control.abort.cancelled(), if !forced => { self.server.force_shutdown(); forced = true; }
                joined = tasks.join_next() => if let Some(joined) = joined {
                    record_application(context, joined, &mut self.totals, &self.applications);
                },
            }
        }
        let totals = &self.totals;
        emit(
            context,
            "WORKLOAD_DONE",
            &format!(
                "claimed={}|completed={}|cancelled={}|blocked={}|errors={}|timeouts={}|panics={}",
                totals.claimed,
                totals.completed,
                totals.cancelled,
                totals.blocked,
                totals.errors,
                totals.timeouts,
                totals.panics
            ),
        );
        control.drain.cancelled().await;
        if control.abort.is_cancelled() && !forced {
            self.server.force_shutdown();
        }
    }

    fn claim(
        &mut self,
        context: &Context,
        control: &Control,
        tasks: &mut JoinSet<ApplicationResult>,
        scheduled: Option<Instant>,
    ) -> bool {
        self.totals.claim_polls += 1;
        let claim_started = Instant::now();
        let lateness = scheduled.map(|at| claim_started.saturating_duration_since(at));
        if let Some(lateness) = lateness {
            self.totals.claim_late_ticks += usize::from(lateness >= POLL_INTERVAL);
            self.totals.claim_lateness_max_us =
                self.totals.claim_lateness_max_us.max(lateness.as_micros());
        }
        let next = self.server.take_ready_vless_application();
        let claim_us = claim_started.elapsed().as_micros();
        self.totals.claim_us += claim_us;
        match next {
            Ok(Some(application)) => {
                self.totals.claimed += 1;
                let ordinal = self.totals.claimed;
                let ready_wait = application.experimental_ready_wait();
                if let Some(wait) = ready_wait {
                    self.totals.ready_wait_us.push(wait.as_micros());
                }
                let ready_wait_us = ready_wait.map_or_else(
                    || "unavailable".to_owned(),
                    |wait| wait.as_micros().to_string(),
                );
                let protocol_session_id = application
                    .experimental_session_id()
                    .unwrap_or("unavailable")
                    .to_owned();
                emit(
                    context,
                    "CLAIM",
                    &format!(
                        "claim_ordinal={ordinal}|protocol_session_id={protocol_session_id}|claim_call_us={claim_us}|ready_wait_us={ready_wait_us}|registered_sessions={}|application_tasks_live={}|blocking_threads_live={}|since_prepare_us={}|claim_tick_index={}|claim_scheduled_us={}|claim_started_us={}|claim_lateness_us={}",
                        self.server.session_count(),
                        self.applications.live.load(Ordering::SeqCst),
                        self.blocking.live.load(Ordering::SeqCst),
                        self.phase_started.elapsed().as_micros(),
                        self.totals.claim_polls,
                        scheduled.map_or_else(
                            || "unavailable".to_owned(),
                            |at| at
                                .duration_since(context.config.epoch)
                                .as_micros()
                                .to_string()
                        ),
                        claim_started
                            .duration_since(context.config.epoch)
                            .as_micros(),
                        lateness.map_or_else(
                            || "unavailable".to_owned(),
                            |late| late.as_micros().to_string()
                        )
                    ),
                );
                self.spawn_application(
                    context,
                    control,
                    application,
                    ordinal,
                    protocol_session_id,
                    tasks,
                );
            }
            Ok(None) => self.totals.empty_claims += 1,
            Err(error) => {
                self.totals.claim_errors += 1;
                emit(
                    context,
                    "ERROR",
                    &format!(
                        "stage=application-claim|detail={}",
                        common::field(&error.to_string())
                    ),
                );
                return false;
            }
        }
        true
    }

    fn spawn_application(
        &self,
        context: &Context,
        control: &Control,
        application: XhttpH1VlessApplication,
        ordinal: usize,
        protocol_session_id: String,
        tasks: &mut JoinSet<ApplicationResult>,
    ) {
        let service = Arc::clone(&self.service);
        let gauge = Arc::clone(&self.applications);
        let variant = context.config.variant;
        let task_driver = self.driver.clone();
        let cancellation = control.abort.clone();
        let diagnostic_polls = self.totals.diagnostic_polls;
        let fixture_timeout = context.fixture_io_timeout();
        tasks.spawn(async move {
            let _live = LiveGuard::new(gauge);
            let started = Instant::now();
            let operation = Box::pin(async {
                match variant {
                    Variant::Baseline => service
                        .handle_xhttp_h1_application(application)
                        .await
                        .map_err(|error| error.to_string()),
                    Variant::Async => task_driver
                        .expect("explicit async driver is constructed")
                        .handle(service, application, cancellation)
                        .await
                        .map_err(|error| error.to_string()),
                }
            });
            // Counts stay local to this application; no per-poll atomics,
            // logging, or replacement waker changes the work being observed.
            // Baseline handle polls do not include its blocking worker's work.
            let mut polls = HandlePollCounts::default();
            let result = timeout(
                fixture_timeout,
                observe_handle(operation, diagnostic_polls, &mut polls),
            )
            .await;
            ApplicationResult {
                ordinal,
                protocol_session_id,
                elapsed_us: started.elapsed().as_micros(),
                timed_out: result.is_err(),
                handle_polls: diagnostic_polls.then_some(polls),
                result: result.unwrap_or_else(|_| {
                    Err(format!(
                        "application exceeded the existing {}s fixture deadline",
                        fixture_timeout.as_secs()
                    ))
                }),
            }
        });
    }

    fn finish(
        self,
        context: &Context,
        control: &Control,
        shutdown_started: Instant,
    ) -> io::Result<RoundSummary> {
        let Self {
            platform,
            dial_attempts,
            service,
            server,
            blocking,
            driver,
            applications,
            totals,
            ..
        } = self;
        drop(service);
        let address = server.local_address();
        let server = match Arc::try_unwrap(server) {
            Ok(server) => server,
            Err(server) => {
                server.force_shutdown();
                return Err(failure(
                    "application owner retained server Arc after task joins",
                ));
            }
        };
        let report = server
            .shutdown()
            .map_err(|error| failure(error.to_string()))?;
        let snapshot = report.transport().snapshot();
        let shutdown_us = shutdown_started.elapsed().as_micros();
        let rebind = common::rebinds(address);
        let platform_report = platform.report();
        let attempts = dial_attempts.load(Ordering::SeqCst);
        let (driver_clean, driver_fields) = driver_summary(driver, context.config.sessions());
        Ok(ServerOutcome {
            platform,
            platform_report,
            applications,
            blocking,
            totals,
            report,
            snapshot,
            attempts,
            driver_clean,
            driver_fields,
            shutdown_us,
            rebind,
        }
        .summary(context, control))
    }
}

fn driver_summary(driver: Option<H1AsyncApplicationDriver>, sessions: usize) -> (bool, String) {
    let Some(driver) = driver else {
        return (true, "async_live_applications=not_applicable|async_peak_applications=not_applicable|async_active_relay_futures=not_applicable|async_peak_relay_futures=not_applicable|async_target_connect_attempts=not_applicable|async_target_connect_completed=not_applicable|async_target_connect_failed=not_applicable|async_read_wait_count=not_applicable|async_read_wait_nanos=not_applicable|async_write_wait_count=not_applicable|async_write_wait_nanos=not_applicable|async_setup_wait_count=not_applicable|async_setup_wait_nanos=not_applicable|async_close_count=not_applicable|async_close_nanos=not_applicable|async_cancelled=not_applicable|async_timeouts=not_applicable|async_completed=not_applicable|async_failed=not_applicable|async_bytes_up=not_applicable|async_bytes_down=not_applicable|async_active_actor_writes=not_applicable|async_peak_actor_writes=not_applicable|async_actor_write_pending_polls=not_applicable".to_owned());
    };
    let snapshot = driver.snapshot();
    let driver_clean = snapshot.live_applications == 0
        && snapshot.active_relay_futures == 0
        && snapshot.active_actor_writes == 0
        && snapshot.completed == sessions as u64
        && snapshot.failed == 0
        && snapshot.cancelled == 0
        && snapshot.timeouts == 0
        && snapshot.target_connect_attempts == sessions as u64
        && snapshot.target_connect_completed == sessions as u64
        && snapshot.target_connect_failed == 0;
    let driver_fields = format!(
        "async_live_applications={}|async_peak_applications={}|async_active_relay_futures={}|async_peak_relay_futures={}|async_target_connect_attempts={}|async_target_connect_completed={}|async_target_connect_failed={}|async_read_wait_count={}|async_read_wait_nanos={}|async_write_wait_count={}|async_write_wait_nanos={}|async_setup_wait_count={}|async_setup_wait_nanos={}|async_close_count={}|async_close_nanos={}|async_cancelled={}|async_timeouts={}|async_completed={}|async_failed={}|async_bytes_up={}|async_bytes_down={}|async_active_actor_writes={}|async_peak_actor_writes={}|async_actor_write_pending_polls={}",
        snapshot.live_applications,
        snapshot.peak_applications,
        snapshot.active_relay_futures,
        snapshot.peak_relay_futures,
        snapshot.target_connect_attempts,
        snapshot.target_connect_completed,
        snapshot.target_connect_failed,
        snapshot.read_wait_count,
        snapshot.read_wait_nanos,
        snapshot.write_wait_count,
        snapshot.write_wait_nanos,
        snapshot.setup_wait_count,
        snapshot.setup_wait_nanos,
        snapshot.close_count,
        snapshot.close_nanos,
        snapshot.cancelled,
        snapshot.timeouts,
        snapshot.completed,
        snapshot.failed,
        snapshot.bytes_up,
        snapshot.bytes_down,
        snapshot.active_actor_writes,
        snapshot.peak_actor_writes,
        snapshot.actor_write_pending_polls
    );
    (driver_clean, driver_fields)
}

struct ServerOutcome {
    platform: PlatformNetwork,
    platform_report: PlatformNetworkReport,
    applications: Arc<Gauge>,
    blocking: Arc<Gauge>,
    totals: ApplicationTotals,
    report: XhttpH1PacketEndpointReport,
    snapshot: H1ServerSnapshot,
    attempts: usize,
    driver_clean: bool,
    driver_fields: String,
    shutdown_us: u128,
    rebind: bool,
}

impl ServerOutcome {
    fn failure_count(&self) -> usize {
        self.totals.cancelled
            + self.totals.blocked
            + self.totals.errors
            + self.totals.timeouts
            + self.totals.panics
            + self.totals.claim_errors
    }

    fn clean(&self, context: &Context, control: &Control) -> bool {
        let transport = self.report.transport();
        let snapshot = self.snapshot;
        let attempts_clean = if context.config.variant == Variant::Baseline {
            self.attempts == context.config.sessions()
        } else {
            self.attempts == 0
        };
        !control.abort.is_cancelled()
            && self.totals.claimed == context.config.sessions()
            && self.totals.completed == context.config.sessions()
            && self.totals.ready_wait_us.len() == context.config.sessions()
            && self.failure_count() == 0
            && self.applications.clean()
            && self.blocking.clean()
            && attempts_clean
            && self.driver_clean
            && common::platform_clean(self.platform_report, 0, 0)
            && self.rebind
            && self.report.live_sessions() == 0
            && self.report.packet_backpressure().is_drained()
            && snapshot.lifecycle() == H1ServerLifecycle::Closed
            && snapshot.live_workers() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.accepted_connections() > 0
            && snapshot.accepted_connections() == snapshot.completed_connections()
            && snapshot.completed_requests() >= context.config.sessions() as u64 * 2
            && snapshot.accept_failures() == 0
            && snapshot.connection_panics() == 0
            && snapshot.forced_aborts() == 0
            && !transport.drain_timed_out()
            && !transport.report_threshold_exceeded()
    }

    fn summary(self, context: &Context, control: &Control) -> RoundSummary {
        let Self {
            platform,
            applications,
            blocking,
            totals,
            report,
            attempts,
            driver_fields,
            shutdown_us,
            rebind,
            ..
        } = &self;
        let transport = report.transport();
        let snapshot = self.snapshot;
        let poll_fields = totals.poll_fields();
        let claim_clock_fields = totals.claim_clock_fields();
        let blocking_capacity = blocking_capacity(context);
        let packet_wait_fields = packet_backpressure_fields(report.packet_backpressure());
        RoundSummary {
            clean: self.clean(context, control),
            success: totals.completed,
            failure: self.failure_count(),
            extra: format!(
                "{}|{}|{}|{}|{driver_fields}|{poll_fields}|{claim_clock_fields}|{packet_wait_fields}|claimed={}|application_cancelled={}|application_blocked={}|application_errors={}|application_timeouts={}|application_panics={}|claim_errors={}|claim_polls={}|empty_claims={}|claim_call_us={}|baseline_dial_attempts={attempts}|shutdown_us={shutdown_us}|listener_rebind={rebind}|server_live_sessions={}|server_lifecycle={:?}|server_live_workers={}|server_live_connections={}|server_live_requests={}|server_accepted_connections={}|server_completed_connections={}|server_completed_requests={}|server_peak_connections={}|server_accept_failures={}|server_connection_panics={}|server_forced_aborts={}|server_bytes_read={}|server_bytes_written={}|server_drain_timed_out={}|server_report_threshold_exceeded={}|claim_interval_ms=1|claim_max_per_tick=1|target_dial_scope=actual_vless_ip_and_port|target_dial_policy=platform_freedom_tcp_30s|server_blocking_threads_capacity={blocking_capacity}",
                applications.fields("application_tasks"),
                blocking.fields("application_blocking_threads"),
                common::platform_fields(platform),
                common::latency_fields("ready_wait", &totals.ready_wait_us),
                totals.claimed,
                totals.cancelled,
                totals.blocked,
                totals.errors,
                totals.timeouts,
                totals.panics,
                totals.claim_errors,
                totals.claim_polls,
                totals.empty_claims,
                totals.claim_us,
                report.live_sessions(),
                snapshot.lifecycle(),
                snapshot.live_workers(),
                snapshot.live_connections(),
                snapshot.live_requests(),
                snapshot.accepted_connections(),
                snapshot.completed_connections(),
                snapshot.completed_requests(),
                snapshot.peak_connections(),
                snapshot.accept_failures(),
                snapshot.connection_panics(),
                snapshot.forced_aborts(),
                snapshot.bytes_read(),
                snapshot.bytes_written(),
                transport.drain_timed_out(),
                transport.report_threshold_exceeded()
            ),
        }
    }
}
fn packet_backpressure_fields(value: weneed_runtime::H1PacketBackpressureSnapshot) -> String {
    format!(
        "server_packet_waits_started={}|server_packet_waits_admitted={}|server_packet_waits_failed_or_dropped={}|server_packet_waiters_live={}|server_packet_waiters_peak={}|server_packet_wait_payload_live_bytes={}|server_packet_wait_payload_peak_bytes={}|server_packet_wait_payload_capacity_live_bytes={}|server_packet_wait_payload_capacity_peak_bytes={}|server_packet_wait_total_ns={}|server_packet_wait_max_ns={}|server_packet_wait_payload_scope=original_request_collected_vec_only_headers_codec_and_future_in_existing_http_owners",
        value.waits_started,
        value.waits_admitted,
        value.waits_failed_or_dropped,
        value.live_waiters,
        value.peak_waiters,
        value.live_payload_bytes,
        value.peak_payload_bytes,
        value.live_payload_capacity_bytes,
        value.peak_payload_capacity_bytes,
        value.total_wait_nanos,
        value.max_wait_nanos,
    )
}

struct TargetResult {
    sequence: usize,
    shape: Shape,
    hash: String,
    download_hash: Option<String>,
    elapsed_us: u128,
}

async fn target_exchange(
    mut socket: AsyncTcpStream,
    bytes: usize,
    download_bytes: usize,
    identities: &BTreeMap<String, usize>,
    seen: &Mutex<BTreeSet<usize>>,
    profile: common::Profile,
) -> io::Result<TargetResult> {
    let started = Instant::now();
    socket.set_nodelay(true)?;
    socket.write_all(TARGET_READY).await?;
    socket.flush().await?;
    let mut payload = vec![0_u8; bytes];
    socket.read_exact(&mut payload).await?;
    let hash = common::hash(&payload);
    let sequence = *identities
        .get(&hash)
        .ok_or_else(|| failure(format!("unexpected target payload sha256={hash}")))?;
    let shape = Shape::for_sequence(profile, sequence);
    if payload != common::payload(sequence, bytes, shape) {
        return Err(failure(
            "target exact payload mismatch after identity lookup",
        ));
    }
    if !seen
        .lock()
        .map_err(|_| failure("target sequence owner poisoned"))?
        .insert(sequence)
    {
        return Err(failure(format!("duplicate target sequence {sequence}")));
    }
    let download =
        (download_bytes != bytes).then(|| common::payload(sequence, download_bytes, shape));
    let response = download.as_ref().unwrap_or(&payload);
    let download_hash = download.as_ref().map(|data| common::hash(data));
    if shape == Shape::Long {
        sleep(Duration::from_millis(250)).await;
    }
    if shape.slow_download() {
        for chunk in response.chunks(SLOW_CHUNK) {
            socket.write_all(chunk).await?;
            socket.flush().await?;
            sleep(SLOW_DELAY).await;
        }
    } else {
        socket.write_all(response).await?;
    }
    socket.flush().await?;
    socket.shutdown().await?;
    Ok(TargetResult {
        sequence,
        shape,
        hash,
        download_hash,
        elapsed_us: started.elapsed().as_micros(),
    })
}

fn target_identities(context: &Context) -> io::Result<Arc<BTreeMap<String, usize>>> {
    let mut identities = BTreeMap::new();
    for sequence in 0..context.config.sessions() {
        let payload = common::payload(
            sequence,
            context.config.payload_bytes,
            Shape::for_sequence(context.config.profile, sequence),
        );
        if identities
            .insert(common::hash(&payload), sequence)
            .is_some()
        {
            return Err(failure("target fixture payload identities are not unique"));
        }
    }

    Ok(Arc::new(identities))
}

#[derive(Default)]
struct TargetTotals {
    accepted: usize,
    completed: usize,
    errors: usize,
    timeouts: usize,
    panics: usize,
}

type TargetOutcome = Result<io::Result<TargetResult>, tokio::time::error::Elapsed>;

fn record_target(
    context: &Context,
    joined: Result<TargetOutcome, tokio::task::JoinError>,
    totals: &mut TargetTotals,
    gauge: &Gauge,
) {
    let previous_completed = totals.completed;
    match joined {
        Ok(Ok(Ok(result))) => {
            totals.completed += 1;
            let hashes = result
                .download_hash
                .as_ref()
                .map_or_else(String::new, |hash| {
                    format!("|upload_sha256={}|download_sha256={hash}", result.hash)
                });
            emit(
                context,
                "SESSION",
                &format!(
                    "sequence={}|wave={}|shape={}|clean=true|bytes_read={}|bytes_written={}|payload_sha256={}|elapsed_us={}|target_write_shutdown=true{hashes}",
                    result.sequence,
                    context.config.sequence_wave(result.sequence),
                    result.shape.name(),
                    context.config.payload_bytes,
                    context.config.download_bytes + TARGET_READY.len(),
                    result.hash,
                    result.elapsed_us
                ),
            );
        }
        Ok(Ok(Err(error))) => {
            totals.errors += 1;
            emit(
                context,
                "SESSION",
                &format!(
                    "sequence=unavailable|clean=false|stage=target-io|io_kind={:?}|raw_os_error={}|detail={}",
                    error.kind(),
                    error
                        .raw_os_error()
                        .map_or_else(|| "none".to_owned(), |value| value.to_string()),
                    common::field(&error.to_string())
                ),
            );
        }
        Ok(Err(_)) => {
            totals.timeouts += 1;
            emit(
                context,
                "SESSION",
                &format!(
                    "sequence=unavailable|clean=false|stage=target-timeout|deadline_ms={}",
                    context.fixture_io_timeout().as_millis()
                ),
            );
        }
        Err(error) => {
            totals.panics += 1;
            emit(
                context,
                "ERROR",
                &format!(
                    "stage=target-task-join|detail={}",
                    common::field(&error.to_string())
                ),
            );
        }
    }

    gauge.joined();
    if totals.completed != previous_completed
        && let Err(error) = common::memory_experiment::remote_progress(context, totals.completed)
    {
        totals.errors += 1;
        emit(
            context,
            "ERROR",
            &format!(
                "stage=memory-progress|detail={}",
                common::field(&error.to_string())
            ),
        );
    }
}

pub fn run_target(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
) -> io::Result<RoundSummary> {
    let identities = target_identities(context)?;
    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    let listener = common::listener()?;
    let address = listener.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let listener = {
        let _entered = runtime.enter();
        TcpListener::from_std(listener)?
    };
    let gauge = Arc::new(Gauge::default());
    let mut totals = TargetTotals::default();
    ready
        .send(Ok(address))
        .map_err(|_| failure("supervisor dropped ready receiver"))?;
    runtime.block_on(async {
        let mut tasks = JoinSet::new();
        while totals.accepted < context.config.sessions() {
            let next = tokio::select! {
                () = control.abort.cancelled() => None,
                () = control.drain.cancelled() => None,
                joined = tasks.join_next(), if common::memory_experiment::enabled(context) && !tasks.is_empty() => {
                    if let Some(joined) = joined { record_target(context, joined, &mut totals, &gauge); }
                    continue;
                },
                result = listener.accept() => Some(result),
            };
            let Some(next) = next else { break; };
            match next {
                Ok((socket, _)) => {
                    totals.accepted += 1;
                    let identities = Arc::clone(&identities);
                    let seen = Arc::clone(&seen);
                    let gauge = Arc::clone(&gauge);
                    let cancellation = control.abort.clone();
                    let bytes = context.config.payload_bytes;
                    let download_bytes = context.config.download_bytes;
                    let profile = context.config.profile;
                    let fixture_timeout = context.fixture_io_timeout();
                    tasks.spawn(async move {
                        let _live = LiveGuard::new(gauge);
                        tokio::select! {
                            () = cancellation.cancelled() => Ok(Err(io::Error::new(io::ErrorKind::Interrupted, "target role aborted"))),
                            result = timeout(fixture_timeout, target_exchange(socket, bytes, download_bytes, &identities, &seen, profile)) => result,
                        }
                    });
                }
                Err(error) => { totals.errors += 1; emit(context, "ERROR", &format!("stage=target-accept|detail={}", common::field(&error.to_string()))); break; }
            }
        }
        drop(listener);
        while let Some(joined) = tasks.join_next().await {
            record_target(context, joined, &mut totals, &gauge);
        }
        let TargetTotals { accepted, completed, errors, timeouts, panics } = &totals;
        emit(context, "WORKLOAD_DONE", &format!("accepted={accepted}|completed={completed}|errors={errors}|timeouts={timeouts}|panics={panics}"));
        control.drain.cancelled().await;
    });
    let shutdown_started = Instant::now();
    drop(runtime);
    let shutdown_us = shutdown_started.elapsed().as_micros();
    let rebind = common::rebinds(address);
    target_summary(
        context,
        control,
        &totals,
        &gauge,
        &seen,
        shutdown_us,
        rebind,
    )
}

fn target_summary(
    context: &Context,
    control: &Control,
    totals: &TargetTotals,
    gauge: &Gauge,
    seen: &Mutex<BTreeSet<usize>>,
    shutdown_us: u128,
    rebind: bool,
) -> io::Result<RoundSummary> {
    let TargetTotals {
        accepted,
        completed,
        errors,
        timeouts,
        panics,
    } = *totals;
    let unique_sequences = seen
        .lock()
        .map_err(|_| failure("target sequence owner poisoned"))?
        .len();
    Ok(RoundSummary {
        clean: !control.abort.is_cancelled()
            && accepted == context.config.sessions()
            && completed == context.config.sessions()
            && unique_sequences == context.config.sessions()
            && errors == 0
            && timeouts == 0
            && panics == 0
            && gauge.clean()
            && rebind,
        success: completed,
        failure: errors + timeouts + panics,
        extra: format!(
            "{}|accepted={accepted}|completed={completed}|unique_sequences={unique_sequences}|errors={errors}|timeouts={timeouts}|panics={panics}|bytes_read={}|bytes_written={}|shutdown_us={shutdown_us}|listener_rebind={rebind}|target_listener_backlog=4096|target_content_check=sha256_identity_and_full_byte_equality",
            gauge.fields("target_tasks"),
            completed * context.config.payload_bytes,
            completed * (context.config.download_bytes + TARGET_READY.len())
        ),
    })
}

#[cfg(feature = "experimental-h1-async-socks")]
#[allow(
    dead_code,
    reason = "Only the explicit SOCKS cancellation role dispatch calls this module"
)]
#[path = "remote_fixture.rs"]
pub mod remote_fixture;
#[cfg(feature = "experimental-h1-async-socks")]
#[allow(
    unused_imports,
    reason = "The direct-API bench retains the original ordinary role entry points"
)]
pub use remote_fixture::{
    RemoteFixtureControl, run_server_controlled_cancel, run_target_controlled_cancel,
};
