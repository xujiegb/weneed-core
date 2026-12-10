// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit Core-owned native SOCKS listener. Read-only observers retain only
//! bounded numeric records; the external owner retains all runtime resources.

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{CoreConfigPlan, SocksAuthPlan};
use weneed_routing_core::{AddressSelector, Resolver};

use crate::VlessXhttpH1ResourceSnapshot;
use crate::core_host_native_dispatch::{
    NativeDispatcherReportSource, NativeSocksOutboundStarter, NativeSocksPrepareError,
    prepare_native_dispatch,
};
use crate::native_socks_frontend::{
    NativeFrontendAccounting, accept_native_sessions, drain_native_frontend,
};
pub use crate::native_socks_results::CoreNativeSocksMemorySnapshot;
use crate::native_socks_results::{RecordHeap, q2_snapshot, q2_take_batch, q2_try_push};
use crate::socks_async_auth::{
    SocksAsyncAuthObserver, SocksAsyncAuthOwner, SocksAsyncAuthReport, SocksAsyncAuthSnapshot,
};
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionReport};
use crate::tcp_outbound::classify_vless_prepare_error;
use crate::vless_xhttp_client::asynchronous::{NativeDriverObserver, NativeH1ResourceObserver};
use crate::{
    CoreHostPolicy, CoreVlessClientConfig, CoreVlessEndpointPrepareFailure, PlatformNetwork,
    SocksListenerBuildError, TcpDispatcherBuildError, TcpDispatcherReport, VlessXhttpH1AsyncDriver,
    VlessXhttpH1AsyncDriverReport, VlessXhttpH1AsyncDriverSnapshot,
    VlessXhttpH1AsyncEndpointReport, prepare_socks_listener,
};

const ENDPOINT_DRAIN_BUDGET: Duration = Duration::from_secs(5);
// Driver normal drain + abort drain are each five seconds. One further second
// covers fixed external joins; elapsed overruns are reported, never detached.
const TAIL_BUDGET: Duration = Duration::from_secs(16);

#[cfg(test)]
#[path = "unit_tests/core_host_native_memory_tests.rs"]
mod memory_tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreNativeSocksPrepareError {
    Unsupported(&'static str),
    Listener(SocksListenerBuildError),
    Dispatcher(TcpDispatcherBuildError),
    Endpoint {
        outbound_index: usize,
        failure: CoreVlessEndpointPrepareFailure,
    },
    Policy(&'static str),
}

impl fmt::Display for CoreNativeSocksPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(value) => write!(f, "native SOCKS unsupported: {value}"),
            Self::Policy(value) => write!(f, "native SOCKS policy: {value}"),
            Self::Listener(error) => error.fmt(f),
            Self::Dispatcher(error) => error.fmt(f),
            Self::Endpoint {
                outbound_index,
                failure,
            } => write!(f, "native SOCKS outbound {outbound_index}: {failure:?}"),
        }
    }
}
impl std::error::Error for CoreNativeSocksPrepareError {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreNativeSocksSnapshot {
    /// Actual natural downlink EOF observations, before upload-write join.
    pub downlink_eofs: usize,
    pub listener_alive: bool,
    pub owner_alive: bool,
    pub active_capacity: usize,
    pub handshake_capacity: usize,
    pub reserved_active: usize,
    pub reserved_handshakes: usize,
    pub active_permits_peak: usize,
    pub handshake_permits_peak: usize,
    pub accepted: usize,
    pub active: usize,
    pub active_peak: usize,
    pub handshakes: usize,
    pub handshake_peak: usize,
    pub sockets: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub tasks_joined: usize,
    pub frontend_tasks: usize,
    pub frontend_task_peak: usize,
    /// Actual bytes of concurrently allocated boxed session futures. This
    /// excludes their separately allocated protocol and handshake storage.
    pub session_future_bytes: usize,
    pub session_future_bytes_peak: usize,
    pub relay_socket_reads_pending: usize,
    pub relay_socket_writes_pending: usize,
    pub relay_socket_reads_pending_peak: usize,
    pub relay_socket_writes_pending_peak: usize,
    pub task_panics: usize,
    pub tasks_aborted: usize,
    pub accept_failures: usize,
    pub owner_panics: usize,
    pub records_dropped: usize,
    pub reports_completed: usize,
    pub blocked: usize,
    pub address_rejected: usize,
    pub cancelled: usize,
    pub packet_closed: usize,
    pub session_errors: usize,
    pub close_errors: usize,
    pub auth: SocksAsyncAuthSnapshot,
    pub driver: VlessXhttpH1AsyncDriverSnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreNativeSocksSessionRecord {
    pub id: usize,
    pub admitted_at: Instant,
    pub peer_addr: SocketAddr,
    pub report: AsyncSocksSessionReport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreNativeSocksReport {
    pub h1_resources: Option<VlessXhttpH1ResourceSnapshot>,
    pub snapshot: CoreNativeSocksSnapshot,
    pub dispatcher: TcpDispatcherReport,
    pub outbound_index: Option<usize>,
    pub endpoint_counters: crate::VlessXhttpH1AsyncCounters,
    pub exit_error: Option<io::ErrorKind>,
    pub driver_shutdown_error: Option<io::ErrorKind>,
    pub endpoint: Option<VlessXhttpH1AsyncEndpointReport>,
    pub driver: Option<VlessXhttpH1AsyncDriverReport>,
    pub auth: Option<SocksAsyncAuthReport>,
    pub shutdown_duration: Duration,
    pub frontend_drain: crate::DrainOutcome,
    pub endpoint_drain: crate::DrainOutcome,
    pub resource_cleanup_clean: bool,
    pub clean: bool,
}

struct ObservationState {
    snapshot: CoreNativeSocksSnapshot,
    records: Vec<CoreNativeSocksSessionRecord>,
    memory: CoreNativeSocksMemorySnapshot,
}

pub(crate) struct CoreNativeSocksObserver {
    state: Mutex<ObservationState>,
    stop_at: OnceLock<Instant>,
    driver: OnceLock<NativeDriverObserver>,
    auth: OnceLock<SocksAsyncAuthObserver>,
    h1_resources: OnceLock<NativeH1ResourceObserver>,
    #[cfg(test)]
    test_fault: Option<NativeCoreTestFault>,
}

impl CoreNativeSocksObserver {
    fn new(
        active: usize,
        handshakes: usize,
        #[cfg(test)] test_fault: Option<NativeCoreTestFault>,
    ) -> Self {
        let records = Vec::new();
        let memory = CoreNativeSocksMemorySnapshot {
            record_bytes: std::mem::size_of::<CoreNativeSocksSessionRecord>(),
            report_bytes: std::mem::size_of::<AsyncSocksSessionReport>(),
            observer_bytes: std::mem::size_of::<Self>(),
            observation_state_bytes: std::mem::size_of::<ObservationState>(),
            queue_limit: 2 * active,
            queue_initial_capacity_bytes: records.capacity()
                * std::mem::size_of::<CoreNativeSocksSessionRecord>(),
            queue_capacity_peak: records.capacity(),
            ..CoreNativeSocksMemorySnapshot::default()
        };
        Self {
            state: Mutex::new(ObservationState {
                snapshot: CoreNativeSocksSnapshot {
                    active_capacity: active,
                    handshake_capacity: handshakes,
                    ..CoreNativeSocksSnapshot::default()
                },
                records,
                memory,
            }),
            stop_at: OnceLock::new(),
            driver: OnceLock::new(),
            auth: OnceLock::new(),
            h1_resources: OnceLock::new(),
            #[cfg(test)]
            test_fault,
        }
    }
    fn update(&self, f: impl FnOnce(&mut CoreNativeSocksSnapshot)) {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot);
    }
    pub(crate) fn snapshot(&self) -> CoreNativeSocksSnapshot {
        let mut snapshot = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot;
        if let Some(driver) = self.driver.get().and_then(NativeDriverObserver::snapshot) {
            snapshot.driver = driver;
        }
        if let Some(auth) = self.auth.get().and_then(SocksAsyncAuthObserver::snapshot) {
            snapshot.auth = auth;
        }
        snapshot
    }

    pub(crate) fn h1_client_resources(&self) -> Option<VlessXhttpH1ResourceSnapshot> {
        self.h1_resources
            .get()
            .and_then(NativeH1ResourceObserver::snapshot)
    }
    pub(crate) fn memory_snapshot(&self) -> CoreNativeSocksMemorySnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q2_snapshot(&state.records, state.memory)
    }
    pub(crate) fn drain_sessions(&self) -> Vec<CoreNativeSocksSessionRecord> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ObservationState {
            records, memory, ..
        } = &mut *state;
        q2_take_batch(records, memory)
    }
    fn record(&self, record: CoreNativeSocksSessionRecord) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.reports_completed += 1;
        match record.report.result {
            Ok(crate::AsyncSocksSessionTermination::Blocked) => state.snapshot.blocked += 1,
            Ok(crate::AsyncSocksSessionTermination::AddressRejected) => {
                state.snapshot.address_rejected += 1;
            }
            Ok(crate::AsyncSocksSessionTermination::Cancelled) => state.snapshot.cancelled += 1,
            Ok(crate::AsyncSocksSessionTermination::PacketClosed { .. }) => {
                state.snapshot.packet_closed += 1;
            }
            Err(_) => state.snapshot.session_errors += 1,
        }
        state.snapshot.close_errors += usize::from(record.report.close_error.is_some());
        let limit = 2 * state.snapshot.active_capacity;
        let ObservationState {
            records, memory, ..
        } = &mut *state;
        let result = q2_try_push(records, memory, limit, record, |record| {
            let (string_len, string_capacity) = record
                .report
                .protocol_session_id
                .as_ref()
                .map_or((0, 0), |id| (id.len(), id.capacity()));
            RecordHeap {
                string_len,
                string_capacity,
            }
        });
        if result.is_err() {
            state.snapshot.records_dropped += 1;
        }
        // Preserve the original rejected-record drop order: the observation
        // mutex is released before the returned record and its String heap.
        drop(state);
        drop(result);
    }
    fn stopping(&self) -> Instant {
        *self.stop_at.get_or_init(Instant::now)
    }
}

impl NativeFrontendAccounting for CoreNativeSocksObserver {
    type Report = AsyncSocksSessionReport;

    fn permit_reserved(&self, handshake: bool) {
        self.update(|s| {
            if handshake {
                s.reserved_handshakes += 1;
                s.handshake_permits_peak = s
                    .handshake_permits_peak
                    .max(s.reserved_handshakes + s.handshakes);
            } else {
                s.reserved_active += 1;
                s.active_permits_peak = s.active_permits_peak.max(s.reserved_active + s.active);
            }
        });
    }
    fn permit_reservation_released(&self, handshake: bool) {
        self.update(|s| {
            if handshake {
                s.reserved_handshakes -= 1;
            } else {
                s.reserved_active -= 1;
            }
        });
    }
    fn session_admitted(&self) -> usize {
        let mut id = 0;
        self.update(|s| {
            s.accepted += 1;
            id = s.accepted;
            s.active += 1;
            s.active_peak = s.active_peak.max(s.active);
            s.handshakes += 1;
            s.handshake_peak = s.handshake_peak.max(s.handshakes);
            s.sockets += 1;
            s.tasks_started += 1;
        });
        id
    }
    fn handshake_released(&self) {
        self.update(|s| s.handshakes -= 1);
    }
    fn session_finished(&self) {
        self.update(|s| {
            s.active -= 1;
            s.sockets -= 1;
            s.tasks_finished += 1;
        });
    }
    fn session_future_started(&self, bytes: usize) {
        self.update(|s| {
            s.session_future_bytes += bytes;
            s.session_future_bytes_peak = s.session_future_bytes_peak.max(s.session_future_bytes);
        });
    }
    fn session_future_finished(&self, bytes: usize) {
        self.update(|s| s.session_future_bytes -= bytes);
    }
    fn observe_session(&self, event: AsyncSocksSessionEvent, _at: Instant) {
        match event {
            AsyncSocksSessionEvent::DownlinkEofObserved => {
                self.update(|s| s.downlink_eofs += 1);
            }
            AsyncSocksSessionEvent::RelaySocketReadPendingStarted => self.update(|s| {
                s.relay_socket_reads_pending += 1;
                s.relay_socket_reads_pending_peak = s
                    .relay_socket_reads_pending_peak
                    .max(s.relay_socket_reads_pending);
            }),
            AsyncSocksSessionEvent::RelaySocketReadPendingFinished => {
                self.update(|s| s.relay_socket_reads_pending -= 1);
            }
            AsyncSocksSessionEvent::RelaySocketWritePendingStarted => self.update(|s| {
                s.relay_socket_writes_pending += 1;
                s.relay_socket_writes_pending_peak = s
                    .relay_socket_writes_pending_peak
                    .max(s.relay_socket_writes_pending);
            }),
            AsyncSocksSessionEvent::RelaySocketWritePendingFinished => {
                self.update(|s| s.relay_socket_writes_pending -= 1);
            }
            _ => {}
        }
    }
    fn frontend_joined(&self, result: Result<(), tokio::task::JoinError>) {
        self.update(|s| {
            s.tasks_joined += 1;
            s.frontend_tasks -= 1;
            if let Err(error) = result {
                s.task_panics += usize::from(error.is_panic());
                s.tasks_aborted += usize::from(error.is_cancelled());
            }
        });
    }
    fn frontend_population(&self, len: usize) {
        self.update(|s| {
            s.frontend_tasks = len;
            s.frontend_task_peak = s.frontend_task_peak.max(s.frontend_tasks);
        });
    }
    fn accept_failed(&self) {
        self.update(|s| s.accept_failures += 1);
    }
    fn record_session(
        &self,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        report: Self::Report,
    ) {
        self.record(CoreNativeSocksSessionRecord {
            id,
            admitted_at,
            peer_addr,
            report,
        });
    }
    #[cfg(test)]
    fn before_session(&self, id: usize) {
        assert_ne!(
            self.test_fault,
            Some(NativeCoreTestFault::SessionPanic(id)),
            "injected single native SOCKS session panic"
        );
    }
}

pub(crate) struct PreparedNativeCore {
    config: Arc<CoreConfigPlan>,
    bind_addr: SocketAddr,
    policy: CoreHostPolicy,
    outbound: Box<dyn NativeSocksOutboundStarter>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    #[cfg(test)]
    test_fault: Option<NativeCoreTestFault>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeCoreTestFault {
    AfterDriver,
    AfterAuth,
    AfterEndpoint,
    AfterBind,
    SessionPanic(usize),
}

#[cfg(test)]
fn test_start_fault(observer: &CoreNativeSocksObserver, phase: NativeCoreTestFault) {
    assert_ne!(
        observer.test_fault,
        Some(phase),
        "injected native owner startup failure"
    );
}

impl PreparedNativeCore {
    #[cfg(test)]
    pub(crate) fn set_test_fault(&mut self, fault: NativeCoreTestFault) {
        self.test_fault = Some(fault);
    }
    pub(crate) fn prepare<R, S>(
        config: CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: &CoreVlessClientConfig,
    ) -> Result<Self, CoreNativeSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        if config.inbounds().len() != 1 {
            return Err(CoreNativeSocksPrepareError::Unsupported("inbound count"));
        }
        let config = Arc::new(config);
        let bind_addr = prepare_socks_listener(Arc::clone(&config), 0)
            .map_err(CoreNativeSocksPrepareError::Listener)?
            .bind_addr();
        if !bind_addr.is_ipv4() || !bind_addr.ip().is_loopback() {
            return Err(CoreNativeSocksPrepareError::Unsupported(
                "non-IPv4-loopback listener",
            ));
        }
        if policy.shutdown_timeout()
            < policy
                .listener()
                .shutdown_timeout()
                .saturating_add(TAIL_BUDGET)
        {
            return Err(CoreNativeSocksPrepareError::Policy(
                "Core shutdown must cover listener drain plus 16 seconds of endpoint/driver/join cleanup",
            ));
        }
        let outbound = prepare_native_dispatch(
            &config,
            resolver,
            selector,
            platform,
            client.endpoint_policy(),
            policy.connect_poll_interval(),
            client.h1_ack_qualification().cloned(),
        )
        .map_err(|error| match error {
            NativeSocksPrepareError::Dispatcher(error) => {
                CoreNativeSocksPrepareError::Dispatcher(error)
            }
            NativeSocksPrepareError::Unsupported(value) => {
                CoreNativeSocksPrepareError::Unsupported(value)
            }
            NativeSocksPrepareError::Endpoint {
                outbound_index,
                error,
            } => CoreNativeSocksPrepareError::Endpoint {
                outbound_index,
                failure: classify_vless_prepare_error(&error),
            },
        })?;
        let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(&config);
        Ok(Self {
            config,
            bind_addr,
            policy,
            outbound,
            resource_budgets,
            #[cfg(test)]
            test_fault: None,
        })
    }
    pub(crate) fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub(crate) fn start(
        self,
        parent: CancellationToken,
    ) -> Result<NativeCoreService, CoreNativeSocksStartError> {
        let observer = Arc::new(CoreNativeSocksObserver::new(
            self.policy.listener().max_active_sessions(),
            self.policy.listener().max_pending_handshakes(),
            #[cfg(test)]
            self.test_fault,
        ));
        let stop = CancellationToken::new();
        let owned_stop = stop.clone();
        let accept_stop = crate::core_host::AcceptStopSignal::new();
        let owned_accept_stop = accept_stop.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owned_finished = Arc::clone(&finished);
        let owned_observer = Arc::clone(&observer);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("weneed-socks-native".to_owned())
            .spawn(move || {
                struct ExitGuard(
                    Arc<std::sync::atomic::AtomicBool>,
                    crate::core_host::AcceptStopSignal,
                );
                impl Drop for ExitGuard {
                    fn drop(&mut self) {
                        self.0.store(true, std::sync::atomic::Ordering::Release);
                        self.1.mark_stopped();
                    }
                }
                let _exit_guard = ExitGuard(owned_finished, owned_accept_stop.clone());
                run_owner(
                    self,
                    &parent,
                    &owned_stop,
                    &owned_accept_stop,
                    &owned_observer,
                    &ready,
                )
            });
        let worker = match worker {
            Ok(worker) => worker,
            Err(error) => {
                let mut report = empty_report(&observer);
                // No owner thread was created, so no runtime or socket could
                // have been acquired. Unexpected join panics use the unknown
                // (non-clean) empty report instead.
                report.resource_cleanup_clean = true;
                return Err(start_error(error.kind(), &observer, Box::new(report)));
            }
        };
        match started.recv() {
            Ok(Ok(report_source)) => Ok(NativeCoreService {
                stop,
                accept_stop,
                finished,
                observer,
                report_source,
                worker: Some(worker),
            }),
            outcome => {
                stop.cancel();
                observer.stopping();
                let kind = match outcome {
                    Ok(Err(kind)) => kind,
                    _ => io::ErrorKind::Other,
                };
                let report = worker.join().unwrap_or_else(|_| {
                    observer.update(|s| s.owner_panics += 1);
                    empty_report(&observer)
                });
                Err(start_error(kind, &observer, Box::new(report)))
            }
        }
    }
}

pub(crate) struct CoreNativeSocksStartError {
    pub(crate) kind: io::ErrorKind,
    pub(crate) report: Box<CoreNativeSocksReport>,
    pub(crate) shutdown_started_at: Instant,
}
fn start_error(
    kind: io::ErrorKind,
    observer: &CoreNativeSocksObserver,
    report: Box<CoreNativeSocksReport>,
) -> CoreNativeSocksStartError {
    CoreNativeSocksStartError {
        kind,
        report,
        shutdown_started_at: observer.stopping(),
    }
}
fn empty_report(observer: &CoreNativeSocksObserver) -> CoreNativeSocksReport {
    CoreNativeSocksReport {
        h1_resources: None,
        snapshot: observer.snapshot(),
        dispatcher: TcpDispatcherReport::default(),
        outbound_index: None,
        endpoint_counters: crate::VlessXhttpH1AsyncCounters::default(),
        exit_error: None,
        driver_shutdown_error: None,
        endpoint: None,
        driver: None,
        auth: None,
        shutdown_duration: Duration::ZERO,
        frontend_drain: crate::DrainOutcome::Completed,
        endpoint_drain: crate::DrainOutcome::Completed,
        resource_cleanup_clean: false,
        clean: false,
    }
}

pub(crate) struct NativeCoreService {
    stop: CancellationToken,
    accept_stop: crate::core_host::AcceptStopSignal,
    finished: Arc<std::sync::atomic::AtomicBool>,
    observer: Arc<CoreNativeSocksObserver>,
    report_source: Arc<dyn NativeDispatcherReportSource>,
    worker: Option<JoinHandle<CoreNativeSocksReport>>,
}
impl NativeCoreService {
    pub(crate) fn stop_accepting_handle(&self) -> impl Fn() + Send + Sync + 'static {
        let signal = self.accept_stop.clone();
        let finished = Arc::clone(&self.finished);
        move || {
            signal.trigger_and_wait(|| finished.load(std::sync::atomic::Ordering::Acquire));
        }
    }

    pub(crate) fn request_shutdown(&self) {
        self.observer.stopping();
        self.stop.cancel();
    }
    pub(crate) fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }
    pub(crate) fn report_source(&self) -> Arc<dyn NativeDispatcherReportSource> {
        Arc::clone(&self.report_source)
    }
    pub(crate) fn observer(&self) -> Arc<CoreNativeSocksObserver> {
        Arc::clone(&self.observer)
    }
    pub(crate) fn shutdown(mut self) -> CoreNativeSocksReport {
        self.finish()
    }
    fn finish(&mut self) -> CoreNativeSocksReport {
        self.request_shutdown();
        self.worker.take().map_or_else(
            || empty_report(&self.observer),
            |worker| {
                worker.join().unwrap_or_else(|_| {
                    self.observer.update(|s| s.owner_panics += 1);
                    empty_report(&self.observer)
                })
            },
        )
    }
}
impl Drop for NativeCoreService {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _report = self.finish();
        }
    }
}

type ReadySender = mpsc::SyncSender<Result<Arc<dyn NativeDispatcherReportSource>, io::ErrorKind>>;

#[allow(
    clippy::too_many_lines,
    reason = "One external owner retains resources across unwind and ordered cleanup"
)]
fn run_owner(
    prepared: PreparedNativeCore,
    parent: &CancellationToken,
    stop: &CancellationToken,
    accept_stop: &crate::core_host::AcceptStopSignal,
    observer: &Arc<CoreNativeSocksObserver>,
    ready: &ReadySender,
) -> CoreNativeSocksReport {
    observer.update(|s| s.owner_alive = true);
    let mut driver = None;
    let mut auth = None;
    let mut bundle = None;
    let mut frontend = None;
    let policy = prepared.policy;
    let result = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
        if parent.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let driver = &*driver.insert(VlessXhttpH1AsyncDriver::new(
            policy.listener().max_active_sessions(),
        )?);
        let _first_driver = observer.driver.set(driver.observer());
        #[cfg(test)]
        test_start_fault(observer, NativeCoreTestFault::AfterDriver);
        let frontend_ref = frontend.insert(driver.frontend_owner(policy.listener().max_active_sessions())?);
        let inbound = prepared
            .config
            .inbounds()
            .first()
            .and_then(weneed_config_adapter::InboundHandlerPlan::socks)
            .ok_or_else(|| io::Error::other("validated native SOCKS inbound missing"))?;
        if inbound.auth() == SocksAuthPlan::Password {
            let auth_owner = auth.insert(SocksAsyncAuthOwner::start(
                Arc::clone(&prepared.config),
                0,
                policy.listener().max_pending_handshakes(),
            )?);
            let _first_auth = observer.auth.set(auth_owner.handle().observer());
        }
        #[cfg(test)]
        test_start_fault(observer, NativeCoreTestFault::AfterAuth);
        let bundle = &*bundle.insert(
            prepared
                .outbound
                .start(driver)
                .map_err(|_| io::Error::other("native outbound startup failed"))?,
        );
        #[cfg(test)]
        test_start_fault(observer, NativeCoreTestFault::AfterEndpoint);
        let _first_resources = observer
            .h1_resources
            .set(bundle.endpoint.resource_observer());
        let listener = TcpListener::bind(prepared.bind_addr)?;
        listener.set_nonblocking(true)?;
        #[cfg(test)]
        test_start_fault(observer, NativeCoreTestFault::AfterBind);
        driver.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            if parent.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            observer.update(|s| {
                s.listener_alive = true;
                s.driver = driver.snapshot();
                s.auth = auth
                    .as_ref()
                    .map_or_else(SocksAsyncAuthSnapshot::default, |a| a.handle().snapshot());
            });
            ready
                .send(Ok(Arc::clone(&bundle.report)))
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            let listener_budget = prepared.resource_budgets.new_inbound_listener_budget();
            accept_native_sessions(
                listener,
                prepared.config,
                policy,
                Arc::clone(&bundle.dispatcher),
                auth.as_ref().map(SocksAsyncAuthOwner::handle),
                Arc::clone(&prepared.resource_budgets),
                Some(listener_budget),
                parent,
                stop,
                accept_stop,
                Some(Box::new({
                    let obs = Arc::clone(observer);
                    move || obs.update(|s| s.listener_alive = false)
                })),
                observer,
                frontend_ref,
            )
            .await
        })
    }));
    let shutdown_started = observer.stopping();
    stop.cancel();
    observer.update(|s| s.listener_alive = false);
    let failure = match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.kind()),
        Err(_) => {
            observer.update(|s| s.owner_panics += 1);
            Some(io::ErrorKind::Other)
        }
    };
    let mut report = empty_report(observer);
    report.exit_error = failure;
    let had_driver = driver.is_some();
    let had_endpoint = bundle.is_some();
    if let Some(driver) = driver.as_mut() {
        if let Some(frontend) = frontend.as_mut() {
            report.frontend_drain = crate::DrainOutcome::from_timed_out(driver.block_on(async {
                if tokio::time::timeout(
                    policy.listener().shutdown_timeout(),
                    drain_native_frontend(frontend, observer.as_ref()),
                )
                .await
                .is_ok()
                {
                    return false;
                }
                frontend.abort_all();
                drain_native_frontend(frontend, observer.as_ref()).await;
                true
            }));
        }
        drop(frontend);
        if let Some(bundle) = bundle.as_ref() {
            report.dispatcher = bundle.report.report();
            report.outbound_index = Some(bundle.outbound_index);
            match driver.block_on(async {
                tokio::time::timeout(ENDPOINT_DRAIN_BUDGET, bundle.endpoint.shutdown()).await
            }) {
                Ok(endpoint) => report.endpoint = Some(endpoint),
                Err(_) => report.endpoint_drain = crate::DrainOutcome::TimedOut,
            }
        }
        // Keep endpoint identity alive until the driver's managed cleanup has
        // consumed it, including a timed-out endpoint shutdown future.
        match driver.shutdown() {
            Ok(result) => report.driver = Some(result),
            Err(error) => report.driver_shutdown_error = Some(error.kind()),
        }
        observer.update(|s| s.driver = driver.snapshot());
    }
    if let Some(bundle) = bundle.as_ref() {
        report.endpoint_counters = bundle.endpoint.counters();
        report.h1_resources = bundle.endpoint.resource_observer().cache_terminal();
    }
    drop(bundle);
    if let Some(driver) = driver.as_ref() {
        observer.update(|s| s.driver = driver.snapshot());
    }
    if let Some(auth) = auth.as_mut() {
        let result = auth.shutdown();
        observer.update(|s| s.auth = result.snapshot);
        report.auth = Some(result);
    }
    observer.update(|s| s.owner_alive = false);
    report.snapshot = observer.snapshot();
    report.shutdown_duration = shutdown_started.elapsed();
    let s = report.snapshot;
    report.resource_cleanup_clean = !report.frontend_drain.timed_out()
        && !report.endpoint_drain.timed_out()
        && report.shutdown_duration <= policy.shutdown_timeout()
        && s.active == 0
        && s.handshakes == 0
        && s.sockets == 0
        && s.reserved_active == 0
        && s.reserved_handshakes == 0
        && s.tasks_started == s.tasks_finished
        && s.tasks_started == s.tasks_joined
        && s.frontend_tasks == 0
        && s.session_future_bytes == 0
        && s.relay_socket_reads_pending == 0
        && s.relay_socket_writes_pending == 0
        && (!had_driver
            || report.driver.is_some_and(|d| {
                d.snapshot.tasks == 0
                    && d.snapshot.sessions == 0
                    && d.snapshot.admissions == 0
                    && !d.snapshot.timer_helper_alive
                    && d.snapshot.cleanup_panics == 0
                    && d.snapshot.cleanup_failures == 0
                    && !d.external_shutdown_helper
            }))
        && (!had_endpoint
            || report.endpoint.is_some_and(|e| {
                e.sessions_remaining == 0
                    && e.connections_remaining == 0
                    && e.requests_remaining == 0
                    && e.pool_shutdown_overruns == 0
            }))
        && report.auth.is_none_or(|a| {
            !a.join_panicked
                && a.snapshot.worker_alive == 0
                && a.snapshot.queued == 0
                && a.snapshot.active == 0
        });
    report.clean = report.resource_cleanup_clean
        && failure.is_none()
        && s.task_panics == 0
        && s.tasks_aborted == 0
        && s.owner_panics == 0
        && report.auth.is_none_or(|a| a.snapshot.panics == 0);
    if let Some(kind) = failure {
        let _receiver_gone = ready.send(Err(kind));
    }
    report
}
