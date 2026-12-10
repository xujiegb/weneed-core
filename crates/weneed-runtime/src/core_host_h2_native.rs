// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit Core-owned native H2 SOCKS listener. Read-only observers retain only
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

use crate::core_host_h2_native_dispatch::{
    NativeH2SocksOutboundStarter, NativeH2SocksPrepareError, prepare_native_h2_dispatch,
};
use crate::native_socks_frontend::{
    NativeFrontendAccounting, accept_native_sessions, drain_native_frontend,
};
pub use crate::native_socks_results::CoreNativeSocksMemorySnapshot;
use crate::native_socks_results::{RecordHeap, q2_snapshot, q2_take_batch, q2_try_push};
use crate::socks_async_auth::{
    SocksAsyncAuthObserver, SocksAsyncAuthOwner, SocksAsyncAuthReport, SocksAsyncAuthSnapshot,
};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionEvent};
use crate::socks_h2_async_session::{AsyncH2SocksSessionReport, AsyncH2SocksSessionTermination};
use crate::socks_session::SocksSessionError;
use crate::tcp_dispatcher::{DispatcherCounters, TcpDispatchError};
use crate::tcp_outbound::classify_vless_prepare_error;
use crate::vless_xhttp_client::h2_asynchronous::{
    NativeDriverObserver, VlessXhttpH2AsyncCounters, VlessXhttpH2AsyncDriver,
    VlessXhttpH2AsyncDriverReport, VlessXhttpH2AsyncDriverSnapshot,
    VlessXhttpH2AsyncEndpointReport,
};

/// E3 observation-only label: maps the terminal session error to a bounded
/// category string. Pure read; never changes the error or the accounting.
fn diag_label_of_session_error(error: &AsyncSocksSessionError) -> String {
    match error {
        AsyncSocksSessionError::AuthenticationExecutor(kind) => {
            format!("session:auth_executor:{kind:?}")
        }
        AsyncSocksSessionError::Session(inner) => match inner {
            SocksSessionError::Handshake(_) => "session:handshake".to_string(),
            SocksSessionError::EstablishmentDeadlineOverflow => {
                "session:establishment_deadline".to_string()
            }
            SocksSessionError::LocalAddress { kind } => format!("session:local_address:{kind:?}"),
            SocksSessionError::ReplyTimeoutControl { kind, .. } => {
                format!("session:reply_timeout_control:{kind:?}")
            }
            SocksSessionError::ReplyWrite { kind, .. } => format!("session:reply_write:{kind:?}"),
            SocksSessionError::ReplyWriteZero { .. } => "session:reply_write_zero".to_string(),
            SocksSessionError::ReplyDeadlineExceeded { .. } => "session:reply_deadline".to_string(),
            SocksSessionError::ReplySocketControl { .. } => {
                "session:reply_socket_control".to_string()
            }
            SocksSessionError::ReplySocketRestoreFailed { .. } => {
                "session:reply_socket_restore".to_string()
            }
            SocksSessionError::Dispatch(dispatch) => {
                format!("session:dispatch:{}", diag_label_of_dispatch(*dispatch))
            }
            SocksSessionError::InitialPayloadTimeoutControl { kind, .. } => {
                format!("session:initial_payload_timeout_control:{kind:?}")
            }
            SocksSessionError::InitialPayloadWrite { kind, .. } => {
                format!("session:initial_payload_write:{kind:?}")
            }
            SocksSessionError::InitialPayloadWriteZero { .. } => {
                "session:initial_payload_write_zero".to_string()
            }
            SocksSessionError::RelaySocketControl { .. } => {
                "session:relay_socket_control".to_string()
            }
            SocksSessionError::RelayIo { kind, .. } => format!("session:relay_io:{kind:?}"),
            SocksSessionError::RelayWriteZero { .. } => "session:relay_write_zero".to_string(),
            SocksSessionError::RelayWorkerPanicked { .. } => {
                "session:relay_worker_panicked".to_string()
            }
            SocksSessionError::RelayAborted => "session:relay_aborted".to_string(),
        },
    }
}

fn diag_label_of_dispatch(error: TcpDispatchError) -> &'static str {
    match error {
        TcpDispatchError::InvalidDestination => "invalid_destination",
        TcpDispatchError::RouteRejected => "route_rejected",
        TcpDispatchError::RouteDropped => "route_dropped",
        TcpDispatchError::RouteReply => "route_reply",
        TcpDispatchError::DnsIntercept => "dns_interception",
        TcpDispatchError::EgressNat64Format => "egress_nat64_format",
        TcpDispatchError::RouteDns => "route_dns",
        TcpDispatchError::UnknownOutbound => "unknown_outbound",
        TcpDispatchError::DnsFailure => "dns_failure",
        TcpDispatchError::DnsNoAddress => "dns_no_address",
        TcpDispatchError::DnsContract => "dns_contract",
        TcpDispatchError::Cancelled => "cancelled",
        TcpDispatchError::DeadlineExceeded => "deadline_exceeded",
        TcpDispatchError::LogicalStreamLimit => "logical_stream_limit",
        TcpDispatchError::Platform(_) => "platform",
        TcpDispatchError::VlessEndpointUnavailable => "vless_endpoint_unavailable",
        TcpDispatchError::VlessEstablishment => "vless_establishment",
        TcpDispatchError::TrojanEndpointUnavailable => "trojan_endpoint_unavailable",
        TcpDispatchError::TrojanEstablishment => "trojan_establishment",
        TcpDispatchError::VmessEndpointUnavailable => "vmess_endpoint_unavailable",
        TcpDispatchError::VmessEstablishment => "vmess_establishment",
        TcpDispatchError::Internal => "internal",
        TcpDispatchError::SessionPreparation { .. } => "session_preparation",
    }
}

use crate::{
    CoreHostPolicy, CoreVlessClientConfig, CoreVlessEndpointPrepareFailure, PlatformNetwork,
    SocksListenerBuildError, TcpDispatcherBuildError, TcpDispatcherReport, prepare_socks_listener,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreNativeH2SocksPrepareError {
    Unsupported(&'static str),
    Listener(SocksListenerBuildError),
    Dispatcher(TcpDispatcherBuildError),
    Endpoint {
        outbound_index: usize,
        failure: CoreVlessEndpointPrepareFailure,
    },
    Policy(&'static str),
}

impl fmt::Display for CoreNativeH2SocksPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(value) => write!(f, "native H2 SOCKS unsupported: {value}"),
            Self::Policy(value) => write!(f, "native H2 SOCKS policy: {value}"),
            Self::Listener(error) => error.fmt(f),
            Self::Dispatcher(error) => error.fmt(f),
            Self::Endpoint {
                outbound_index,
                failure,
            } => write!(f, "native H2 SOCKS outbound {outbound_index}: {failure:?}"),
        }
    }
}
impl std::error::Error for CoreNativeH2SocksPrepareError {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoreNativeH2SocksSnapshot {
    /// Actual natural downlink EOF, independent of streaming upload completion.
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
    pub streaming_closed: usize,
    pub session_errors: usize,
    pub close_errors: usize,
    pub auth: SocksAsyncAuthSnapshot,
    pub driver: VlessXhttpH2AsyncDriverSnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreNativeH2SocksSessionRecord {
    pub id: usize,
    pub admitted_at: Instant,
    pub peer_addr: SocketAddr,
    pub report: AsyncH2SocksSessionReport,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreNativeH2SocksReport {
    pub snapshot: CoreNativeH2SocksSnapshot,
    pub dispatcher: TcpDispatcherReport,
    pub outbound_index: Option<usize>,
    pub endpoint_counters: VlessXhttpH2AsyncCounters,
    pub exit_error: Option<io::ErrorKind>,
    pub driver_shutdown_error: Option<io::ErrorKind>,
    pub endpoint: Option<VlessXhttpH2AsyncEndpointReport>,
    pub driver: Option<VlessXhttpH2AsyncDriverReport>,
    pub auth: Option<SocksAsyncAuthReport>,
    pub shutdown_duration: Duration,
    pub frontend_drain: crate::DrainOutcome,
    /// Core observation threshold; cleanup still joins every owner.
    pub shutdown_bound_exceeded: bool,
    pub resource_cleanup_clean: bool,
    pub clean: bool,
}

impl CoreNativeH2SocksReport {
    /// Keep startup/runtime primary errors separate from cleanup failures.
    pub(crate) fn cleanup_failed(&self) -> bool {
        !self.resource_cleanup_clean
            || self.frontend_drain.timed_out()
            || self.shutdown_bound_exceeded
            || self.driver_shutdown_error.is_some()
            || self.snapshot.task_panics != 0
            || self.snapshot.tasks_aborted != 0
            || self.driver.is_some_and(|driver| {
                driver.shutdown_bound_exceeded
                    || driver.external_shutdown_helper
                    || driver.snapshot.cleanup_panics != 0
                    || driver.snapshot.cleanup_failures != 0
            })
            || self.endpoint.as_ref().is_some_and(|endpoint| {
                endpoint.shutdown_bound_exceeded
                    || endpoint.close_errors != 0
                    || endpoint.parent.parent_panics != 0
                    || endpoint.parent.request_panics != 0
            })
            || self
                .auth
                .is_some_and(|auth| auth.join_panicked || auth.snapshot.panics != 0)
    }
}

struct ObservationState {
    snapshot: CoreNativeH2SocksSnapshot,
    records: Vec<CoreNativeH2SocksSessionRecord>,
    memory: CoreNativeSocksMemorySnapshot,
}

pub(crate) struct CoreNativeH2SocksObserver {
    #[cfg(test)]
    admission50: Arc<crate::core_h2_admission50::Probe>,
    state: Mutex<ObservationState>,
    stop_at: OnceLock<Instant>,
    driver: OnceLock<NativeDriverObserver>,
    auth: OnceLock<SocksAsyncAuthObserver>,
    #[cfg(test)]
    h2_ack_qualification: Option<crate::H2AckQualification>,
    #[cfg(test)]
    test_fault: Option<NativeH2CoreTestFault>,
    #[cfg(test)]
    test_reply_gate: Option<Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>>,
}

impl CoreNativeH2SocksObserver {
    #[cfg(test)]
    pub(crate) fn admission50_probe(
        &self,
        driver: bool,
    ) -> io::Result<Arc<crate::core_h2_admission50::Probe>> {
        let probe = if driver {
            self.driver
                .get()
                .ok_or_else(|| io::Error::other("driver not installed"))?
                .admission50_probe()?
        } else {
            self.admission50.clone()
        };
        probe.enable();
        Ok(probe)
    }
    #[cfg(test)]
    pub(crate) fn spawn_shared_pressure<F, T>(
        &self,
        factory: impl FnOnce(CancellationToken) -> F,
    ) -> io::Result<crate::vless_xhttp_client::h2_asynchronous::SharedPressureTask<T>>
    where
        F: std::future::Future<Output = io::Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        self.driver
            .get()
            .ok_or_else(|| io::Error::other("Core driver not installed"))?
            .spawn_shared_pressure(factory)
    }

    fn new(
        active: usize,
        handshakes: usize,
        #[cfg(test)] h2_ack_qualification: Option<crate::H2AckQualification>,
        #[cfg(test)] test_fault: Option<NativeH2CoreTestFault>,
        #[cfg(test)] test_reply_gate: Option<
            Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>,
        >,
    ) -> Self {
        let records = Vec::new();
        let memory = CoreNativeSocksMemorySnapshot {
            record_bytes: std::mem::size_of::<CoreNativeH2SocksSessionRecord>(),
            report_bytes: std::mem::size_of::<AsyncH2SocksSessionReport>(),
            observer_bytes: std::mem::size_of::<Self>(),
            observation_state_bytes: std::mem::size_of::<ObservationState>(),
            queue_limit: 2 * active,
            queue_initial_capacity_bytes: records.capacity()
                * std::mem::size_of::<CoreNativeH2SocksSessionRecord>(),
            queue_capacity_peak: records.capacity(),
            ..CoreNativeSocksMemorySnapshot::default()
        };
        Self {
            state: Mutex::new(ObservationState {
                snapshot: CoreNativeH2SocksSnapshot {
                    active_capacity: active,
                    handshake_capacity: handshakes,
                    ..CoreNativeH2SocksSnapshot::default()
                },
                records,
                memory,
            }),
            #[cfg(test)]
            admission50: Arc::default(),
            stop_at: OnceLock::new(),
            driver: OnceLock::new(),
            auth: OnceLock::new(),
            #[cfg(test)]
            h2_ack_qualification,
            #[cfg(test)]
            test_fault,
            #[cfg(test)]
            test_reply_gate,
        }
    }
    fn update(&self, f: impl FnOnce(&mut CoreNativeH2SocksSnapshot)) {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot);
    }
    pub(crate) fn snapshot(&self) -> CoreNativeH2SocksSnapshot {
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

    pub(crate) fn memory_snapshot(&self) -> CoreNativeSocksMemorySnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q2_snapshot(&state.records, state.memory)
    }
    pub(crate) fn drain_sessions(&self) -> Vec<CoreNativeH2SocksSessionRecord> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ObservationState {
            records, memory, ..
        } = &mut *state;
        q2_take_batch(records, memory)
    }
    fn record(&self, record: CoreNativeH2SocksSessionRecord) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.reports_completed += 1;
        match record.report.result {
            Ok(AsyncH2SocksSessionTermination::Blocked) => state.snapshot.blocked += 1,
            Ok(AsyncH2SocksSessionTermination::AddressRejected) => {
                state.snapshot.address_rejected += 1;
            }
            Ok(AsyncH2SocksSessionTermination::Cancelled) => state.snapshot.cancelled += 1,
            Ok(AsyncH2SocksSessionTermination::PacketClosed { .. }) => {
                state.snapshot.packet_closed += 1;
            }
            Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed) => {
                state.snapshot.streaming_closed += 1;
            }
            Err(ref error) => {
                if crate::h2_diag_observe::enabled() {
                    crate::h2_diag_observe::note_session_error(diag_label_of_session_error(error));
                }
                state.snapshot.session_errors += 1;
            }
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

impl NativeFrontendAccounting for CoreNativeH2SocksObserver {
    #[cfg(test)]
    fn test_admission50(&self) -> Option<Arc<crate::core_h2_admission50::Probe>> {
        Some(self.admission50.clone())
    }

    type Report = AsyncH2SocksSessionReport;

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
        // The original frontend business future returned; its task/permit
        // join remains separately accounted by the existing frontend owner.
        #[cfg(test)]
        if let Some(session) = self.h2_ack_qualification.as_ref().and_then(|run| {
            run.find_session_by_core_source(crate::H2AckCoreSessionSource::NativeCore {
                core_session_id: id,
            })
        }) {
            session.event(crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::FrontendFinished,
                Instant::now(),
            ));
        }
        self.record(CoreNativeH2SocksSessionRecord {
            id,
            admitted_at,
            peer_addr,
            report,
        });
    }
    #[cfg(test)]
    fn test_reply_gate(
        &self,
        id: usize,
    ) -> Option<Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>> {
        self.test_reply_gate
            .as_ref()
            .and_then(|gate| gate.for_session(id))
    }
    #[cfg(test)]
    fn test_connect_reply_failure_after(&self, id: usize) -> Option<usize> {
        match self.test_fault {
            Some(NativeH2CoreTestFault::ConnectReplyFailAfter {
                session_id,
                committed,
            }) if id == session_id => Some(committed),
            _ => None,
        }
    }
    #[cfg(test)]
    fn before_session(&self, id: usize) {
        assert_ne!(
            self.test_fault,
            Some(NativeH2CoreTestFault::SessionPanic(id)),
            "injected single native H2 SOCKS session panic"
        );
    }
}

pub(crate) struct PreparedNativeH2Core {
    config: Arc<CoreConfigPlan>,
    bind_addr: SocketAddr,
    policy: CoreHostPolicy,
    outbound: Box<dyn NativeH2SocksOutboundStarter>,
    driver_observation_budget: Duration,
    #[cfg(test)]
    h2_ack_qualification: Option<crate::H2AckQualification>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    #[cfg(test)]
    test_fault: Option<NativeH2CoreTestFault>,
    #[cfg(test)]
    test_reply_gate: Option<Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeH2CoreTestFault {
    AfterDriver,
    AfterAuth,
    AfterEndpoint,
    AfterBind,
    SessionPanic(usize),
    ConnectReplyFailAfter { session_id: usize, committed: usize },
}

#[cfg(test)]
fn test_start_fault(observer: &CoreNativeH2SocksObserver, phase: NativeH2CoreTestFault) {
    assert_ne!(
        observer.test_fault,
        Some(phase),
        "injected native H2 owner startup failure"
    );
}

impl PreparedNativeH2Core {
    #[cfg(test)]
    pub(crate) fn set_reply_test_gate(
        &mut self,
        gate: Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>,
    ) {
        assert!(self.test_reply_gate.is_none());
        self.test_reply_gate = Some(gate);
    }
    #[cfg(test)]
    pub(crate) fn set_test_fault(&mut self, fault: NativeH2CoreTestFault) {
        self.test_fault = Some(fault);
    }
    pub(crate) fn prepare<R, S>(
        config: CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: &CoreVlessClientConfig,
    ) -> Result<Self, CoreNativeH2SocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        if config.inbounds().len() != 1 {
            return Err(CoreNativeH2SocksPrepareError::Unsupported("inbound count"));
        }
        let config = Arc::new(config);
        let bind_addr = prepare_socks_listener(Arc::clone(&config), 0)
            .map_err(CoreNativeH2SocksPrepareError::Listener)?
            .bind_addr();
        if !bind_addr.is_ipv4() || !bind_addr.ip().is_loopback() {
            return Err(CoreNativeH2SocksPrepareError::Unsupported(
                "non-IPv4-loopback listener",
            ));
        }
        let endpoint_policy = client.endpoint_policy();
        if endpoint_policy
            .io_poll_interval()
            .max(endpoint_policy.reality().cancellation_poll())
            > policy.listener().shutdown_timeout()
        {
            return Err(CoreNativeH2SocksPrepareError::Policy(
                "VLESS cancellation exceeds listener shutdown",
            ));
        }
        if endpoint_policy.shutdown_timeout() > policy.shutdown_timeout() {
            return Err(CoreNativeH2SocksPrepareError::Policy(
                "VLESS endpoint shutdown observation exceeds Core shutdown",
            ));
        }
        let outbound = prepare_native_h2_dispatch(
            &config,
            resolver,
            selector,
            platform,
            client,
            policy.connect_poll_interval(),
        )
        .map_err(|error| match error {
            NativeH2SocksPrepareError::Dispatcher(error) => {
                CoreNativeH2SocksPrepareError::Dispatcher(error)
            }
            NativeH2SocksPrepareError::Unsupported(value) => {
                CoreNativeH2SocksPrepareError::Unsupported(value)
            }
            NativeH2SocksPrepareError::Endpoint {
                outbound_index,
                error,
            } => CoreNativeH2SocksPrepareError::Endpoint {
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
            driver_observation_budget: endpoint_policy.shutdown_timeout(),
            #[cfg(test)]
            h2_ack_qualification: client.h2_ack_qualification().cloned(),
            resource_budgets,
            #[cfg(test)]
            test_fault: None,
            #[cfg(test)]
            test_reply_gate: None,
        })
    }
    pub(crate) fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub(crate) fn start(
        self,
        parent: CancellationToken,
    ) -> Result<NativeH2CoreService, CoreNativeH2SocksStartError> {
        let observer = Arc::new(CoreNativeH2SocksObserver::new(
            self.policy.listener().max_active_sessions(),
            self.policy.listener().max_pending_handshakes(),
            #[cfg(test)]
            self.h2_ack_qualification.clone(),
            #[cfg(test)]
            self.test_fault,
            #[cfg(test)]
            self.test_reply_gate.clone(),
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
            .name("weneed-socks-h2-native".to_owned())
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
            Ok(Ok(report_source)) => Ok(NativeH2CoreService {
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

pub(crate) struct CoreNativeH2SocksStartError {
    pub(crate) kind: io::ErrorKind,
    pub(crate) report: Box<CoreNativeH2SocksReport>,
    pub(crate) shutdown_started_at: Instant,
}
fn start_error(
    kind: io::ErrorKind,
    observer: &CoreNativeH2SocksObserver,
    report: Box<CoreNativeH2SocksReport>,
) -> CoreNativeH2SocksStartError {
    CoreNativeH2SocksStartError {
        kind,
        report,
        shutdown_started_at: observer.stopping(),
    }
}
fn empty_report(observer: &CoreNativeH2SocksObserver) -> CoreNativeH2SocksReport {
    CoreNativeH2SocksReport {
        snapshot: observer.snapshot(),
        dispatcher: TcpDispatcherReport::default(),
        outbound_index: None,
        endpoint_counters: VlessXhttpH2AsyncCounters::default(),
        exit_error: None,
        driver_shutdown_error: None,
        endpoint: None,
        driver: None,
        auth: None,
        shutdown_duration: Duration::ZERO,
        frontend_drain: crate::DrainOutcome::Completed,
        shutdown_bound_exceeded: false,
        resource_cleanup_clean: false,
        clean: false,
    }
}

pub(crate) struct NativeH2CoreService {
    stop: CancellationToken,
    accept_stop: crate::core_host::AcceptStopSignal,
    finished: Arc<std::sync::atomic::AtomicBool>,
    observer: Arc<CoreNativeH2SocksObserver>,
    report_source: Arc<DispatcherCounters>,
    worker: Option<JoinHandle<CoreNativeH2SocksReport>>,
}
impl NativeH2CoreService {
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
    pub(crate) fn report_source(&self) -> Arc<DispatcherCounters> {
        Arc::clone(&self.report_source)
    }
    pub(crate) fn observer(&self) -> Arc<CoreNativeH2SocksObserver> {
        Arc::clone(&self.observer)
    }
    pub(crate) fn shutdown(mut self) -> CoreNativeH2SocksReport {
        self.finish()
    }
    fn finish(&mut self) -> CoreNativeH2SocksReport {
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
impl Drop for NativeH2CoreService {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _report = self.finish();
        }
    }
}

type ReadySender = mpsc::SyncSender<Result<Arc<DispatcherCounters>, io::ErrorKind>>;

#[allow(
    clippy::too_many_lines,
    reason = "One external owner retains resources across unwind and ordered cleanup"
)]
fn run_owner(
    prepared: PreparedNativeH2Core,
    parent: &CancellationToken,
    stop: &CancellationToken,
    accept_stop: &crate::core_host::AcceptStopSignal,
    observer: &Arc<CoreNativeH2SocksObserver>,
    ready: &ReadySender,
) -> CoreNativeH2SocksReport {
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
        let driver = &*driver.insert(VlessXhttpH2AsyncDriver::new(
            policy.listener().max_active_sessions(),
            prepared.driver_observation_budget,
        )?);
        let _first_driver = observer.driver.set(driver.observer());
        #[cfg(test)]
        test_start_fault(observer, NativeH2CoreTestFault::AfterDriver);
        let frontend_ref = frontend.insert(driver.frontend_owner(policy.listener().max_active_sessions())?);
        let inbound = prepared
            .config
            .inbounds()
            .first()
            .and_then(weneed_config_adapter::InboundHandlerPlan::socks)
            .ok_or_else(|| io::Error::other("validated native H2 SOCKS inbound missing"))?;
        if inbound.auth() == SocksAuthPlan::Password {
            let auth_owner = auth.insert(SocksAsyncAuthOwner::start(
                Arc::clone(&prepared.config),
                0,
                policy.listener().max_pending_handshakes(),
            )?);
            let _first_auth = observer.auth.set(auth_owner.handle().observer());
        }
        #[cfg(test)]
        test_start_fault(observer, NativeH2CoreTestFault::AfterAuth);
        let bundle = &*bundle.insert(
            prepared
                .outbound
                .start(driver)
                .map_err(|_| io::Error::other("native H2 outbound startup failed"))?,
        );
        #[cfg(test)]
        test_start_fault(observer, NativeH2CoreTestFault::AfterEndpoint);
        let listener = TcpListener::bind(prepared.bind_addr)?;
        listener.set_nonblocking(true)?;
        #[cfg(test)]
        test_start_fault(observer, NativeH2CoreTestFault::AfterBind);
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
                .send(Ok(Arc::clone(&bundle.counters)))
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
            report.dispatcher = bundle.counters.snapshot();
            report.outbound_index = Some(bundle.outbound_index);
            // H2's original shutdown timeout is an observation threshold.
            // Await the real endpoint/parent joins rather than adding an abort budget.
            report.endpoint = Some(driver.block_on(bundle.endpoint.shutdown()));
        }
        // Keep endpoint identity through the driver-owned cleanup, then drop
        // the bundle before recording the final weak-observer snapshot.
        match driver.shutdown() {
            Ok(result) => report.driver = Some(result),
            Err(error) => report.driver_shutdown_error = Some(error.kind()),
        }
        observer.update(|s| s.driver = driver.snapshot());
    }
    if let Some(bundle) = bundle.as_ref() {
        report.endpoint_counters = bundle.endpoint.counters();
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
    report.shutdown_bound_exceeded = report.shutdown_duration > policy.shutdown_timeout();
    let s = report.snapshot;
    report.resource_cleanup_clean = s.active == 0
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
            || report.driver.is_some_and(|_| {
                s.driver.worker_threads == 0
                    && s.driver.tasks == 0
                    && s.driver.sessions == 0
                    && s.driver.admissions == 0
                    && s.driver.endpoints == 0
                    && s.driver.timer_subscriptions == 0
                    && !s.driver.timer_helper_alive
            }))
        && (!had_endpoint
            || report.endpoint.as_ref().is_some_and(|endpoint| {
                endpoint.sessions_remaining == 0
                    && endpoint.admissions_remaining == 0
                    && endpoint.parent.is_quiescent()
            }))
        && report.auth.is_none_or(|auth| {
            auth.snapshot.worker_alive == 0
                && auth.snapshot.queued == 0
                && auth.snapshot.active == 0
        });
    // Resource ownership, threshold overruns and protocol failures are separate
    // observations. No zero-session shortcut implies physical-parent cleanup.
    report.clean = !report.cleanup_failed() && failure.is_none() && s.owner_panics == 0;
    if let Some(kind) = failure {
        let _receiver_gone = ready.send(Err(kind));
    }
    report
}
