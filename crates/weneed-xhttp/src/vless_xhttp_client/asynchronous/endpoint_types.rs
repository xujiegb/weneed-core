// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::h1_client_diagnostics::PlatformNetworkH1DiagnosticsExt as _;

use super::{
    AddressPlan, Arc, AsyncAckCheckCause, AsyncAckObservation, AsyncAckObserver,
    AsyncDownlinkFuture, AsyncDownlinkTransport, AsyncH1Pool, AsyncH1PoolWeak,
    AsyncH1RequestIdentity, AsyncH1RequestRole, AsyncH1Response, AsyncH1RoleCounts,
    AsyncReliableDownlinkReader, AtomicU64, AtomicUsize, BTreeMap, CancellationToken,
    DownlinkOpenError, DriverInner, Duration, H1AckQualificationSession, H1EstablishmentContext,
    H1EstablishmentFailure, H1EstablishmentStage, H1EstablishmentState, H1PacketPoolLifecycle,
    H1PacketPoolSnapshot, H2XmuxContinuationOwner, H2XmuxManager, H2XmuxRequestLease, Instant,
    Mutex, NativePacketMetrics, Notify, Ordering, OwnedSemaphorePermit, PacketParent,
    PacketRequestTemplate, PendingPlainVlessOutbound, PlatformNetwork, PreparedH1Security, Request,
    SessionShared, SocketAddr, SystemPacketRequestRandom, VlessDestination, VlessOutboundRuntime,
    VlessResponsePhase, VlessXhttpClientEndpointBuildError, VlessXhttpClientSessionError,
    VlessXhttpH1AsyncDriver, VlessXhttpH1ClientEndpointPlan, VlessXhttpPacketAckCapability, Weak,
    XhttpRequestCancellation, XhttpStreamRequestTemplate, establishment_cause, io,
    map_h1_streaming_open, unsupported,
};

/// Explicit experimental endpoint; default SOCKS and synchronous APIs do not
/// select this entry. Only H1/plain, literal IP and plain VLESS packet-up apply.
#[derive(Clone)]
pub struct VlessXhttpH1AsyncClientEndpoint {
    pub inner: Arc<EndpointInner>,
}

pub struct EndpointInner {
    pub(super) platform: PlatformNetwork,
    pub driver: Arc<DriverInner>,
    pub(super) vless: VlessOutboundRuntime,
    pub upload: Arc<PacketRequestTemplate>,
    pub(super) download: XhttpStreamRequestTemplate,
    pub(super) maximum: usize,
    pub manager: H2XmuxManager<AsyncH1Pool>,
    pub(super) cancellation: CancellationToken,
    pub pools: Arc<Mutex<NativePoolRegistry>>,
    pub(super) sessions: Mutex<BTreeMap<u64, Weak<SessionShared>>>,
    pub next_id: AtomicU64,
    pub(super) admissions: AtomicUsize,
    pub(super) admissions_changed: Notify,
    pub(super) shutdown: Mutex<EndpointShutdown>,
    pub(super) shutdown_changed: Notify,
    pub(super) metrics: Arc<Mutex<NativePacketMetrics>>,
    pub(super) observation: Arc<Mutex<NativeObservation>>,
}


#[derive(Clone)]
pub struct BeginDiagnostic {
    pub(super) platform: PlatformNetwork,
    pub context: H1EstablishmentContext,
    pub(super) deadline: Instant,
    pub(super) caller: CancellationToken,
    pub(super) endpoint: CancellationToken,
    pub(super) driver: CancellationToken,
    pub(super) owned: Option<CancellationToken>,
    pub(super) local: Option<CancellationToken>,
    pub logical: Option<CancellationToken>,
}

impl BeginDiagnostic {
    pub fn new(
        inner: &EndpointInner,
        core_session: Option<usize>,
        deadline: Instant,
        caller: &CancellationToken,
    ) -> Option<Box<Self>> {
        inner.platform.h1_diagnostics_enabled().then(|| {
            Box::new(Self {
                platform: inner.platform.clone(),
                context: H1EstablishmentContext::new(core_session),
                deadline,
                caller: caller.clone(),
                endpoint: inner.cancellation.clone(),
                driver: inner.driver.cancellation.clone(),
                owned: None,
                local: None,
                logical: None,
            })
        })
    }
}

// Extract this existing encoder + map into the native client module.
// Production still passes exactly Cursor<Vec<u8>>. The generic stream allows
// its existing real serializer failure to be covered without a product fault
// flag, remote peer, or fabricated VlessXhttpClientSessionError.
/// # Errors
///
/// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
pub fn encode_native_vless_request<S: io::Read + io::Write>(
    inner: &EndpointInner,
    diagnostic: Option<&BeginDiagnostic>,
    stream: S,
    destination: VlessDestination,
) -> Result<PendingPlainVlessOutbound<S>, VlessXhttpClientSessionError> {
    inner
        .vless
        .send_request(stream, destination)
        .map_err(|error| {
            establishment_error(
                diagnostic,
                inner,
                H1EstablishmentStage::VlessRequestEncode,
                &error,
                VlessXhttpClientSessionError::Vless,
            )
        })
}

pub(super) fn establishment_error(
    diagnostic: Option<&BeginDiagnostic>,
    inner: &EndpointInner,
    stage: H1EstablishmentStage,
    raw: &dyn std::fmt::Debug,
    returned: VlessXhttpClientSessionError,
) -> VlessXhttpClientSessionError {
    if let Some(diagnostic) = diagnostic {
        // Capture no manager/pool lock and retain no runtime owner in the event.
        let at = Instant::now();
        let caller_cancelled = diagnostic.caller.is_cancelled();
        let endpoint_cancelled = diagnostic.endpoint.is_cancelled();
        let driver_cancelled = diagnostic.driver.is_cancelled();
        let owned_cancelled = diagnostic
            .owned
            .as_ref()
            .map(CancellationToken::is_cancelled);
        let local_cancelled = diagnostic
            .local
            .as_ref()
            .map(CancellationToken::is_cancelled);
        let logical_cancelled = diagnostic
            .logical
            .as_ref()
            .map(CancellationToken::is_cancelled);
        let (cause_debug, cause_truncated) = establishment_cause(&raw);
        diagnostic
            .platform
            .record_h1_establishment_failure(H1EstablishmentFailure {
                context: diagnostic.context,
                stage,
                returned,
                cause_debug,
                cause_truncated,
                state: H1EstablishmentState {
                    at,
                    deadline: diagnostic.deadline,
                    deadline_expired: at >= diagnostic.deadline,
                    caller_cancelled,
                    endpoint_cancelled,
                    driver_cancelled,
                    owned_cancelled,
                    local_cancelled,
                    logical_cancelled,
                    combined_cancelled: Some(
                        caller_cancelled
                            || endpoint_cancelled
                            || driver_cancelled
                            || owned_cancelled == Some(true)
                            || local_cancelled == Some(true)
                            || logical_cancelled == Some(true),
                    ),
                    // The helper must not relock shutdown while AdmissionPermit's
                    // existing critical section is still held.
                    shutdown_gate_started: (stage == H1EstablishmentStage::AdmissionGate)
                        .then_some(true),
                    admission_slots_available: inner.driver.admission_slots.available_permits(),
                    session_slots_available: inner.driver.slots.available_permits(),
                    endpoint_admissions: inner.admissions.load(Ordering::Acquire),
                },
            });
    }
    returned
}

pub(super) struct AdmissionGuard {
    pub(super) endpoint: Arc<EndpointInner>,
    pub(super) _queue_permit: OwnedSemaphorePermit,
}

impl AdmissionGuard {
    pub(super) fn new(endpoint: &Arc<EndpointInner>, permit: OwnedSemaphorePermit) -> Self {
        endpoint.admissions.fetch_add(1, Ordering::AcqRel);
        Self {
            endpoint: Arc::clone(endpoint),
            _queue_permit: permit,
        }
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.endpoint.admissions.fetch_sub(1, Ordering::AcqRel);
        self.endpoint.admissions_changed.notify_waiters();
    }
}

#[derive(Clone, Debug)]
pub struct VlessXhttpH1AsyncAckEvent {
    pub session: u64,
    pub kind: &'static str,
    pub at: Instant,
    pub registration: Option<u64>,
    pub planned: Option<Instant>,
    pub helper_observed: Option<Instant>,
    pub notified: Option<Instant>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH1AsyncCounters {
    pub packet_attempts: u64,
    pub packet_retries: u64,
    pub packet_exact_acked: u64,
    pub packet_unconfirmed: u64,
    pub packet_failures: u64,
    pub packet_active: u64,
    /// Roles in order: Packet, Downlink, Ack, Resume, Close.
    pub role_connects: [u64; 5],
    pub role_connect_errors: [u64; 5],
    pub role_connect_cancellations: [u64; 5],
    pub role_requests: [u64; 5],
    pub role_responses: [u64; 5],
    pub ack_checks: u64,
    pub ack_timer_checks: u64,
    pub ack_progress_checks: u64,
    pub ack_decisions: u64,
    pub ack_completions: u64,
    pub ack_http_failures: u64,
    pub ack_stopped: u64,
    pub trace_dropped: u64,
    pub h1_preflight_failures: u64,
    pub h1_committed_ambiguities: u64,
    pub h1_cancellations: u64,
    pub h1_deadlines: u64,
    pub h1_stream_lifetime_expiries: u64,
    pub h1_framing_failures: u64,
    pub h1_early_closes: u64,
}

impl VlessXhttpH1AsyncCounters {
    pub(super) fn add_pool(&mut self, snapshot: H1PacketPoolSnapshot, roles: [AsyncH1RoleCounts; 5]) {
        for (index, role) in roles.into_iter().enumerate() {
            if let Some(slot) = self.role_connects.get_mut(index) {
                *slot += role.connects;
            }
            if let Some(slot) = self.role_connect_errors.get_mut(index) {
                *slot += role.connect_errors;
            }
            if let Some(slot) = self.role_connect_cancellations.get_mut(index) {
                *slot += role.connect_cancellations;
            }
            if let Some(slot) = self.role_requests.get_mut(index) {
                *slot += role.requests;
            }
            if let Some(slot) = self.role_responses.get_mut(index) {
                *slot += role.responses;
            }
        }
        self.h1_preflight_failures += snapshot.preflight_failures();
        self.h1_committed_ambiguities += snapshot.committed_ambiguities();
        self.h1_cancellations += snapshot.cancellations();
        self.h1_deadlines += snapshot.deadline_expiries();
        self.h1_stream_lifetime_expiries += snapshot.stream_lifetime_expiries();
        self.h1_framing_failures += snapshot.framing_failures();
        self.h1_early_closes += snapshot.early_closes();
    }
}

#[derive(Default)]
pub struct NativePoolRegistry {
    #[cfg(feature = "experimental-h1-async-socks")]
    pub(super) resource_terminal: Arc<std::sync::OnceLock<crate::vless_xhttp_client::VlessXhttpH1ResourceSnapshot>>,
    pub(super) live: Vec<AsyncH1PoolWeak>,
    pub created: usize,
    pub retired_closed: usize,
    pub(super) retired: VlessXhttpH1AsyncCounters,
}

#[cfg(feature = "experimental-h1-async-socks")]
#[derive(Clone)]
pub struct NativeH1ResourceObserver {
    pub(super) registry: Weak<Mutex<NativePoolRegistry>>,
    pub(super) terminal: Arc<std::sync::OnceLock<crate::vless_xhttp_client::VlessXhttpH1ResourceSnapshot>>,
}

#[cfg(feature = "experimental-h1-async-socks")]
impl NativeH1ResourceObserver {
    pub fn snapshot(&self) -> Option<crate::vless_xhttp_client::VlessXhttpH1ResourceSnapshot> {
        if let Some(snapshot) = self.terminal.get() {
            return Some(*snapshot);
        }
        let registry = self.registry.upgrade()?;
        let pools = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .clone();
        drop(registry);
        let mut snapshot = crate::vless_xhttp_client::VlessXhttpH1ResourceSnapshot::default();
        for weak in pools {
            if let Some(pool) = weak.upgrade() {
                snapshot.add_pool(pool.snapshot());
            }
        }
        Some(snapshot)
    }

    #[must_use]
    pub fn cache_terminal(&self) -> Option<crate::vless_xhttp_client::VlessXhttpH1ResourceSnapshot> {
        let snapshot = self.snapshot()?;
        let _first_terminal = self.terminal.set(snapshot);
        Some(snapshot)
    }
}

impl NativePoolRegistry {
    pub fn active(&self) -> Vec<AsyncH1Pool> {
        self.live
            .iter()
            .filter_map(AsyncH1PoolWeak::upgrade)
            .collect()
    }
}

#[derive(Default)]
pub(super) struct NativeObservation {
    pub(super) counters: VlessXhttpH1AsyncCounters,
    pub(super) capacity: usize,
    pub(super) events: Vec<VlessXhttpH1AsyncAckEvent>,
}

pub(super) struct SessionObserver {
    pub(super) session: u64,
    pub(super) observation: Arc<Mutex<NativeObservation>>,
    pub(super) qualification: Option<H1AckQualificationSession>,
}
impl AsyncAckObserver for SessionObserver {
    fn qualification(&self) -> Option<H1AckQualificationSession> {
        self.qualification.clone()
    }
    fn record(&self, observation: AsyncAckObservation) {
        let mut data = self
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (kind, at, tick) = match observation {
            AsyncAckObservation::Check {
                cause, at, tick, ..
            } => {
                data.counters.ack_checks += 1;
                let kind = match cause {
                    AsyncAckCheckCause::Initial => "initial",
                    AsyncAckCheckCause::Timer => {
                        data.counters.ack_timer_checks += 1;
                        "timer"
                    }
                    AsyncAckCheckCause::Progress => {
                        data.counters.ack_progress_checks += 1;
                        "progress"
                    }
                };
                (kind, at, tick)
            }
            AsyncAckObservation::Decision { at, .. } => {
                data.counters.ack_decisions += 1;
                ("decision", at, None)
            }
            AsyncAckObservation::HttpCompleted { at, succeeded, .. } => {
                data.counters.ack_completions += 1;
                data.counters.ack_http_failures += u64::from(!succeeded);
                ("http-completed", at, None)
            }
            AsyncAckObservation::Stopped { at } => {
                data.counters.ack_stopped += 1;
                ("stopped", at, None)
            }
        };
        if data.capacity == 0 {
            return;
        }
        if data.events.len() >= data.capacity {
            data.counters.trace_dropped += 1;
            return;
        }
        let detail = match observation {
            AsyncAckObservation::Check { state, .. } => format!("{state:?}"),
            AsyncAckObservation::Decision { stage, .. }
            | AsyncAckObservation::HttpCompleted { stage, .. } => format!("{stage:?}"),
            AsyncAckObservation::Stopped { .. } => String::new(),
        };
        data.events.push(VlessXhttpH1AsyncAckEvent {
            session: self.session,
            kind,
            at,
            registration: tick.map(|tick| tick.registration_id),
            planned: tick.map(|tick| tick.planned_deadline),
            helper_observed: tick.map(|tick| tick.observed_at),
            notified: tick.map(|tick| tick.notified_at),
            detail,
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH1AsyncEndpointReport {
    pub sessions_observed: usize,
    pub sessions_remaining: usize,
    pub pools: usize,
    pub connections_remaining: usize,
    pub requests_remaining: usize,
    pub duration: Duration,
    pub close_errors: usize,
    pub sessions_aborted: usize,
    pub parent_pools_observed: usize,
    pub parent_pools_closed: usize,
    pub pool_shutdown_overruns: usize,
    pub packet_ack_capability: VlessXhttpPacketAckCapability,
}

impl Default for VlessXhttpH1AsyncEndpointReport {
    fn default() -> Self {
        Self {
            sessions_observed: 0,
            sessions_remaining: 0,
            pools: 0,
            connections_remaining: 0,
            requests_remaining: 0,
            duration: Duration::ZERO,
            close_errors: 0,
            sessions_aborted: 0,
            parent_pools_observed: 0,
            parent_pools_closed: 0,
            pool_shutdown_overruns: 0,
            packet_ack_capability: VlessXhttpPacketAckCapability::Unknown,
        }
    }
}

impl VlessXhttpH1ClientEndpointPlan {
    /// Binds the plan to one shared experimental driver without opening a
    /// socket. Unsupported capabilities fail before any session is admitted.
    ///
    /// # Errors
    /// Rejects TLS/Reality, domain servers, Vision/encryption, address mismatch
    /// or a driver whose shutdown has already begun.
    pub fn spawn_async(
        self,
        driver: &VlessXhttpH1AsyncDriver,
        address: SocketAddr,
    ) -> Result<VlessXhttpH1AsyncClientEndpoint, VlessXhttpClientEndpointBuildError> {
        self.require_h1_security("plain", |security| {
            matches!(security, PreparedH1Security::Plain)
        })?;
        if !matches!(self.server_address, AddressPlan::Ip(_)) {
            return Err(unsupported("native H1 domain server"));
        }
        if !self.vless.supports_native_plain() {
            return Err(unsupported("native H1 VLESS body/encryption"));
        }
        if driver.inner.cancellation.is_cancelled() {
            return Err(unsupported("native H1 driver stopped"));
        }
        let mut endpoints = driver
            .inner
            .endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        endpoints.retain(|endpoint| endpoint.strong_count() > 0);
        if endpoints.len() >= driver.inner.capacity {
            return Err(unsupported("native H1 driver endpoint capacity exhausted"));
        }
        self.validate_h1_physical_address(address)?;
        let cancellation = CancellationToken::new();
        let pools = Arc::new(Mutex::new(NativePoolRegistry::default()));
        let factory_pools = Arc::clone(&pools);
        let factory_cancel = cancellation.clone();
        let source = self.bind_source(address);
        let platform = self.platform;
        let diagnostic_platform = platform.clone();
        let policy = self.policy.pool();
        let manager =
            H2XmuxManager::new(&self.xmux, SystemPacketRequestRandom::new(), move || {
                let retired = Arc::clone(&factory_pools);
                let observer = Arc::new(move |snapshot: H1PacketPoolSnapshot, roles| {
                    let mut registry = retired
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    registry.retired_closed +=
                        usize::from(snapshot.lifecycle() == H1PacketPoolLifecycle::Closed);
                    registry.retired.add_pool(snapshot, roles);
                });
                let pool = AsyncH1Pool::new_observed(
                    address,
                    source,
                    platform.clone(),
                    policy,
                    factory_cancel.clone(),
                    Some(observer),
                );
                let mut pools = factory_pools
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Prune by weak counts without temporary strong handles: final
                // pool callbacks acquire this registry's lock.
                pools.live.retain(AsyncH1PoolWeak::is_live);
                pools.live.push(pool.downgrade());
                pools.created += 1;
                pool
            })?;
        let inner = Arc::new(EndpointInner {
            platform: diagnostic_platform,
            driver: Arc::clone(&driver.inner),
            vless: self.vless,
            upload: self.upload,
            download: self.download,
            maximum: self.max_payload_bytes,
            manager,
            cancellation,
            pools,
            sessions: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            admissions: AtomicUsize::new(0),
            admissions_changed: Notify::new(),
            shutdown: Mutex::new(EndpointShutdown::default()),
            shutdown_changed: Notify::new(),
            metrics: Arc::new(Mutex::new(NativePacketMetrics::default())),
            observation: Arc::new(Mutex::new(NativeObservation::default())),
        });
        endpoints.push(Arc::downgrade(&inner));
        Ok(VlessXhttpH1AsyncClientEndpoint { inner })
    }
}

pub(super) struct NativeDownlinkTransport {
    pub(super) diagnostic: Option<Arc<H1EstablishmentContext>>,
    pub(super) pool: AsyncH1Pool,
    pub(super) _request: H2XmuxRequestLease<AsyncH1Pool>,
    pub(super) _continuation: Option<H2XmuxContinuationOwner<AsyncH1Pool>>,
    pub(super) cancellation: XhttpRequestCancellation,
    pub(super) close_cancellation: XhttpRequestCancellation,
    pub(super) phase: Arc<VlessResponsePhase>,
    pub(super) session: u64,
    pub(super) operation: AtomicU64,
}

impl AsyncDownlinkTransport for NativeDownlinkTransport {
    type Body = crate::xhttp_h1_client::asynchronous::AsyncH1Body;

    fn open(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
    ) -> AsyncDownlinkFuture<Result<AsyncH1Response, DownlinkOpenError>> {
        let role = if request
            .headers()
            .contains_key(weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        {
            AsyncH1RequestRole::Close
        } else if request
            .headers()
            .contains_key(weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)
        {
            AsyncH1RequestRole::Ack
        } else if request
            .headers()
            .contains_key(weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_HEADER_NAME)
        {
            AsyncH1RequestRole::Resume
        } else {
            AsyncH1RequestRole::Downlink
        };
        let close = role == AsyncH1RequestRole::Close;
        let cancellation = if close {
            self.close_cancellation.clone()
        } else {
            self.cancellation.clone()
        };
        let deadline = if close || self.phase.validated.load(Ordering::Acquire) {
            None
        } else {
            Some(self.phase.deadline)
        };
        let identity = AsyncH1RequestIdentity {
            diagnostic: self.diagnostic.clone(),
            session: self.session,
            operation: self.operation.fetch_add(1, Ordering::AcqRel),
            attempt: 0,
            role,
        };
        let pool = self.pool.clone();
        Box::pin(async move {
            pool.open_stream(parent, request, timeout, cancellation, deadline, identity)
                .await
                .map_err(map_h1_streaming_open)
        })
    }
}

pub(super) type NativeReadState = crate::vless_xhttp_client::native_common::NativeReadState<AsyncReliableDownlinkReader>;

#[derive(Default)]
pub(super) struct EndpointShutdown {
    pub(super) started: bool,
    pub(super) report: Option<VlessXhttpH1AsyncEndpointReport>,
}

#[derive(Clone)]
pub struct NativeIoFailure {
    pub(super) kind: io::ErrorKind,
    pub(super) message: String,
}
impl NativeIoFailure {
    pub(super) fn capture(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
    #[must_use]
    pub fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

pub(super) struct SessionCloseCompletion {
    pub(super) session: Arc<SessionShared>,
    pub(super) completed: bool,
}
impl Drop for SessionCloseCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.session
            .tasks
            .driver
            .cleanup_failures
            .fetch_add(1, Ordering::AcqRel);
        *self
            .session
            .close_result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Err(
            NativeIoFailure::capture(&io::Error::other("owned session cleanup did not complete")),
        ));
        self.session.closed.store(true, Ordering::Release);
        let state = self
            .session
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
            .take();
        drop(state);
        self.session.tasks.release();
        self.session.read_changed.notify_waiters();
        self.session.close_changed.notify_waiters();
    }
}

pub(super) struct EndpointCloseCompletion {
    pub(super) endpoint: Arc<EndpointInner>,
    pub(super) completed: bool,
}
impl Drop for EndpointCloseCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.endpoint
            .driver
            .cleanup_failures
            .fetch_add(1, Ordering::AcqRel);
        self.endpoint.cancellation.cancel();
        let sessions = self
            .endpoint
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let mut report = VlessXhttpH1AsyncEndpointReport {
            sessions_observed: sessions.len(),
            close_errors: 1,
            ..VlessXhttpH1AsyncEndpointReport::default()
        };
        for session in sessions {
            session.retire();
            let read = session
                .read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            report.sessions_remaining += usize::from(read.busy || read.state.is_some());
        }
        let pools = self
            .endpoint
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active();
        report.pools = pools.len();
        for pool in pools {
            pool.cancel();
            let snapshot = pool.snapshot();
            report.connections_remaining += snapshot.live_connections();
            report.requests_remaining += snapshot.live_requests();
        }
        self.endpoint
            .shutdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report = Some(report);
        self.endpoint.shutdown_changed.notify_waiters();
    }
}

pub(super) type NativeReadSlot = crate::vless_xhttp_client::native_common::NativeReadSlot<AsyncReliableDownlinkReader>;
pub type CapturedNativeReadError = crate::vless_xhttp_client::native_common::CapturedNativeReadError;
pub(super) type CancelOnDrop = crate::vless_xhttp_client::native_common::CancelOnDrop;

