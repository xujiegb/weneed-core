// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AddressPlan, Arc, AsyncAckCheckCause, AsyncAckObservation, AsyncAckObserver,
    AsyncDownlinkFuture, AsyncDownlinkTransport, AsyncH2Body, AtomicU64, AtomicUsize, BTreeMap,
    CancellationToken, CryptoProvider, DownlinkOpenError, DriverInner, Duration,
    EndpointDropRegistration, Future, H2ConnectorBuildParams, H2StreamingOpenError,
    H2XmuxContinuationOwner, H2XmuxError, H2XmuxManager, H2XmuxPolicy, H2XmuxRequestLease,
    Instant, IpAddr, Mutex, NativeH2ParentPool, NativeH2ParentRegistry, NativeH2PendingResponse,
    NativeH2RegistryReport, NativeH2RequestIdentity, NativeH2RequestReceipt, NativeHttpResponse,
    NativePacketMetrics, NativePacketObserver, NativeReliableDownlinkReader, NativeResponseBody,
    Notify, Ordering, PacketParent, Pin, PreparedH2Connector, PreparedRequestSet, Request,
    ServerCertVerifier, SessionShared, SocketAddr, StreamSaturation, StreamXmuxTopology,
    SystemPacketRequestRandom, VlessOutboundRuntime, VlessResponsePhase,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, VlessXhttpClientMode, VlessXhttpH2AsyncDriver,
    VlessXhttpPacketAckCapability, Weak, XhttpRequestCancellation, XmuxPlan, io,
    streaming_open_io_error, unsupported,
};
use super::driver::EndpointRegistration;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncPacketCounters {
    pub attempts: u64,
    pub retries: u64,
    pub exact_acked: u64,
    pub unconfirmed_deliveries: u64,
    pub failed_operations: u64,
    pub active_operations: u64,
}

/// Application handoff counters. Queue admission is not target consumption.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncStreamCounters {
    pub write_calls: u64,
    pub queued_upload_bytes: u64,
    pub queued_upload_end_markers: u64,
    pub write_failures: u64,
    pub read_calls: u64,
    pub delivered_download_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncCounters {
    pub sessions_started: u64,
    pub sessions_finished: u64,
    pub packet_attempts: u64,
    pub packet_retries: u64,
    pub packet_exact_acked: u64,
    pub packet_unconfirmed: u64,
    pub packet_failures: u64,
    pub packet_active: u64,
    pub stream_queued_upload_bytes: u64,
    pub stream_delivered_download_bytes: u64,
    pub stream_upload_markers: u64,
    pub ack_checks: u64,
    pub ack_timer_checks: u64,
    pub ack_progress_checks: u64,
    pub ack_decisions: u64,
    pub ack_http_completed: u64,
    pub ack_http_failures: u64,
    pub ack_stopped: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncEndpointReport {
    pub mode: VlessXhttpClientMode,
    pub sessions_observed: usize,
    pub sessions_remaining: usize,
    pub sessions_aborted: usize,
    pub admissions_remaining: usize,
    pub close_errors: usize,
    pub parent: NativeH2RegistryReport,
    pub xmux_numeric: Option<Result<crate::H2XmuxNumericReport, H2XmuxError>>,
    pub packet_ack_capability: Option<VlessXhttpPacketAckCapability>,
    pub duration: Duration,
    pub shutdown_bound_exceeded: bool,
}

pub(super) type PendingResponse = Pin<
    Box<dyn Future<Output = Result<NativeHttpResponse<AsyncH2Body>, H2StreamingOpenError>> + Send>,
>;

/// Both pending responses stay in this owner across a cancelled read future.
/// The stream-up POST body remains retained while its original driver discards
/// padding; its EOF never substitutes for the independent GET body's EOF.
pub struct StreamingReadState {
    pub(super) upload_response: Option<PendingResponse>,
    pub(super) upload_body: Option<AsyncH2Body>,
    pub(super) response: Option<PendingResponse>,
    pub(super) body: Option<AsyncH2Body>,
}

impl StreamingReadState {
    pub(super) fn new(response: NativeH2PendingResponse, upload: Option<NativeH2PendingResponse>) -> Self {
        Self {
            upload_response: upload.map(|pending| Box::pin(pending.wait()) as PendingResponse),
            upload_body: None,
            response: Some(Box::pin(response.wait())),
            body: None,
        }
    }

    pub(super) async fn ensure_body(&mut self) -> io::Result<()> {
        if let Some(pending) = &mut self.upload_response {
            let response = pending.as_mut().await;
            self.upload_response = None;
            let mut response = response.map_err(streaming_open_io_error)?;
            if response.status != 200 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "XHTTP upload peer returned a non-success status",
                ));
            }
            response.body.discard_payload();
            self.upload_body = Some(response.body);
        }
        if self.body.is_some() {
            return Ok(());
        }
        let response = self
            .response
            .as_mut()
            .ok_or_else(|| io::Error::other("XHTTP response is terminal"))?
            .as_mut()
            .await;
        self.response = None;
        let response = response.map_err(streaming_open_io_error)?;
        if response.status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "XHTTP peer returned a non-success status",
            ));
        }
        self.body = Some(response.body);
        Ok(())
    }
}

/// This mode enum exists only in H2 sessions, so H1 object/future layouts do
/// not grow to contain streaming H2 state.
pub enum H2ReadTransport {
    Packet(Box<NativeReliableDownlinkReader<AsyncH2Body>>),
    Streaming(Box<StreamingReadState>),
}

impl NativeResponseBody for H2ReadTransport {
    fn finish_establishment(&mut self) {
        match self {
            Self::Packet(reader) => reader.finish_establishment(),
            Self::Streaming(reader) => {
                if let Some(body) = &mut reader.body {
                    body.finish_establishment();
                }
                if let Some(body) = &mut reader.upload_body {
                    body.finish_establishment();
                }
            }
        }
    }
    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        match self {
            Self::Packet(reader) => reader.ensure_read_ready().await,
            Self::Streaming(reader) => {
                reader.ensure_body().await?;
                reader
                    .body
                    .as_mut()
                    .ok_or_else(|| io::Error::other("installed response body unavailable"))?
                    .ensure_read_ready()
                    .await
            }
        }
    }
    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        match self {
            Self::Packet(reader) => reader.consume_ready(output),
            Self::Streaming(reader) => match &mut reader.body {
                Some(body) => body.consume_ready(output),
                None => Ok(None),
            },
        }
    }
    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            self.ensure_read_ready().await?;
            if let Some(count) = self.consume_ready(output)? {
                return Ok(count);
            }
        }
    }
}

pub(super) enum NativeParents {
    Packet(H2XmuxManager<NativeH2ParentPool>),
    Streaming(NativeH2ParentPool),
}

pub struct EndpointInner {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) remote54: Option<Arc<crate::core_h2_remote54::Script>>,
    pub driver: Arc<DriverInner>,
    pub(super) vless: VlessOutboundRuntime,
    pub(super) mode: VlessXhttpClientMode,
    pub(super) requests: PreparedRequestSet,
    pub(super) parents: NativeParents,
    pub physical: NativeH2ParentRegistry,
    pub(super) policy: VlessXhttpClientEndpointPolicy,
    pub(super) cancellation: CancellationToken,
    pub(super) sessions: Mutex<BTreeMap<u64, Weak<SessionShared>>>,
    pub(super) next_id: AtomicU64,
    pub(super) admissions: AtomicUsize,
    pub(super) admissions_changed: Notify,
    pub(super) counters: Arc<Mutex<VlessXhttpH2AsyncCounters>>,
    pub(super) retired_packets: Mutex<NativePacketMetrics>,
    pub(super) shutdown: Mutex<EndpointShutdownState>,
    pub(super) shutdown_changed: Notify,
    pub drop_submitted: Arc<EndpointDropRegistration>,
    #[cfg(any(test, feature = "test-support"))]
    pub lifecycle_hooks: crate::hooks::h2_lifecycle_test_hooks::EndpointHooks,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) recovery40: Mutex<Option<Arc<crate::h2_recovery_probe40::Registry>>>,
}

#[derive(Default)]
pub(super) struct EndpointShutdownState {
    pub(super) started: bool,
    pub(super) report: Option<VlessXhttpH2AsyncEndpointReport>,
}

pub(super) struct EndpointShutdownCompletion {
    pub(super) endpoint: Arc<EndpointInner>,
    pub(super) started: Instant,
    pub(super) completed: bool,
}

impl Drop for EndpointShutdownCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let endpoint = Arc::clone(&self.endpoint);
        let driver = Arc::clone(&endpoint.driver);
        let started = self.started;
        driver.cleanup_failures.fetch_add(1, Ordering::AcqRel);
        endpoint.cancellation.cancel();
        endpoint.physical.close_admission();
        // A failed owned close cannot leave all public waiters dependent on
        // the dropped future. Recovery retains this endpoint and its original
        // start time; the failure remains visible after the actual joins.
        driver.retire(Box::pin(async move {
            let mut report = endpoint.shutdown_owned(started).await;
            report.close_errors = report.close_errors.saturating_add(1);
            endpoint.store_shutdown_report(report);
            endpoint.shutdown_changed.notify_waiters();
        }));
    }
}

#[derive(Clone)]
pub struct VlessXhttpH2AsyncClientEndpoint {
    pub inner: Arc<EndpointInner>,
}

impl VlessXhttpClientEndpointPlan {
    pub(super) fn validate_native_h2_spawn(
        &self,
        driver: &VlessXhttpH2AsyncDriver,
        address: SocketAddr,
    ) -> Result<(), VlessXhttpClientEndpointBuildError> {
        if self.download.is_some()
            || self.native_xmux.is_some_and(|xmux| xmux.split_across_connections)
        {
            return Err(unsupported(
                "experimental H2 endpoint requires one pool and one parent per session",
            ));
        }
        if !matches!(self.server_address, AddressPlan::Ip(IpAddr::V4(_))) || !address.is_ipv4() {
            return Err(unsupported(
                "native H2 requires a literal IPv4 physical server",
            ));
        }
        if !self.vless.supports_native_body() {
            return Err(unsupported("native H2 VLESS flow"));
        }
        if address.port() != self.server_port {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch);
        }
        if let AddressPlan::Ip(configured) = self.server_address
            && configured != address.ip()
        {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch);
        }
        if self.source.is_some_and(|source| !source.is_ipv4()) {
            return Err(VlessXhttpClientEndpointBuildError::SourceFamilyMismatch);
        }
        if driver.inner.cancellation.is_cancelled() {
            return Err(unsupported("native H2 driver stopped"));
        }
        Ok(())
    }

    /// Bind the validated Reality/H2 plan to this shared runtime, without I/O.
    ///
    /// # Errors
    /// Rejects unsupported native shapes, mismatched physical addressing,
    /// unavailable driver capacity, or Reality/XMUX construction failure.
    ///
    #[allow(
        clippy::too_many_lines,
        reason = "The admission lock protects complete endpoint construction and registration in one ownership scope"
    )]
    pub fn spawn_async_h2(
        self,
        driver: &VlessXhttpH2AsyncDriver,
        address: SocketAddr,
        client_version: [u8; 3],
        provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpH2AsyncClientEndpoint, VlessXhttpClientEndpointBuildError> {
        self.validate_native_h2_spawn(driver, address)?;
        let mut endpoints = driver
            .inner
            .endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if driver.inner.cancellation.is_cancelled() || !endpoints.accepting {
            return Err(unsupported("native H2 driver stopped"));
        }
        endpoints.entries.retain(|entry| {
            entry.endpoint.strong_count() > 0
                || !entry.drop_submitted.finished.load(Ordering::Acquire)
        });
        if endpoints.entries.len() >= driver.inner.capacity {
            return Err(unsupported("native H2 endpoint capacity exhausted"));
        }
        let cancellation = CancellationToken::new();
        let physical = NativeH2ParentRegistry::new(driver.inner.handle.clone());
        let source = self.bind_source(address);
        let connector = self.security.connector(H2ConnectorBuildParams {
            server_address: &self.server_address,
            client_version,
            provider,
            verifier: fallback_verifier,
            policy: self.policy,
            platform: self.platform,
            numeric: physical.numeric(),
            enforce_native_version: self.native_xmux.is_some(),
        })?;
        if matches!(connector, PreparedH2Connector::Plain(_)) {
            return Err(unsupported("cleartext in experimental async H2"));
        }
        let parents = match self.mode {
            VlessXhttpClientMode::PacketUp => {
                let registry = physical.clone();
                let parent_cancellation = cancellation.clone();
                NativeParents::Packet(build_packet_xmux_manager(
                    &self.xmux,
                    move || match &connector {
                        PreparedH2Connector::Plain(_) => unreachable!("cleartext rejected before pool creation"),
                        PreparedH2Connector::Reality(connector) => NativeH2ParentPool::new_lazy(
                            Arc::clone(connector),
                            address,
                            source,
                            parent_cancellation.clone(),
                            registry.clone(),
                        ),
                        PreparedH2Connector::Tls(connector) => NativeH2ParentPool::new_lazy_tls(
                            Arc::clone(connector),
                            address,
                            source,
                            parent_cancellation.clone(),
                            registry.clone(),
                            None,
                        ),
                    },
                )?)
            }
            VlessXhttpClientMode::StreamOne | VlessXhttpClientMode::StreamUp => {
                // Stream xmux integration:
                // parity/robustness alignment with Go XmuxManager — the two
                // topology fields now take real effect for stream modes;
                // omitted/zero resolves to the legacy Xray automatic H2
                // policy rand(32,64)/3; explicit maxConnections=1
                // degenerates to the former single-parent behavior.
                // Saturation semantics A: soft overflow onto the least
                // loaded parent at the cap; no queueing, no rejection.
                let topology = native_stream_xmux_topology(&self.xmux)?;
                NativeParents::Streaming(match connector {
                    PreparedH2Connector::Plain(_) => unreachable!("cleartext rejected before pool creation"),
                    PreparedH2Connector::Reality(connector) => {
                        NativeH2ParentPool::new_lazy_streaming_xmux(
                            connector,
                            address,
                            source,
                            cancellation.clone(),
                            physical.clone(),
                            topology,
                        )
                    }
                    PreparedH2Connector::Tls(connector) => NativeH2ParentPool::new_lazy_tls(
                        connector,
                        address,
                        source,
                        cancellation.clone(),
                        physical.clone(),
                        Some(topology),
                    ),
                })
            }
        };
        let drop_submitted = Arc::new(EndpointDropRegistration::default());
        let inner = Arc::new(EndpointInner {
            #[cfg(any(test, feature = "test-support"))]
            remote54: crate::core_h2_remote54::for_server(address),
            driver: Arc::clone(&driver.inner),
            vless: self.vless,
            mode: self.mode,
            requests: self.requests,
            parents,
            physical,
            policy: self.policy,
            cancellation,
            sessions: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            admissions: AtomicUsize::new(0),
            admissions_changed: Notify::new(),
            counters: Arc::new(Mutex::new(VlessXhttpH2AsyncCounters::default())),
            retired_packets: Mutex::new(NativePacketMetrics::default()),
            shutdown: Mutex::new(EndpointShutdownState::default()),
            shutdown_changed: Notify::new(),
            drop_submitted: Arc::clone(&drop_submitted),
            #[cfg(any(test, feature = "test-support"))]
            lifecycle_hooks: crate::hooks::h2_lifecycle_test_hooks::EndpointHooks::default(),
            #[cfg(any(test, feature = "test-support"))]
            recovery40: Mutex::new(None),
        });
        // Construction is pure, but cancellation may occur during it. Publish
        // only while holding the same registry lock shutdown closes.
        if driver.inner.cancellation.is_cancelled() || !endpoints.accepting {
            return Err(unsupported("native H2 driver stopped"));
        }
        endpoints.entries.push(EndpointRegistration {
            endpoint: Arc::downgrade(&inner),
            drop_submitted,
        });
        Ok(VlessXhttpH2AsyncClientEndpoint { inner })
    }
}

pub(super) fn native_stream_xmux_topology(xmux: &XmuxPlan) -> Result<StreamXmuxTopology, H2XmuxError> {
    let policy = H2XmuxPolicy::resolve(xmux, &mut SystemPacketRequestRandom::new())?;
    // Semantics B (bounded-wait) is a boundary-line experiment
    // gated here; default A
    // (soft overflow) is the parity behavior, formal cohorts
    // never set the knob.
    let saturation = match std::env::var("WENEED_H2_STREAM_SATURATION") {
        Ok(value) if value.trim() == "bounded-wait" => StreamSaturation::BoundedWait,
        _ => StreamSaturation::SoftOverflow,
    };
    Ok(StreamXmuxTopology {
        max_concurrency: policy.max_concurrency(),
        max_connections: policy.max_connections(),
        saturation,
    })
}

/// Builds the packet xmux manager. The C1 tiered-admission prototype
/// `WENEED_H2_PACKET_TIERED_PILE_CAP=<positive int>`; unset/invalid keeps the
/// original soft-overflow constructor path byte-identical. Formal cohorts
/// never set the knob.
pub(super) fn build_packet_xmux_manager(
    xmux: &XmuxPlan,
    factory: impl FnMut() -> NativeH2ParentPool + Send + 'static,
) -> Result<H2XmuxManager<NativeH2ParentPool>, H2XmuxError> {
    match packet_tiered_pile_cap_from_env() {
        Some(pile_cap) => H2XmuxManager::new_with_tiered_async_admission(
            xmux,
            SystemPacketRequestRandom::new(),
            factory,
            pile_cap,
        ),
        None => H2XmuxManager::new(xmux, SystemPacketRequestRandom::new(), factory),
    }
}

/// Reads the C1 tiered-admission research knob
/// (`WENEED_H2_PACKET_TIERED_PILE_CAP`). Unset/invalid keeps the original
/// soft-overflow default; a positive integer enables the tiered prototype
/// with that pile cap. Formal cohorts never set it.
pub(super) fn packet_tiered_pile_cap_from_env() -> Option<usize> {
    parse_packet_tiered_pile_cap(
        std::env::var("WENEED_H2_PACKET_TIERED_PILE_CAP")
            .ok()
            .as_deref(),
    )
}

pub(super) fn parse_packet_tiered_pile_cap(raw: Option<&str>) -> Option<usize> {
    let value = raw?.trim().parse::<usize>().ok()?;
    if value == 0 {
        return None;
    }
    Some(value)
}

pub(super) type Receipts = Arc<Mutex<Vec<NativeH2RequestReceipt>>>;

pub(super) fn retain_receipt(receipts: &Receipts, receipt: NativeH2RequestReceipt) {
    #[cfg(any(test, feature = "test-support"))]
    crate::core_h2_remote54::note_receipt(receipts, &receipt, false);
    let mut active = receipts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    active.retain(|entry| entry.join_outcome().is_none());
    if receipt.join_outcome().is_none() && !active.iter().any(|entry| entry.same_request(&receipt))
    {
        active.push(receipt);
    }
}

pub(super) async fn join_receipts(receipts: &Receipts) -> io::Result<()> {
    let active = std::mem::take(
        &mut *receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let mut panicked = false;
    for receipt in active {
        panicked |= receipt.wait_joined().await.is_panicked();
    }
    if panicked {
        Err(io::Error::other("owned H2 request task panicked"))
    } else {
        Ok(())
    }
}

pub(super) struct NativeDownlinkTransport {
    pub(super) pool: NativeH2ParentPool,
    pub(super) _request: H2XmuxRequestLease<NativeH2ParentPool>,
    pub(super) _continuation: Option<H2XmuxContinuationOwner<NativeH2ParentPool>>,
    pub(super) cancellation: XhttpRequestCancellation,
    pub(super) close_cancellation: XhttpRequestCancellation,
    pub(super) phase: Arc<VlessResponsePhase>,
    pub(super) header_timeout: Duration,
    pub(super) receipts: Receipts,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) recovery40: Option<Arc<crate::h2_recovery_probe40::Probe>>,
}

impl AsyncDownlinkTransport for NativeDownlinkTransport {
    type Body = AsyncH2Body;
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_body(&self, generation: u64, delivered: u64, body: &AsyncH2Body) {
        if let Some(probe) = &self.recovery40 {
            probe.body(generation, delivered, body);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_delivered(&self, delivered: u64) {
        if let Some(probe) = &self.recovery40 {
            probe.delivered(delivered);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_frame(&self, generation: u64, kind: &str, value: u64, result: &str) {
        if let Some(probe) = &self.recovery40 {
            probe.frame(generation, kind, value, result);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_enabled(&self) -> bool {
        self.recovery40.is_some()
    }

    fn supports_normal_ack_stop(&self) -> bool {
        true
    }
    fn open(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<AsyncH2Body>, DownlinkOpenError>> {
        self.open_inner(parent, request, timeout, None)
    }
    fn open_ack(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
        identity: crate::xhttp_reliable_downlink::AckStageIdentity,
        observer: Arc<dyn crate::xhttp_h1_async_reliable::AckHeaderStageObserver>,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<AsyncH2Body>, DownlinkOpenError>> {
        self.open_inner(parent, request, timeout, Some((identity, observer)))
    }
}

pub(super) type AckStageObserver155 = (
    crate::xhttp_reliable_downlink::AckStageIdentity,
    Arc<dyn crate::xhttp_h1_async_reliable::AckHeaderStageObserver>,
);

impl NativeDownlinkTransport {
    pub(super) fn open_inner(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
        ack_observer: Option<AckStageObserver155>,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<AsyncH2Body>, DownlinkOpenError>> {
        let close = request
            .headers()
            .contains_key(weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME);
        let cancellation = if close {
            self.close_cancellation.clone()
        } else {
            self.cancellation.clone()
        };
        let deadline = if close { None } else { self.phase.deadline() };
        let timeout = timeout.min(self.header_timeout);
        let pool = self.pool.clone();
        let receipts = Arc::clone(&self.receipts);
        #[cfg(any(test, feature = "test-support"))]
        let recovery40 = self.recovery40.clone();
        #[cfg(any(test, feature = "test-support"))]
        let recovery_get = request.method() == http::Method::GET
            && !request.headers().contains_key(
                weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
            )
            && !request
                .headers()
                .contains_key(weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME);
        Box::pin(async move {
            let pending = pool
                .stage_streaming_request(parent, request, timeout, cancellation, deadline)
                .await
                .map_err(crate::xhttp_reliable_downlink::map_preflight)?;
            retain_receipt(&receipts, pending.request_receipt());
            if let Some((identity, observer)) = &ack_observer {
                observer.header_stage_started(*identity);
            }
            #[cfg(any(test, feature = "test-support"))]
            if recovery_get {
                crate::core_h2_remote54::note_receipt(&receipts, &pending.request_receipt(), true);
            }
            let result = pending
                .wait()
                .await
                .map_err(crate::xhttp_reliable_downlink::map_streaming_open);
            #[cfg(any(test, feature = "test-support"))]
            if recovery_get && let Some(probe) = &recovery40 {
                probe.http(
                    result
                        .as_ref()
                        .map(|response| (response.status, format!("{:?}", response.headers)))
                        .map_err(|error| format!("{error:?}")),
                );
            }
            result
        })
    }
}

pub(super) struct PacketObserver;
impl NativePacketObserver for PacketObserver {
    type Identity = NativeH2RequestIdentity;
    fn identity(&self, sequence: u64, attempt: u8) -> Self::Identity {
        NativeH2RequestIdentity { sequence, attempt }
    }
}

pub(super) struct AckObserver {
    pub(super) counters: Arc<Mutex<VlessXhttpH2AsyncCounters>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) qualification: Option<crate::H2AckQualificationSession>,
}
impl AsyncAckObserver for AckObserver {
    #[cfg(any(test, feature = "test-support"))]
    fn timing_observer(&self) -> Option<Arc<dyn crate::xhttp_ack_observation::AckTimingObserver>> {
        self.qualification
            .as_ref()
            .map(crate::H2AckQualificationSession::timing_observer)
    }
    fn record(&self, observation: AsyncAckObservation) {
        let mut counters = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match observation {
            AsyncAckObservation::Check { cause, .. } => {
                counters.ack_checks += 1;
                match cause {
                    AsyncAckCheckCause::Initial => (),
                    AsyncAckCheckCause::Timer => counters.ack_timer_checks += 1,
                    AsyncAckCheckCause::Progress => counters.ack_progress_checks += 1,
                }
            }
            AsyncAckObservation::Decision { .. } => counters.ack_decisions += 1,
            AsyncAckObservation::HttpCompleted { succeeded, .. } => {
                counters.ack_http_completed += 1;
                counters.ack_http_failures += u64::from(!succeeded);
            }
            AsyncAckObservation::Stopped { .. } => counters.ack_stopped += 1,
        }
        drop(counters);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(qualification) = &self.qualification {
            let event = match observation {
                AsyncAckObservation::Decision { at, stage } => {
                    let mut event = crate::H2AckQualificationEvent::new(
                        crate::H2AckQualificationEventKind::Decision,
                        at,
                    );
                    event.detail = format!("{stage:?}");
                    Some(event)
                }
                AsyncAckObservation::HttpCompleted {
                    at,
                    stage,
                    succeeded,
                } => {
                    let mut event = crate::H2AckQualificationEvent::new(
                        crate::H2AckQualificationEventKind::HttpCompleted,
                        at,
                    );
                    event.detail = format!("{stage:?}; succeeded={succeeded}");
                    Some(event)
                }
                _ => None,
            };
            if let Some(event) = event {
                qualification.event(event);
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct NativeIoFailure {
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
    pub(super) fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

