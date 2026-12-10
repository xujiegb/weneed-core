// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-h1-async-client")]
use crate::h1_client_diagnostics::PlatformNetworkH1DiagnosticsExt as _;

use super::{
    AddressPlan, Arc, CancellationToken, Condvar, CryptoProvider,
    EstablishedVlessXhttpClientSession, H1PacketParentPool, H1PacketParentPoolWeak,
    H2ParentWorkerJoinError, H2ParentWorkerRegistry, H2RequestCancellation, H2StreamUpPost,
    H2XmuxError, H2XmuxManager, Instant, Int32Range, Mutex, PacketParent, PacketRequestTemplate,
    PacketVlessSession, PacketVlessTransport, PlatformH1PacketConnector, PreparedRequestSet,
    RealityClientConnector, RealityH1PacketConnector, RealityH2PacketParentPool,
    RealityH2ReliableDownlinkReader, RoutingDestination, ServerCertVerifier, ServerName,
    SocketAddr, StreamingVlessTransport, SystemPacketRequestRandom, TlsH1PacketConnector,
    UploadReadyVlessXhttpClientSession, VlessEstablishmentContext, VlessH1PacketConnector,
    VlessOutboundRuntime, VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, VlessXhttpClientEndpointReport, VlessXhttpClientMode,
    VlessXhttpClientSessionError, VlessXhttpH1ClientEndpointPlan,
    VlessXhttpH1ClientEndpointPolicy, VlessXhttpPacketAckCapability,
    VlessXhttpParentWorkerJoinError, VlessXhttpSessionControl, VlessXhttpSessionLease,
    VlessXhttpSessionRegistry, VlessXhttpTransport, XhttpStreamRequestTemplate, fmt, io,
    native_streaming,
};
#[cfg(feature = "experimental-h1-async-socks")]
use super::Weak;
use super::endpoint_h1_establishment::{map_preflight_failure, materialize_stream_template};
use super::halves_and_transport::StreamingResponseControl;
use super::plan_h1_headers::PreparedH1Security;
use super::plan_h2::{H2ConnectorBuildParams, PreparedH2Connector, h2_tls_prepare_error};
use super::session_control::{
    EndpointLifecycle, EndpointLifecycleCell, RealityH2PacketVlessSession, SyncPacketPacer,
};

/// One immutable outbound endpoint manager. Physical H2 workers are created
/// lazily by the first logical session and remain explicitly joinable.
pub(super) enum VlessXhttpParentOwner {
    Streaming(Box<RealityH2PacketParentPool>),
    NativeStreaming {
        upload: Box<native_streaming::StreamingPool>,
        download: Option<Box<native_streaming::StreamingPool>>,
    },
    Packet(Box<H2XmuxManager<RealityH2PacketParentPool>>),
}

pub struct VlessXhttpClientEndpoint {
    pub(super) policy: VlessXhttpClientEndpointPolicy,
    pub(super) mode: VlessXhttpClientMode,
    pub vless: VlessOutboundRuntime,
    pub(super) requests: PreparedRequestSet,
    pub(super) packet_interval: Int32Range,
    pub(super) parents: VlessXhttpParentOwner,
    pub(super) cancellation: CancellationToken,
    pub(super) workers: H2ParentWorkerRegistry,
    pub(super) sessions: Arc<VlessXhttpSessionRegistry>,
    pub(super) lifecycle: EndpointLifecycleCell,
}

impl fmt::Debug for VlessXhttpClientEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpClientEndpoint")
            .field("mode", &self.mode)
            .field("policy", &self.policy)
            .field("parent_workers", &self.workers.active_count())
            .finish_non_exhaustive()
    }
}

pub(super) type VlessH1ParentPool = H1PacketParentPool<VlessH1PacketConnector>;

/// Live resource gauges aggregated from one endpoint's actual H1 pools.
/// A caller may take maxima across observations; these are not lifetime peaks.
#[cfg(feature = "experimental-h1-async-socks")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH1ResourceSnapshot {
    pub live_pools: usize,
    pub live_connections: usize,
    pub connecting: usize,
    pub live_requests: usize,
    pub queued_waiters: usize,
}

#[cfg(feature = "experimental-h1-async-socks")]
impl VlessXhttpH1ResourceSnapshot {
    pub fn add_pool(&mut self, pool: crate::H1PacketPoolSnapshot) {
        self.live_pools += pool.live_pools();
        self.live_connections += pool.live_connections();
        self.connecting += pool.connecting();
        self.live_requests += pool.live_requests();
        self.queued_waiters += pool.queued_waiters();
    }

    pub fn add(&mut self, other: Self) {
        self.live_pools += other.live_pools;
        self.live_connections += other.live_connections;
        self.connecting += other.connecting;
        self.live_requests += other.live_requests;
        self.queued_waiters += other.queued_waiters;
    }
}

#[cfg(feature = "experimental-h1-async-socks")]
#[derive(Clone)]
pub struct SyncH1ResourceObserver {
    pub(super) registry: Weak<VlessH1ParentPoolRegistry>,
    pub(super) terminal: Arc<std::sync::OnceLock<VlessXhttpH1ResourceSnapshot>>,
}

#[cfg(feature = "experimental-h1-async-socks")]
impl SyncH1ResourceObserver {
    pub fn snapshot(&self) -> Option<VlessXhttpH1ResourceSnapshot> {
        if let Some(snapshot) = self.terminal.get() {
            return Some(*snapshot);
        }
        let registry = self.registry.upgrade()?;
        let pools = registry
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pools
            .clone();
        drop(registry);
        let mut snapshot = VlessXhttpH1ResourceSnapshot::default();
        for weak in pools {
            if let Some(pool) = weak.upgrade() {
                snapshot.add_pool(pool.snapshot());
            }
        }
        Some(snapshot)
    }

    #[must_use]
    pub fn cache_terminal(&self) -> Option<VlessXhttpH1ResourceSnapshot> {
        let snapshot = self.snapshot()?;
        let _first_terminal = self.terminal.set(snapshot);
        Some(snapshot)
    }
}

pub(super) struct VlessH1ParentPoolRegistryState {
    pub(super) closed: bool,
    pub(super) observed: usize,
    pub(super) pools: Vec<H1PacketParentPoolWeak<VlessH1PacketConnector>>,
}

pub(super) struct VlessH1ParentPoolRegistry {
    pub(super) state: Mutex<VlessH1ParentPoolRegistryState>,
    #[cfg(feature = "experimental-h1-async-socks")]
    pub(super) resource_terminal: Arc<std::sync::OnceLock<VlessXhttpH1ResourceSnapshot>>,
}

impl VlessH1ParentPoolRegistry {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(feature = "experimental-h1-async-socks")]
            resource_terminal: Arc::new(std::sync::OnceLock::new()),
            state: Mutex::new(VlessH1ParentPoolRegistryState {
                closed: false,
                observed: 0,
                pools: Vec::new(),
            }),
        }
    }

    pub(super) fn register(&self, pool: &VlessH1ParentPool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            drop(state);
            // Endpoint admission normally prevents this race. Keep the
            // factory boundary defensive so a late pool is still terminal
            // before the XMUX manager can retain it.
            let _ = pool.shutdown();
            return;
        }
        state.observed = state.observed.saturating_add(1);
        state.pools.push(pool.downgrade());
    }

    pub(super) fn close(&self) -> (usize, Vec<H1PacketParentPoolWeak<VlessH1PacketConnector>>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        // Keep non-owning identities observable throughout the real drain.
        // This does not retain a pool, connection, request, or runtime.
        #[cfg(feature = "experimental-h1-async-socks")]
        let pools = state.pools.clone();
        #[cfg(not(feature = "experimental-h1-async-socks"))]
        let pools = std::mem::take(&mut state.pools);
        (state.observed, pools)
    }
}

pub(super) enum H1EndpointLifecycle {
    Running,
    ShuttingDown,
    Stopped(Arc<VlessXhttpH1ClientEndpointReport>),
}

pub(super) struct H1EndpointLifecycleCell {
    pub(super) state: Mutex<H1EndpointLifecycle>,
    pub(super) changed: Condvar,
}

impl H1EndpointLifecycleCell {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(H1EndpointLifecycle::Running),
            changed: Condvar::new(),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(
            &*self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            H1EndpointLifecycle::Running
        )
    }
}

/// Terminal deterministic shutdown evidence for one H1 VLESS endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH1ClientEndpointReport {
    pub(super) sessions_aborted: usize,
    pub(super) parent_pools_observed: usize,
    pub(super) parent_pools_closed: usize,
    pub(super) live_connections: usize,
    pub(super) live_requests: usize,
    pub(super) pool_shutdown_overruns: usize,
    pub(super) packet_ack_capability: VlessXhttpPacketAckCapability,
}

impl VlessXhttpH1ClientEndpointReport {
    #[must_use]
    pub const fn sessions_aborted(self) -> usize {
        self.sessions_aborted
    }

    #[must_use]
    pub const fn parent_pools_observed(self) -> usize {
        self.parent_pools_observed
    }

    #[must_use]
    pub const fn parent_pools_closed(self) -> usize {
        self.parent_pools_closed
    }

    #[must_use]
    pub const fn live_connections(self) -> usize {
        self.live_connections
    }

    #[must_use]
    pub const fn live_requests(self) -> usize {
        self.live_requests
    }

    #[must_use]
    pub const fn pool_shutdown_overruns(self) -> usize {
        self.pool_shutdown_overruns
    }

    #[must_use]
    pub const fn packet_ack_capability(self) -> VlessXhttpPacketAckCapability {
        self.packet_ack_capability
    }
}

/// H1 packet-up endpoint with legacy Xray XMUX admission and reliable stream-down
/// over plain TCP, ordinary TLS, or Reality. Streaming XHTTP modes remain
/// explicitly unsupported.
pub struct VlessXhttpH1ClientEndpoint {
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) diagnostics: Option<Arc<crate::H1ClientDiagnostics>>,
    pub(super) policy: VlessXhttpH1ClientEndpointPolicy,
    pub(super) vless: VlessOutboundRuntime,
    pub(super) upload: Arc<PacketRequestTemplate>,
    pub(super) download: XhttpStreamRequestTemplate,
    pub(super) max_payload_bytes: usize,
    pub(super) packet_interval: Int32Range,
    pub(super) manager: H2XmuxManager<VlessH1ParentPool>,
    pub(super) cancellation: CancellationToken,
    pub(super) parent_pools: Arc<VlessH1ParentPoolRegistry>,
    pub(super) sessions: Arc<VlessXhttpSessionRegistry>,
    pub(super) lifecycle: H1EndpointLifecycleCell,
}

impl fmt::Debug for VlessXhttpH1ClientEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpH1ClientEndpoint")
            .field("policy", &self.policy)
            .field("xmux", &self.manager.status().ok())
            .finish_non_exhaustive()
    }
}

impl VlessXhttpClientEndpointPlan {
    /// Builds a lazy endpoint after validating the caller-resolved physical
    /// address. No thread or socket is created by this method.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched port, literal address, source family, or Reality
    /// client construction failure before any network side effect.
    ///
    pub fn spawn(
        self,
        physical_address: SocketAddr,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpClientEndpoint, VlessXhttpClientEndpointBuildError> {
        self.spawn_with_download(
            physical_address,
            None,
            client_version,
            crypto_provider,
            fallback_verifier,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Construct upload/download connectors and parent pools under one shared cancellation and worker registry"
    )]
    /// # Errors
    ///
    /// Returns `VlessXhttpClientEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_with_download(
        self,
        physical_address: SocketAddr,
        download_address: Option<SocketAddr>,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpClientEndpoint, VlessXhttpClientEndpointBuildError> {
        if physical_address.port() != self.server_port {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch);
        }
        if let AddressPlan::Ip(configured) = self.server_address
            && configured != physical_address.ip()
        {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch);
        }
        if self
            .source
            .is_some_and(|source| source.is_ipv4() != physical_address.is_ipv4())
        {
            return Err(VlessXhttpClientEndpointBuildError::SourceFamilyMismatch);
        }

        let source = self.bind_source(physical_address);
        let cancellation = CancellationToken::new();
        let physical_cap = sample_h2_connection_cap(self.native_xmux)?;
        let workers = H2ParentWorkerRegistry::new()
            .with_physical_budget(physical_cap)
            .with_platform(self.platform.clone());
        let connector = self.security.connector(H2ConnectorBuildParams {
            server_address: &self.server_address,
            client_version,
            provider: Arc::clone(&crypto_provider),
            verifier: Arc::clone(&fallback_verifier),
            policy: self.policy,
            platform: self.platform.clone(),
            numeric: Arc::clone(&workers.numeric),
            enforce_native_version: self.native_xmux.is_some(),
        })?;
        let download = self.download
            .map(|leg| {
                let address = if leg.shares_main_target {
                    physical_address
                } else {
                    download_address
                        .or_else(|| match leg.address {
                            AddressPlan::Ip(ip) => Some(SocketAddr::new(ip, leg.port)),
                            AddressPlan::Domain(_) => None,
                        })
                        .ok_or(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch)?
                };
                if address.port() != leg.port {
                    return Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch);
                }
                if matches!(leg.address, AddressPlan::Ip(ip) if ip != address.ip()) {
                    return Err(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch);
                }
                let cap = sample_h2_connection_cap(Some(leg.xmux))?;
                let workers = workers.clone().with_physical_budget(cap);
                let cancellation = cancellation.clone();
                let source = leg.sources.for_address(address.ip());
                let connector = leg.security.connector(H2ConnectorBuildParams {
                    server_address: &leg.address,
                    client_version,
                    provider: crypto_provider,
                    verifier: fallback_verifier,
                    policy: self.policy,
                    platform: self.platform,
                    numeric: Arc::clone(&workers.numeric),
                    enforce_native_version: true,
                })?;
                let pool = native_streaming::StreamingPool::new(leg.xmux, cap, 1, move || {
                    connector.pool_at(address, source, cancellation.clone(), workers.clone())
                })?;
                Ok(Box::new(pool))
            })
            .transpose()?;
        let make_pool = move |connector: &PreparedH2Connector,
                              cancellation: CancellationToken,
                              workers: H2ParentWorkerRegistry| {
            connector.pool_at(physical_address, source, cancellation, workers)
        };
        let parents = match (self.mode, self.native_xmux) {
            (
                VlessXhttpClientMode::StreamOne | VlessXhttpClientMode::StreamUp,
                Some(native_xmux),
            ) => {
                let factory_workers = workers.clone();
                let factory_cancellation = cancellation.clone();
                let requests_per_flow = if self.mode == VlessXhttpClientMode::StreamOne
                    || native_xmux.split_across_connections
                    || download.is_some()
                {
                    1
                } else {
                    2
                };
                let pool = native_streaming::StreamingPool::new(
                    native_xmux,
                    physical_cap,
                    requests_per_flow,
                    move || {
                        make_pool(
                            &connector,
                            factory_cancellation.clone(),
                            factory_workers.clone(),
                        )
                    },
                )?;
                VlessXhttpParentOwner::NativeStreaming {
                    upload: Box::new(pool),
                    download,
                }
            }
            (VlessXhttpClientMode::StreamOne | VlessXhttpClientMode::StreamUp, None) => {
                VlessXhttpParentOwner::Streaming(Box::new(make_pool(
                    &connector,
                    cancellation.clone(),
                    workers.clone(),
                )))
            }
            (VlessXhttpClientMode::PacketUp, _) => {
                let factory_connector = connector;
                let factory_cancellation = cancellation.clone();
                let factory_workers = workers.clone();
                let factory = move || {
                    make_pool(
                        &factory_connector,
                        factory_cancellation.clone(),
                        factory_workers.clone(),
                    )
                };
                let random = SystemPacketRequestRandom::new();
                let manager = if self.conventional_packets {
                    H2XmuxManager::for_core(
                        &self.xmux,
                        self.native_xmux.map(|native| (native, physical_cap)),
                        random,
                        factory,
                    )?
                } else {
                    H2XmuxManager::new(&self.xmux, random, factory)?
                };
                VlessXhttpParentOwner::Packet(Box::new(manager))
            }
        };
        Ok(VlessXhttpClientEndpoint {
            policy: self.policy,
            mode: self.mode,
            vless: self.vless,
            requests: self.requests,
            packet_interval: self.packet_interval,
            parents,
            cancellation,
            workers,
            sessions: Arc::new(VlessXhttpSessionRegistry::default()),
            lifecycle: EndpointLifecycleCell::new(),
        })
    }
}

pub(super) fn sample_h2_connection_cap(
    plan: Option<weneed_config_adapter::NativeXmuxPlan>,
) -> Result<u32, H2XmuxError> {
    match plan.map(|xmux| xmux.capacity) {
        Some(weneed_config_adapter::NativeXmuxCapacity::Multiplexed { max_connections, .. }) => {
            native_streaming::sample(max_connections)
        }
        _ => Ok(0),
    }
}

impl VlessXhttpH1ClientEndpointPlan {
    /// # Errors
    ///
    /// Returns `VlessXhttpClientEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_configured(
        self,
        address: SocketAddr,
        client_version: [u8; 3],
        provider: Arc<CryptoProvider>,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpH1ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        match &self.security {
            PreparedH1Security::Plain => self.spawn(address),
            PreparedH1Security::Tls(_) => self.spawn_tls(address, &provider, verifier),
            PreparedH1Security::Reality(_) => {
                self.spawn_reality(address, client_version, provider, verifier)
            }
        }
    }

    /// Builds a lazy plain-TCP H1 endpoint after validating the
    /// caller-resolved address.
    /// No pool, thread, or socket is created until the first logical session
    /// is admitted. XMUX topology is sampled locally after address validation.
    ///
    /// # Errors
    ///
    /// Rejects resolved port, literal-address, source-family, or XMUX policy
    /// mismatches before any network side effect.
    pub fn spawn(
        self,
        physical_address: SocketAddr,
    ) -> Result<VlessXhttpH1ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        self.require_h1_security("plain", |security| {
            matches!(security, PreparedH1Security::Plain)
        })?;
        self.validate_h1_physical_address(physical_address)?;
        let connector = VlessH1PacketConnector::Plain(PlatformH1PacketConnector::new(
            physical_address,
            self.bind_source(physical_address),
            self.platform.clone(),
            self.policy.connect_poll_interval(),
        ));
        self.spawn_with_h1_connector(connector)
    }

    /// Builds a lazy ordinary-TLS H1 endpoint with explicit trust and crypto
    /// dependencies. A configured browser profile retains its template ALPN,
    /// matching the official XHTTP `UClient` path.
    ///
    /// # Errors
    ///
    /// Rejects a security mismatch, physical-address mismatch, invalid TLS
    /// server name, unsupported crypto policy, or XMUX policy before a socket
    /// is created.
    pub fn spawn_tls(
        self,
        physical_address: SocketAddr,
        crypto_provider: &Arc<CryptoProvider>,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpH1ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        let tls = match &self.security {
            PreparedH1Security::Tls(plan) => plan.clone(),
            security => {
                return Err(VlessXhttpClientEndpointBuildError::H1SecurityMismatch {
                    configured: security.name(),
                    spawn: "TLS",
                });
            }
        };
        self.validate_h1_physical_address(physical_address)?;
        let server_name = tls
            .server_name()
            .map_or_else(|| self.server_address.as_text(), str::to_owned);
        let server_name = match ServerName::try_from(server_name) {
            Ok(server_name) => server_name,
            Err(err) => {
                if let Some(raw) = tls.raw_client() {
                    crate::client_tls_verifier::effective_client_server_name(
                        raw,
                        Some(physical_address.ip()),
                    )
                    .map_err(|_| VlessXhttpClientEndpointBuildError::TlsServerName(err))?
                } else {
                    return Err(VlessXhttpClientEndpointBuildError::TlsServerName(err));
                }
            }
        };
        let config = if let Some(config) = &self.native_tls {
            Arc::clone(config)
        } else if let Some(raw) = tls.raw_client() {
            crate::raw_tls_config::prepared_client_with_verifier(raw, crypto_provider, verifier)
                .map_err(h2_tls_prepare_error)?
        } else {
            crate::browser_tls::xhttp_client(&tls, crypto_provider, verifier)
                .map_err(VlessXhttpClientEndpointBuildError::Tls)?
        };
        let connector = VlessH1PacketConnector::Tls(Box::new(TlsH1PacketConnector::new(
            physical_address,
            self.bind_source(physical_address),
            self.platform.clone(),
            self.policy.connect_poll_interval(),
            config,
            server_name,
        )
        .with_ech(self.native_ech.clone())
        .with_tls_meta(self.native_tls_meta.clone())
        .require_tls13(tls.raw_client().map_or_else(
            || {
                self.native_xmux.is_some()
                    && tls.fingerprint().is_some_and(
                        weneed_config_adapter::BrowserFingerprint::is_frozen_template,
                    )
            },
            |raw| raw.options().versions == weneed_config_adapter::TlsVersions::Tls13,
        ))));
        self.spawn_with_h1_connector(connector)
    }

    /// Builds a lazy Reality-authenticated H1 endpoint. Native rustls and Go
    /// offer `http/1.1`. Browser templates supply their own ALPN and a peer
    /// selection of `h2` is rejected before H1 bytes.
    ///
    /// # Errors
    ///
    /// Rejects a security mismatch, physical-address mismatch, Reality client
    /// construction failure, or XMUX policy before a socket is created.
    pub fn spawn_reality(
        self,
        physical_address: SocketAddr,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<VlessXhttpH1ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        let reality = match &self.security {
            PreparedH1Security::Reality(plan) => plan.clone(),
            security => {
                return Err(VlessXhttpClientEndpointBuildError::H1SecurityMismatch {
                    configured: security.name(),
                    spawn: "Reality",
                });
            }
        };
        self.validate_h1_physical_address(physical_address)?;
        let connector = Arc::new(RealityClientConnector::from_plan_with_platform_and_alpn(
            &reality,
            client_version,
            crypto_provider,
            fallback_verifier,
            self.policy.reality(),
            self.platform.clone(),
            &[b"http/1.1"],
        )?);
        let source = self.bind_source(physical_address);
        self.spawn_with_h1_connector(VlessH1PacketConnector::Reality(
            RealityH1PacketConnector::new(physical_address, source, connector),
        ))
    }

    pub(super) fn require_h1_security(
        &self,
        spawn: &'static str,
        required: impl FnOnce(&PreparedH1Security) -> bool,
    ) -> Result<(), VlessXhttpClientEndpointBuildError> {
        if required(&self.security) {
            Ok(())
        } else {
            Err(VlessXhttpClientEndpointBuildError::H1SecurityMismatch {
                configured: self.security.name(),
                spawn,
            })
        }
    }

    pub(super) fn validate_h1_physical_address(
        &self,
        physical_address: SocketAddr,
    ) -> Result<(), VlessXhttpClientEndpointBuildError> {
        if physical_address.port() != self.server_port {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch);
        }
        if let AddressPlan::Ip(configured) = self.server_address
            && configured != physical_address.ip()
        {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch);
        }
        if self
            .source
            .is_some_and(|source| source.is_ipv4() != physical_address.is_ipv4())
        {
            return Err(VlessXhttpClientEndpointBuildError::SourceFamilyMismatch);
        }
        Ok(())
    }

    pub(super) fn spawn_with_h1_connector(
        self,
        connector: VlessH1PacketConnector,
    ) -> Result<VlessXhttpH1ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        let cancellation = CancellationToken::new();
        let parent_pools = Arc::new(VlessH1ParentPoolRegistry::new());
        let factory_cancellation = cancellation.clone();
        let factory_registry = Arc::clone(&parent_pools);
        let pool_policy = self.policy.pool();
        let factory = move || {
            let pool = H1PacketParentPool::new(
                connector.clone(),
                factory_cancellation.clone(),
                pool_policy,
            );
            factory_registry.register(&pool);
            pool
        };
        let random = SystemPacketRequestRandom::new();
        let manager = if self.conventional_packets {
            let native = self
                .native_xmux
                .map(|plan| {
                    let weneed_config_adapter::NativeXmuxCapacity::H1 { max_entries, .. } =
                        plan.capacity
                    else {
                        return Err(H2XmuxError::ClientUnavailable);
                    };
                    native_streaming::sample(max_entries).map(|capacity| (plan, capacity))
                })
                .transpose()?;
            H2XmuxManager::for_core(&self.xmux, native, random, factory)?
        } else {
            H2XmuxManager::new(&self.xmux, random, factory)?
        };
        Ok(VlessXhttpH1ClientEndpoint {
            #[cfg(feature = "experimental-h1-async-client")]
            diagnostics: self.platform.h1_diagnostics(),
            policy: self.policy,
            vless: self.vless,
            upload: self.upload,
            download: self.download,
            max_payload_bytes: self.max_payload_bytes,
            packet_interval: self.packet_interval,
            manager,
            cancellation,
            parent_pools,
            sessions: Arc::new(VlessXhttpSessionRegistry::default()),
            lifecycle: H1EndpointLifecycleCell::new(),
        })
    }
}

impl VlessXhttpClientEndpoint {
    #[must_use]
    pub const fn policy(&self) -> VlessXhttpClientEndpointPolicy {
        self.policy
    }

    pub(super) fn register_session(
        &self,
        control: Arc<VlessXhttpSessionControl>,
    ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError> {
        let lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(&*lifecycle, EndpointLifecycle::Running) {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        let lease = self.sessions.register(control)?;
        drop(lifecycle);
        Ok(lease)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_test_plan(
        plan: VlessXhttpClientEndpointPlan,
        pool: RealityH2PacketParentPool,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            policy: plan.policy,
            mode: plan.mode,
            vless: plan.vless,
            requests: plan.requests,
            packet_interval: plan.packet_interval,
            parents: VlessXhttpParentOwner::Streaming(Box::new(pool)),
            cancellation,
            workers: H2ParentWorkerRegistry::new(),
            sessions: Arc::new(VlessXhttpSessionRegistry::default()),
            lifecycle: EndpointLifecycleCell::new(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn from_test_packet_plan(
        plan: VlessXhttpClientEndpointPlan,
        manager: H2XmuxManager<RealityH2PacketParentPool>,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            policy: plan.policy,
            mode: plan.mode,
            vless: plan.vless,
            requests: plan.requests,
            packet_interval: plan.packet_interval,
            parents: VlessXhttpParentOwner::Packet(Box::new(manager)),
            cancellation,
            workers: H2ParentWorkerRegistry::new(),
            sessions: Arc::new(VlessXhttpSessionRegistry::default()),
            lifecycle: EndpointLifecycleCell::new(),
        }
    }

    /// Establishes one streaming VLESS request and returns only after the
    /// peer's VLESS response header has committed success.
    ///
    /// # Errors
    ///
    /// Returns a stable target-redacted cancellation, deadline, transport,
    /// VLESS, or internal category. No failed request is replayed.
    pub fn establish(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<EstablishedVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.begin(destination, deadline, request_cancellation)?
            .wait_response()
    }

    /// Commits one request and returns independent upload and gated download.
    ///
    /// # Errors
    ///
    /// Returns a terminal setup error; no submitted request is replayed.
    pub fn begin(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.begin_observed(
            destination,
            deadline,
            request_cancellation,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            None,
        )
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub fn begin_with_ack_qualification(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        qualification: Option<crate::H2AckQualificationSession>,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError> {
        let _scope = qualification
            .as_ref()
            .map(crate::H2AckQualificationSession::enter_sync_scope);
        self.begin_observed(destination, deadline, request_cancellation, qualification)
    }

    pub(super) fn begin_observed(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] qualification: Option<
            crate::H2AckQualificationSession,
        >,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.check_establishment_context(deadline, request_cancellation)?;
        let transport = self.open_transport(
            deadline,
            request_cancellation,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            qualification.as_ref(),
        )?;
        VlessEstablishmentContext {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            h2_ack_qualification: qualification,
            #[cfg(feature = "experimental-h1-async-client")]
            source_observer: None,
            vless: &self.vless,
            destination,
            deadline,
            endpoint_cancellation: &self.cancellation,
            request_cancellation,
        }
        .begin(
            transport,
            || self.check_establishment_context(deadline, request_cancellation),
            |control| self.register_session(control),
        )
    }

    pub(super) fn open_transport(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] qualification: Option<
            &crate::H2AckQualificationSession,
        >,
    ) -> Result<VlessXhttpTransport, VlessXhttpClientSessionError> {
        let mut random = SystemPacketRequestRandom::new();
        match &self.requests {
            PreparedRequestSet::StreamOne(template) => {
                self.open_stream_one(template, deadline, request_cancellation, &mut random)
            }
            PreparedRequestSet::StreamUp { upload, download } => self.open_stream_up(
                upload,
                download,
                deadline,
                request_cancellation,
                &mut random,
            ),
            PreparedRequestSet::PacketUp {
                upload,
                download,
                max_payload_bytes,
            } => self.open_packet_up(
                (upload, download),
                *max_payload_bytes,
                deadline,
                request_cancellation,
                &mut random,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                qualification,
            ),
        }
    }

    pub(super) fn open_stream_one(
        &self,
        template: &XhttpStreamRequestTemplate,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        random: &mut SystemPacketRequestRandom,
    ) -> Result<VlessXhttpTransport, VlessXhttpClientSessionError> {
        let request = materialize_stream_template(template, "", random)?;
        let ((upload, response), lease) = self.with_streaming_parent(
            |pool, _| {
                pool.open_streaming_upload_request_with_deadline(
                    PacketParent::Existing,
                    request,
                    self.policy.h2_header_timeout(),
                    request_cancellation.clone(),
                    Some(deadline),
                )
                .map_err(|failure| map_preflight_failure(failure, deadline, request_cancellation))
            },
            deadline,
            request_cancellation,
        )?;
        Ok(VlessXhttpTransport::Streaming(
            StreamingVlessTransport::new(
                upload,
                response,
                self.cancellation.clone(),
                request_cancellation.clone(),
                deadline,
                StreamingResponseControl::new(CancellationToken::new(), None, lease),
            ),
        ))
    }

    pub(super) fn open_stream_up(
        &self,
        upload_template: &XhttpStreamRequestTemplate,
        download_template: &XhttpStreamRequestTemplate,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        random: &mut SystemPacketRequestRandom,
    ) -> Result<VlessXhttpTransport, VlessXhttpClientSessionError> {
        let session_id = upload_template
            .generate_session_id(random)
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        let upload_request = materialize_stream_template(upload_template, &session_id, random)?;
        let download_request = materialize_stream_template(download_template, &session_id, random)?;
        let local_cancellation = CancellationToken::new();
        let post = Arc::new(H2StreamUpPost::default());
        let ((upload, download_response), lease) = self.with_streaming_parent(
            |pool, download_pool| {
                pool.open_stream_up_with_deadline(
                    PacketParent::Existing,
                    download_pool,
                    crate::xhttp_h2_parent::H2SyncStreamingPairRequest {
                        upload_request,
                        download_request,
                        header_timeout: self.policy.h2_header_timeout(),
                        upload_cancellation: request_cancellation.clone(),
                        download_cancellation: H2RequestCancellation::from_tokens([
                            request_cancellation.clone(),
                            local_cancellation.clone(),
                        ]),
                        outer_deadline: Some(deadline),
                    },
                    Arc::clone(&post),
                )
                .map_err(|failure| map_preflight_failure(failure, deadline, request_cancellation))
            },
            deadline,
            request_cancellation,
        )?;
        Ok(VlessXhttpTransport::Streaming(
            StreamingVlessTransport::new(
                upload,
                download_response,
                self.cancellation.clone(),
                request_cancellation.clone(),
                deadline,
                StreamingResponseControl::new(local_cancellation, Some(post), lease),
            ),
        ))
    }

    pub(super) fn with_streaming_parent<T>(
        &self,
        operation: impl FnOnce(
            &RealityH2PacketParentPool,
            Option<&RealityH2PacketParentPool>,
        ) -> Result<T, VlessXhttpClientSessionError>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(T, Option<native_streaming::StreamLease>), VlessXhttpClientSessionError> {
        match &self.parents {
            VlessXhttpParentOwner::Streaming(pool) => operation(pool, None).map(|result| (result, None)),
            VlessXhttpParentOwner::NativeStreaming { upload, download } => {
                let unavailable = |_| {
                    map_preflight_failure(
                        crate::PacketPreflightFailure::Unavailable,
                        deadline,
                        cancellation,
                    )
                };
                let mut lease = upload.acquire().map_err(unavailable)?;
                if let Some(download) = download {
                    lease.attach_download(download.acquire().map_err(unavailable)?);
                }
                let result = operation(lease.pool(), lease.download_pool())?;
                Ok((result, Some(lease)))
            }
            VlessXhttpParentOwner::Packet(_) => Err(VlessXhttpClientSessionError::Internal),
        }
    }

    pub(super) fn open_packet_up(
        &self,
        templates: (&Arc<PacketRequestTemplate>, &XhttpStreamRequestTemplate),
        max_payload_bytes: usize,
        deadline: Instant,
        request_cancellation: &CancellationToken,
        random: &mut SystemPacketRequestRandom,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] qualification: Option<
            &crate::H2AckQualificationSession,
        >,
    ) -> Result<VlessXhttpTransport, VlessXhttpClientSessionError> {
        let (upload_template, download_template) = templates;
        let VlessXhttpParentOwner::Packet(manager) = &self.parents else {
            return Err(VlessXhttpClientSessionError::Internal);
        };
        let session = Arc::new(
            manager
                .admit(Arc::clone(upload_template), random)
                .map_err(|_| self.contextual_internal_error(deadline, request_cancellation))?,
        );
        let download_request =
            materialize_stream_template(download_template, session.session_id(), random)?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(qualification) = qualification {
            qualification
                .bind_protocol_session(session.session_id())
                .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        }
        let cancellation = CancellationToken::new();
        let reader = RealityH2ReliableDownlinkReader::open_for_xmux_session_with_context(
            &session,
            download_request,
            self.cancellation.clone(),
            request_cancellation.clone(),
            cancellation.clone(),
            self.policy.h2_header_timeout(),
            deadline,
        )
        .map_err(|error| self.contextual_transport_error(&error, deadline, request_cancellation))?;
        let session: Arc<dyn PacketVlessSession> = Arc::new(RealityH2PacketVlessSession {
            session,
            pacing: SyncPacketPacer::new(self.packet_interval),
        });
        Ok(VlessXhttpTransport::Packet(Box::new(
            PacketVlessTransport {
                reader: Some(Box::new(reader)),
                session,
                cancellation,
                request_cancellation: request_cancellation.clone(),
                max_payload_bytes,
                establishment_deadline: deadline,
                transferred: false,
            },
        )))
    }

    pub(super) fn check_establishment_context(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<(), VlessXhttpClientSessionError> {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || !self.lifecycle.is_running()
        {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(VlessXhttpClientSessionError::DeadlineExceeded);
        }
        Ok(())
    }

    pub(super) fn contextual_internal_error(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled() || request_cancellation.is_cancelled() {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Internal
        }
    }

    pub(super) fn contextual_transport_error(
        &self,
        error: &io::Error,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || error.kind() == io::ErrorKind::Interrupted
        {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline || error.kind() == io::ErrorKind::TimedOut {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Transport
        }
    }

    /// Cancels logical sessions before physical parents and returns one cached
    /// report to all concurrent callers.
    #[must_use]
    pub fn shutdown(&self) -> Arc<VlessXhttpClientEndpointReport> {
        {
            let mut lifecycle = self
                .lifecycle
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                match &*lifecycle {
                    EndpointLifecycle::Running => {
                        *lifecycle = EndpointLifecycle::ShuttingDown;
                        break;
                    }
                    EndpointLifecycle::ShuttingDown => {
                        lifecycle = self
                            .lifecycle
                            .changed
                            .wait(lifecycle)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    EndpointLifecycle::Stopped(report) => return Arc::clone(report),
                }
            }
        }

        let sessions = self.sessions.collect_live();
        for session in &sessions {
            session.abort();
        }
        let packet_ack_capability = match &self.parents {
            VlessXhttpParentOwner::Streaming(_) | VlessXhttpParentOwner::NativeStreaming { .. } => None,
            VlessXhttpParentOwner::Packet(manager) => Some(manager.peer_capability().into()),
        };
        self.workers.close_admission();
        self.cancellation.cancel();
        let parent_workers_observed = self.workers.admitted_count();
        let deadline = Instant::now()
            .checked_add(self.policy.shutdown_timeout())
            .unwrap_or_else(Instant::now);
        let worker_join_error = self
            .workers
            .join_all(deadline, self.policy.io_poll_interval())
            .err()
            .map(|error| match error {
                H2ParentWorkerJoinError::TimedOut => VlessXhttpParentWorkerJoinError::TimedOut,
                H2ParentWorkerJoinError::Panicked => VlessXhttpParentWorkerJoinError::Panicked,
            });
        let report = Arc::new(VlessXhttpClientEndpointReport {
            h2_control_frames: self.workers.control_frame_report(),
            h2_numeric: self.workers.numeric.snapshot(),
            xmux_numeric: match &self.parents {
                VlessXhttpParentOwner::Packet(m) => Some(m.numeric_report()),
                VlessXhttpParentOwner::Streaming(_) | VlessXhttpParentOwner::NativeStreaming { .. } => {
                    None
                }
            },
            sessions_aborted: sessions.len(),
            parent_workers_observed,
            parent_workers_remaining: self.workers.active_count(),
            worker_join_error,
            packet_ack_capability,
        });
        let mut lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = EndpointLifecycle::Stopped(Arc::clone(&report));
        self.lifecycle.changed.notify_all();
        report
    }
}

impl Drop for VlessXhttpClientEndpoint {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

