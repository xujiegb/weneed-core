// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AddressPlan, Arc, CancellationToken, CryptoProvider, DirectDialSources, DnsResolverId,
    DomainStrategyPlan, Duration, Error, H1PacketPoolPolicy, H2ParentWorkerRegistry,
    H2XmuxError, Instant, Int32Range, InvalidDnsNameError, IpAddr, OutboundHandlerPlan,
    OutboundProtocolPlan, PacketHttpEndpoint, PacketHttpScheme, PacketRequestBuildError,
    PacketRequestTemplate, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    RealityClientBuildError, RealityClientConnector, RealityClientDeadlinePolicy,
    RealityClientPlan, RealityH2PacketParentPool, RealityPlan, SendThroughAddressPlan,
    ServerCertVerifier, ServerName, SocketAddr, StreamNetwork, StreamSecurityPlan, TlsPlan,
    VlessOutboundRuntime, VlessRuntimeBuildError, XhttpPlan, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate, XmuxPlan, fmt, prepare_requests, resolve_fetch_headers,
};
use super::plan_h1_headers::{
    effective_authority, h1_authority, native_packet_interval, unsupported,
};

/// Bounded local policy for one VLESS/Reality/XHTTP-H2 outbound endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpClientEndpointPolicy {
    pub(super) reality: RealityClientDeadlinePolicy,
    pub(super) h2_header_timeout: Duration,
    pub(super) io_poll_interval: Duration,
    pub(super) shutdown_timeout: Duration,
}

impl VlessXhttpClientEndpointPolicy {
    /// Validate every endpoint-owned deadline before a thread or socket can
    /// exist.
    ///
    /// # Errors
    ///
    /// Returns a stable field name when a duration is zero.
    pub fn new(
        reality: RealityClientDeadlinePolicy,
        h2_header_timeout: Duration,
        io_poll_interval: Duration,
        shutdown_timeout: Duration,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        for (field, value) in [
            ("h2_header_timeout", h2_header_timeout),
            ("io_poll_interval", io_poll_interval),
            ("shutdown_timeout", shutdown_timeout),
        ] {
            if value.is_zero() {
                return Err(VlessXhttpClientEndpointBuildError::ZeroDuration { field });
            }
            if Instant::now().checked_add(value).is_none() {
                return Err(VlessXhttpClientEndpointBuildError::DurationOverflow { field });
            }
        }
        Ok(Self {
            reality,
            h2_header_timeout,
            io_poll_interval,
            shutdown_timeout,
        })
    }

    #[must_use]
    pub const fn reality(self) -> RealityClientDeadlinePolicy {
        self.reality
    }

    #[must_use]
    pub const fn h2_header_timeout(self) -> Duration {
        self.h2_header_timeout
    }

    #[must_use]
    pub const fn io_poll_interval(self) -> Duration {
        self.io_poll_interval
    }

    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }
}

/// Bounded policy for a VLESS/XHTTP-H1 packet endpoint over plain TCP,
/// ordinary TLS, or Reality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH1ClientEndpointPolicy {
    pub(super) pool: H1PacketPoolPolicy,
    pub(super) header_timeout: Duration,
    pub(super) connect_poll_interval: Duration,
    pub(super) reality: RealityClientDeadlinePolicy,
}

impl VlessXhttpH1ClientEndpointPolicy {
    /// # Errors
    ///
    /// Rejects zero or monotonic-clock-overflowing endpoint durations before
    /// a pool or socket can exist.
    pub fn new(
        pool: H1PacketPoolPolicy,
        header_timeout: Duration,
        connect_poll_interval: Duration,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        validate_h1_endpoint_durations(header_timeout, connect_poll_interval)?;
        let reality = RealityClientDeadlinePolicy::new(
            pool.acquire_timeout(),
            pool.acquire_timeout(),
            pool.acquire_timeout(),
            connect_poll_interval,
        )
        .map_err(|_| VlessXhttpClientEndpointBuildError::ZeroDuration {
            field: "h1_connect_poll_interval",
        })?;
        Ok(Self {
            pool,
            header_timeout,
            connect_poll_interval,
            reality,
        })
    }

    /// Builds the production H1 endpoint policy for one XMUX plan: the
    /// physical H1 pool follows the legacy Xray fixed-pool mapping (constant
    /// six across every topology) while the logical XMUX policy is resolved
    /// independently by the endpoint.
    ///
    /// # Errors
    ///
    /// Rejects zero or monotonic-clock-overflowing endpoint durations before
    /// a pool or socket can exist.
    pub fn for_xmux(
        xmux: &XmuxPlan,
        header_timeout: Duration,
        connect_poll_interval: Duration,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        Self::new(
            H1PacketPoolPolicy::for_xmux(xmux),
            header_timeout,
            connect_poll_interval,
        )
    }

    /// Builds an H1 policy with explicit bounded Reality connection phases.
    /// The H1 pool's absolute acquire deadline remains the outer ceiling.
    ///
    /// # Errors
    ///
    /// Rejects zero or monotonic-clock-overflowing endpoint durations before
    /// a pool or socket can exist.
    pub fn new_with_reality(
        pool: H1PacketPoolPolicy,
        header_timeout: Duration,
        connect_poll_interval: Duration,
        reality: RealityClientDeadlinePolicy,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        validate_h1_endpoint_durations(header_timeout, connect_poll_interval)?;
        Ok(Self {
            pool,
            header_timeout,
            connect_poll_interval,
            reality,
        })
    }

    #[must_use]
    pub const fn pool(self) -> H1PacketPoolPolicy {
        self.pool
    }

    #[must_use]
    pub const fn header_timeout(self) -> Duration {
        self.header_timeout
    }

    #[must_use]
    pub const fn connect_poll_interval(self) -> Duration {
        self.connect_poll_interval
    }

    #[must_use]
    pub const fn reality(self) -> RealityClientDeadlinePolicy {
        self.reality
    }
}

pub(super) fn validate_h1_endpoint_durations(
    header_timeout: Duration,
    connect_poll_interval: Duration,
) -> Result<(), VlessXhttpClientEndpointBuildError> {
    for (field, value) in [
        ("h1_header_timeout", header_timeout),
        ("h1_connect_poll_interval", connect_poll_interval),
    ] {
        if value.is_zero() {
            return Err(VlessXhttpClientEndpointBuildError::ZeroDuration { field });
        }
        if Instant::now().checked_add(value).is_none() {
            return Err(VlessXhttpClientEndpointBuildError::DurationOverflow { field });
        }
    }
    Ok(())
}

/// Pure endpoint-construction failures returned before any owner or socket is
/// created.
#[derive(Debug)]
pub enum VlessXhttpClientEndpointBuildError {
    ZeroDuration {
        field: &'static str,
    },
    DurationOverflow {
        field: &'static str,
    },
    WrongProtocol,
    UnsupportedFeature {
        feature: &'static str,
    },
    MissingStream,
    RealityServerRole,
    PlatformCoverage(PlatformNetworkError),
    Vless(VlessRuntimeBuildError),
    Request(PacketRequestBuildError),
    Reality(RealityClientBuildError),
    Tls(rustls::Error),
    TlsServerName(InvalidDnsNameError),
    Xmux(H2XmuxError),
    H1SecurityMismatch {
        configured: &'static str,
        spawn: &'static str,
    },
    PhysicalPortMismatch,
    PhysicalAddressMismatch,
    SourceFamilyMismatch,
}

impl fmt::Display for VlessXhttpClientEndpointBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDuration { field } => write!(formatter, "{field} must be nonzero"),
            Self::DurationOverflow { field } => {
                write!(formatter, "{field} exceeds the monotonic clock range")
            }
            Self::WrongProtocol => formatter.write_str("outbound is not VLESS"),
            Self::UnsupportedFeature { feature } => {
                write!(formatter, "VLESS XHTTP endpoint does not support {feature}")
            }
            Self::MissingStream => {
                formatter.write_str("VLESS XHTTP endpoint requires streamSettings")
            }
            Self::RealityServerRole => {
                formatter.write_str("VLESS XHTTP outbound requires Reality client settings")
            }
            Self::PlatformCoverage(error) => error.fmt(formatter),
            Self::Vless(error) => error.fmt(formatter),
            Self::Request(error) => error.fmt(formatter),
            Self::Reality(error) => error.fmt(formatter),
            Self::Tls(error) => write!(formatter, "ordinary TLS configuration failed: {error}"),
            Self::TlsServerName(error) => write!(formatter, "invalid TLS server name: {error}"),
            Self::Xmux(error) => error.fmt(formatter),
            Self::H1SecurityMismatch { configured, spawn } => write!(
                formatter,
                "H1 endpoint configured {configured} security but {spawn} spawn was requested"
            ),
            Self::PhysicalPortMismatch => {
                formatter.write_str("resolved VLESS endpoint port does not match configuration")
            }
            Self::PhysicalAddressMismatch => formatter
                .write_str("resolved VLESS endpoint address does not match configured literal IP"),
            Self::SourceFamilyMismatch => formatter
                .write_str("VLESS source address family does not match the physical endpoint"),
        }
    }
}

impl Error for VlessXhttpClientEndpointBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlatformCoverage(error) => Some(error),
            Self::Vless(error) => Some(error),
            Self::Request(error) => Some(error),
            Self::Reality(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::TlsServerName(error) => Some(error),
            Self::Xmux(error) => Some(error),
            Self::ZeroDuration { .. }
            | Self::DurationOverflow { .. }
            | Self::WrongProtocol
            | Self::UnsupportedFeature { .. }
            | Self::MissingStream
            | Self::RealityServerRole
            | Self::H1SecurityMismatch { .. }
            | Self::PhysicalPortMismatch
            | Self::PhysicalAddressMismatch
            | Self::SourceFamilyMismatch => None,
        }
    }
}

impl From<VlessRuntimeBuildError> for VlessXhttpClientEndpointBuildError {
    fn from(value: VlessRuntimeBuildError) -> Self {
        Self::Vless(value)
    }
}

impl From<PacketRequestBuildError> for VlessXhttpClientEndpointBuildError {
    fn from(value: PacketRequestBuildError) -> Self {
        Self::Request(value)
    }
}

impl From<RealityClientBuildError> for VlessXhttpClientEndpointBuildError {
    fn from(value: RealityClientBuildError) -> Self {
        Self::Reality(value)
    }
}

impl From<H2XmuxError> for VlessXhttpClientEndpointBuildError {
    fn from(value: H2XmuxError) -> Self {
        Self::Xmux(value)
    }
}

/// Effective XHTTP mode after applying the Reality-specific `auto` rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXhttpClientMode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Clone, Debug)]
pub enum PreparedRequestSet {
    StreamOne(XhttpStreamRequestTemplate),
    StreamUp {
        upload: XhttpStreamRequestTemplate,
        download: XhttpStreamRequestTemplate,
    },
    PacketUp {
        upload: Arc<PacketRequestTemplate>,
        download: XhttpStreamRequestTemplate,
        max_payload_bytes: usize,
    },
}

impl PreparedRequestSet {
    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn replace_download(
        &mut self,
        plan: &XhttpPlan,
        endpoint: PacketHttpEndpoint,
    ) -> Result<(), PacketRequestBuildError> {
        let (template, kind) = match self {
            Self::StreamUp { download, .. } => (download, XhttpStreamRequestKind::StreamDown),
            Self::PacketUp { download, .. } => (download, XhttpStreamRequestKind::PacketDown),
            Self::StreamOne(_) => return Err(PacketRequestBuildError::UnsupportedMode),
        };
        let headers = resolve_fetch_headers(plan)?;
        *template = XhttpStreamRequestTemplate::from_xhttp(plan, kind, endpoint, headers)?;
        Ok(())
    }
}

/// Side-effect-free endpoint plan compiled from one outbound handler.
#[derive(Clone)]
pub struct VlessXhttpClientEndpointPlan {
    pub(super) tag: Box<str>,
    pub(super) server_address: AddressPlan,
    pub(super) server_port: u16,
    pub(super) source: Option<IpAddr>,
    pub(super) native_sources: DirectDialSources,
    pub(super) authority: Box<str>,
    pub(super) mode: VlessXhttpClientMode,
    pub(super) security: PreparedH2Security,
    pub vless: VlessOutboundRuntime,
    pub(super) requests: PreparedRequestSet,
    pub(super) packet_interval: Int32Range,
    pub(super) download: Option<PreparedH2Download>,
    pub xmux: XmuxPlan,
    pub(super) native_xmux: Option<weneed_config_adapter::NativeXmuxPlan>,
    pub(super) conventional_packets: bool,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: VlessXhttpClientEndpointPolicy,
}

#[derive(Clone)]
pub(super) struct PreparedH2Download {
    pub(super) address: AddressPlan,
    pub(super) port: u16,
    pub(super) resolver: Option<DnsResolverId>,
    pub(super) sources: DirectDialSources,
    pub(super) shares_main_target: bool,
    pub(super) inherits_main_headers: bool,
    pub(super) inherits_main_client_cert: bool,
    pub(super) security: PreparedH2Security,
    pub(super) xmux: weneed_config_adapter::NativeXmuxPlan,
}

#[derive(Clone)]
pub(super) enum PreparedH2Security {
    Plain,
    Reality(Box<RealityClientPlan>),
    Tls(
        Box<TlsPlan>,
        Option<Arc<rustls::ClientConfig>>,
        Option<crate::ech_client::PreparedClientEch>,
        Option<Box<crate::raw_tls_config::ClientTlsSessionTemplate>>,
    ),
}
pub(super) enum PreparedH2Connector {
    Plain(Box<(PlatformNetwork, crate::RealityClientDeadlinePolicy)>),
    Reality(Arc<RealityClientConnector>),
    Tls(Arc<crate::ordinary_tls_h2::OrdinaryTlsH2Connector>),
}

impl PreparedH2Connector {
    pub(super) fn pool_at(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        workers: H2ParentWorkerRegistry,
    ) -> RealityH2PacketParentPool {
        match self {
            Self::Plain(inner) => {
                let (platform, deadlines) = &**inner;
                RealityH2PacketParentPool::new_plain_with_context(
                    platform.clone(), *deadlines, address, source, cancellation, workers,
                )
            }
            Self::Reality(connector) => RealityH2PacketParentPool::new_with_context(
                Arc::clone(connector), address, source, cancellation, workers,
            ),
            Self::Tls(connector) => RealityH2PacketParentPool::new_with_tls_context(
                Arc::clone(connector), address, source, cancellation, workers,
            ),
        }
    }
}

pub(super) struct H2ConnectorBuildParams<'a> {
    pub(super) server_address: &'a AddressPlan,
    pub(super) client_version: [u8; 3],
    pub(super) provider: Arc<CryptoProvider>,
    pub(super) verifier: Arc<dyn ServerCertVerifier>,
    pub(super) policy: VlessXhttpClientEndpointPolicy,
    pub(super) platform: PlatformNetwork,
    pub(super) numeric: Arc<crate::h2_numeric::H2NumericCounters>,
    pub(super) enforce_native_version: bool,
}

impl PreparedH2Security {
    pub(super) fn from_plan(
        plan: &StreamSecurityPlan,
        allows_plain: bool,
    ) -> Result<(Self, PlatformNetworkPurpose), VlessXhttpClientEndpointBuildError> {
        match plan {
            StreamSecurityPlan::Reality(RealityPlan::Client(plan)) => Ok((
                Self::Reality(Box::new(plan.clone())),
                PlatformNetworkPurpose::RealityTcp,
            )),
            StreamSecurityPlan::Reality(RealityPlan::Server(_)) => {
                Err(VlessXhttpClientEndpointBuildError::RealityServerRole)
            }
            StreamSecurityPlan::Tls(plan) => {
                if plan.has_h3_capability()
                    || !plan.alpn().iter().any(|protocol| protocol.as_ref() == "h2")
                {
                    return Err(unsupported("tlsSettings.alpn without h2 for H2"));
                }
                Ok((
                    Self::Tls(Box::new(plan.clone()), None, None, None),
                    PlatformNetworkPurpose::FreedomTcp,
                ))
            }
            StreamSecurityPlan::None if allows_plain => {
                Ok((Self::Plain, PlatformNetworkPurpose::FreedomTcp))
            }
            StreamSecurityPlan::None => Err(unsupported("streamSettings.security")),
        }
    }

    pub(super) fn raw_tls(&self) -> Option<&weneed_config_adapter::RawTlsClientPlan> {
        match self {
            Self::Tls(plan, _, _, _) => plan.raw_client(),
            _ => None,
        }
    }

    pub(super) fn has_ech(&self) -> bool {
        self.raw_tls().is_some_and(|raw| raw.ech().is_some())
    }

    pub(super) fn prepare_native_tls(
        &mut self,
        shared_roots: Option<&rustls::RootCertStore>,
        role: Option<crate::ech_client::EchPairRole>,
    ) -> Result<(), VlessXhttpClientEndpointBuildError> {
        if let Self::Tls(plan, prepared, ech, tls_meta) = self {
            if let Some(raw) = plan.raw_client() {
                let meta = if let Some(roots) = shared_roots {
                    crate::raw_tls_config::prepared_client_with_roots_meta(raw, roots)
                } else {
                    crate::raw_tls_config::prepared_client_meta(raw)
                }
                .map_err(h2_tls_prepare_error)?;
                *tls_meta = Some(Box::new(meta.session_template()));
                *prepared = Some(meta.config);
                let prepared_ech = crate::ech_client::PreparedClientEch::prepare_raw(
                    raw,
                    shared_roots,
                    false,
                    false,
                )
                .map_err(h2_tls_prepare_error)?;
                *ech = match (prepared_ech, role) {
                    (Some(e), Some(r)) => Some(e.with_role(r)),
                    (Some(e), None) => Some(e),
                    (None, Some(r)) => Some(crate::ech_client::PreparedClientEch::gate_only(r)),
                    (None, None) => None,
                };
            } else if let Some(r) = role {
                *ech = Some(crate::ech_client::PreparedClientEch::gate_only(r));
            }
        }
        Ok(())
    }

    pub(super) fn connector(
        &self,
        params: H2ConnectorBuildParams<'_>,
    ) -> Result<PreparedH2Connector, VlessXhttpClientEndpointBuildError> {
        let H2ConnectorBuildParams {
            server_address,
            client_version,
            provider,
            verifier,
            policy,
            platform,
            numeric,
            enforce_native_version,
        } = params;
        match self {
            Self::Plain => Ok(PreparedH2Connector::Plain(Box::new((
                platform,
                policy.reality(),
            )))),
            Self::Reality(plan) => Ok(PreparedH2Connector::Reality(Arc::new(
                RealityClientConnector::from_plan_with_platform_and_alpn(
                    plan,
                    client_version,
                    provider,
                    verifier,
                    policy.reality(),
                    platform,
                    &[b"h2", b"http/1.1"],
                )?
                .with_h2_numeric(numeric),
            ))),
            Self::Tls(plan, prepared, ech, tls_meta) => {
                let name = plan
                    .server_name()
                    .map_or_else(|| server_address.as_text(), str::to_owned);
                let name = match ServerName::try_from(name) {
                    Ok(name) => name,
                    Err(err) => {
                        if let Some(raw) = plan.raw_client() {
                            crate::client_tls_verifier::effective_client_server_name(raw, None)
                                .map_err(|_| {
                                    VlessXhttpClientEndpointBuildError::TlsServerName(err)
                                })?
                        } else {
                            return Err(VlessXhttpClientEndpointBuildError::TlsServerName(err));
                        }
                    }
                };
                let config = if let Some(prepared) = prepared {
                    Arc::clone(prepared)
                } else if let Some(raw) = plan.raw_client() {
                    crate::raw_tls_config::prepared_client_with_verifier(raw, &provider, verifier)
                        .map_err(h2_tls_prepare_error)?
                } else {
                    crate::browser_tls::xhttp_client(plan, &provider, verifier)
                        .map_err(VlessXhttpClientEndpointBuildError::Tls)?
                };
                Ok(PreparedH2Connector::Tls(Arc::new(
                    crate::ordinary_tls_h2::OrdinaryTlsH2Connector::new(
                        config,
                        name,
                        platform,
                        policy.reality(),
                    )
                    .with_ech(ech.clone())
                    .with_tls_meta(tls_meta.as_deref().cloned())
                    .require_tls13(plan.raw_client().map_or_else(
                        || {
                            enforce_native_version
                                && plan.fingerprint().is_some_and(
                                    weneed_config_adapter::BrowserFingerprint::is_frozen_template,
                                )
                        },
                        |raw| {
                            raw.options().versions == weneed_config_adapter::TlsVersions::Tls13
                        },
                    )),
                )))
            }
        }
    }
}

pub(super) fn h2_tls_prepare_error(error: crate::RawTlsConfigError) -> VlessXhttpClientEndpointBuildError {
    VlessXhttpClientEndpointBuildError::Tls(rustls::Error::General(error.to_string()))
}

impl fmt::Debug for VlessXhttpClientEndpointPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpClientEndpointPlan")
            .field("tag", &self.tag)
            .field("server_address", &"[redacted]")
            .field("source", &self.source.map(|_| "[configured]"))
            .field("authority", &"[redacted]")
            .field("mode", &self.mode)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl VlessXhttpClientEndpointPlan {
    #[must_use]
    pub fn without_uplink_ack(mut self) -> Self {
        self.conventional_packets = true;
        self
    }

    /// # Errors
    ///
    /// Returns `VlessXhttpClientEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn prepare_native_tls(mut self) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        let shared_roots = match (
            self.security.raw_tls(),
            self.download.as_ref().and_then(|leg| leg.security.raw_tls()),
        ) {
            (Some(main), Some(download))
                if !main.insecure()
                    && !download.insecure()
                    && main.trust().is_none()
                    && download.trust().is_none()
                    && main.verify_server_names().is_none()
                    && download.verify_server_names().is_none()
                    && main.root_certificates().is_some()
                    && main.root_certificates() == download.root_certificates()
                    && !main.trust_auto_reload()
                    && !download.trust_auto_reload()
                    && main.client_cert().is_none()
                    && download.client_cert().is_none() =>
            {
                Some(crate::raw_tls_config::read_client_roots(main).map_err(h2_tls_prepare_error)?)
            }
            _ => None,
        };
        let (main_role, dl_role) = if let Some(leg) = self.download.as_ref()
            && (leg.inherits_main_headers || leg.inherits_main_client_cert)
            && (self.security.has_ech() || leg.security.has_ech())
        {
            let pair = crate::ech_client::SharedMainEchIdentity::new();
            (
                Some(crate::ech_client::EchPairRole::Main(pair.clone())),
                Some(crate::ech_client::EchPairRole::DownloadGate(pair)),
            )
        } else {
            (None, None)
        };
        self.security.prepare_native_tls(shared_roots.as_ref(), main_role)?;
        if let Some(leg) = self.download.as_mut() {
            leg.security.prepare_native_tls(shared_roots.as_ref(), dl_role)?;
        }
        Ok(self)
    }

    /// Compiles one exact VLESS/TLS-or-REALITY/XHTTP-H2 endpoint without DNS, TLS,
    /// threads, random sampling, or socket creation.
    ///
    /// # Errors
    ///
    /// Rejects every unsupported wrapper/transport/security/source shape,
    /// invalid VLESS runtime shape, missing platform coverage, or request plan.
    #[allow(
        clippy::too_many_lines,
        reason = "Validate outbound transport, security, download leg, and request plan together before building endpoint plan"
    )]
    pub fn from_outbound(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        policy: VlessXhttpClientEndpointPolicy,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        if outbound.target_strategy() != DomainStrategyPlan::AsIs {
            return Err(unsupported("targetStrategy"));
        }
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("mux"));
        }
        let source = match outbound.send_through() {
            None => None,
            Some(send_through) if send_through.prefix().is_some() => {
                return Err(unsupported("sendThrough.prefix"));
            }
            Some(send_through) => match send_through.address() {
                SendThroughAddressPlan::Ip(address) => Some(*address),
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => {
                    return Err(unsupported("sendThrough"));
                }
            },
        };

        let OutboundProtocolPlan::Vless(vless_plan) = outbound.protocol() else {
            return Err(VlessXhttpClientEndpointBuildError::WrongProtocol);
        };
        let stream = outbound
            .stream()
            .ok_or(VlessXhttpClientEndpointBuildError::MissingStream)?;
        if stream.address().is_some() {
            return Err(unsupported("streamSettings.address"));
        }
        if stream.port().is_some() {
            return Err(unsupported("streamSettings.port"));
        }
        if stream.network() != StreamNetwork::Xhttp {
            return Err(unsupported("streamSettings.network"));
        }
        let native_h2 = stream.xhttp().is_some_and(|plan| {
            matches!(plan.native(), Some(weneed_config_adapter::NativeXhttpPlan::Outbound {
                version: weneed_config_adapter::XhttpHttpVersion::H2, ..
            }))
        });
        let (security, purpose) = PreparedH2Security::from_plan(stream.security(), native_h2)?;
        let xhttp = stream
            .xhttp()
            .ok_or_else(|| unsupported("streamSettings.xhttpSettings"))?
            .clone();
        platform
            .validate_coverage(&[purpose])
            .map_err(VlessXhttpClientEndpointBuildError::PlatformCoverage)?;

        let vless = VlessOutboundRuntime::from_plan(vless_plan)?;
        let authority = match &security {
            PreparedH2Security::Plain => h1_authority(&xhttp, None, vless_plan),
            PreparedH2Security::Reality(plan) => effective_authority(&xhttp, plan, vless_plan),
            PreparedH2Security::Tls(plan, _, _, _) => {
                h1_authority(&xhttp, plan.server_name(), vless_plan)
            }
        };
        let scheme = if matches!(security, PreparedH2Security::Plain) {
            PacketHttpScheme::Http
        } else {
            PacketHttpScheme::Https
        };
        let endpoint = PacketHttpEndpoint::new(scheme, authority.clone())?;
        let headers = resolve_fetch_headers(&xhttp)?;
        let (mode, mut requests) = prepare_requests(
            &xhttp,
            endpoint,
            headers,
            matches!(security, PreparedH2Security::Reality(_)),
        )?;
        let download = stream
            .xhttp_download()
            .map(|leg| {
                if mode != VlessXhttpClientMode::StreamUp {
                    return Err(unsupported("independent XHTTP/H2 download requires stream-up"));
                }
                let Some(weneed_config_adapter::NativeXhttpPlan::Outbound {
                    version: weneed_config_adapter::XhttpHttpVersion::H2,
                    xmux,
                }) = leg.transport.native()
                else {
                    return Err(unsupported("XHTTP/H2 download requires H2"));
                };
                let (security, purpose) = PreparedH2Security::from_plan(&leg.security, true)?;
                platform.validate_coverage(&[purpose])
                    .map_err(VlessXhttpClientEndpointBuildError::PlatformCoverage)?;
                let scheme = if matches!(security, PreparedH2Security::Plain) {
                    PacketHttpScheme::Http
                } else {
                    PacketHttpScheme::Https
                };
                let endpoint = PacketHttpEndpoint::new(scheme, leg.transport.host())?;
                requests.replace_download(&leg.transport, endpoint)?;
                Ok(PreparedH2Download {
                    address: leg.server.clone(),
                    port: leg.port,
                    resolver: leg.resolver,
                    sources: leg.sources,
                    shares_main_target: leg.shares_main_target,
                    inherits_main_headers: leg.inherits_main_headers,
                    inherits_main_client_cert: leg.inherits_main_client_cert,
                    security,
                    xmux,
                })
            })
            .transpose()?;

        Ok(Self {
            tag: outbound.tag().to_owned().into_boxed_str(),
            server_address: vless_plan.address().clone(),
            server_port: vless_plan.port(),
            source,
            native_sources: vless_plan.physical_sources(),
            authority: authority.into_boxed_str(),
            mode,
            security,
            vless,
            requests,
            packet_interval: native_packet_interval(&xhttp),
            download,
            xmux: xhttp.xmux().clone(),
            native_xmux: match xhttp.native() {
                Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) => Some(xmux),
                _ => None,
            },
            conventional_packets: xhttp.native().is_some(),
            platform,
            policy,
        })
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn server_address(&self) -> &AddressPlan {
        &self.server_address
    }

    #[must_use]
    pub const fn server_port(&self) -> u16 {
        self.server_port
    }

    #[must_use]
    pub fn download_target(&self) -> Option<(&AddressPlan, u16, Option<DnsResolverId>)> {
        self.download
            .as_ref()
            .filter(|leg| !leg.shares_main_target)
            .map(|leg| (&leg.address, leg.port, leg.resolver))
    }

    #[must_use]
    pub const fn source(&self) -> Option<IpAddr> {
        self.source
    }

    pub(super) fn bind_source(&self, address: SocketAddr) -> Option<IpAddr> {
        self.source
            .or_else(|| self.native_sources.for_address(address.ip()))
    }

    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    #[must_use]
    pub const fn mode(&self) -> VlessXhttpClientMode {
        self.mode
    }

    #[must_use]
    pub const fn policy(&self) -> VlessXhttpClientEndpointPolicy {
        self.policy
    }
}

