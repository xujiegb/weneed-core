// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AddressPlan, Arc, DirectDialSources, DomainStrategyPlan, Duration, Int32Range, IpAddr,
    OutboundHandlerPlan, OutboundProtocolPlan, PACKET_WRITE_CHUNK_BYTES, PacketHeader,
    PacketHttpEndpoint, PacketHttpScheme, PacketRequestBuildError, PacketRequestTemplate,
    PacketUpSelection, PlatformNetwork, PlatformNetworkPurpose, PreparedRequestSet,
    RealityClientPlan, RealityPlan, ResolvedPacketFetchHeaders, SendThroughAddressPlan,
    SocketAddr, StreamNetwork, StreamSecurityPlan, TlsPlan, VlessOutboundPlan,
    VlessOutboundRuntime, VlessXhttpClientEndpointBuildError, VlessXhttpClientMode,
    VlessXhttpH1ClientEndpointPolicy, XhttpMode, XhttpPlan, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate, XmuxPlan, fmt,
};
use super::plan_h2::h2_tls_prepare_error;

#[derive(Clone)]
pub(super) enum PreparedH1Security {
    Plain,
    Tls(TlsPlan),
    Reality(RealityClientPlan),
}

impl PreparedH1Security {
    pub(super) const fn name(&self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Tls(_) => "TLS",
            Self::Reality(_) => "Reality",
        }
    }
}

/// Side-effect-free TCP H1 packet-up endpoint plan.
#[derive(Clone)]
pub struct VlessXhttpH1ClientEndpointPlan {
    pub(super) tag: Box<str>,
    pub(super) server_address: AddressPlan,
    pub(super) server_port: u16,
    pub(super) source: Option<IpAddr>,
    pub(super) native_sources: DirectDialSources,
    pub(super) authority: Box<str>,
    pub(super) security: PreparedH1Security,
    pub(super) vless: VlessOutboundRuntime,
    pub(super) upload: Arc<PacketRequestTemplate>,
    pub(super) download: XhttpStreamRequestTemplate,
    pub(super) max_payload_bytes: usize,
    pub(super) packet_interval: Int32Range,
    pub(super) xmux: XmuxPlan,
    pub(super) conventional_packets: bool,
    pub(super) native_xmux: Option<weneed_config_adapter::NativeXmuxPlan>,
    pub(super) native_tls: Option<Arc<rustls::ClientConfig>>,
    pub(super) native_tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    pub(super) native_ech: Option<crate::ech_client::PreparedClientEch>,
    pub(super) platform: PlatformNetwork,
    pub(super) policy: VlessXhttpH1ClientEndpointPolicy,
}

impl fmt::Debug for VlessXhttpH1ClientEndpointPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpH1ClientEndpointPlan")
            .field("tag", &self.tag)
            .field("server_address", &"[redacted]")
            .field("source", &self.source.map(|_| "[configured]"))
            .field("authority", &"[redacted]")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl VlessXhttpH1ClientEndpointPlan {
    /// # Errors
    ///
    /// Returns `VlessXhttpClientEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn prepare_native_tls(mut self) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        if let PreparedH1Security::Tls(plan) = &self.security
            && let Some(raw) = plan.raw_client()
        {
            let meta = crate::raw_tls_config::prepared_client_meta(raw)
                .map_err(h2_tls_prepare_error)?;
            self.native_tls_meta = Some(meta.session_template());
            self.native_tls = Some(meta.config);
            self.native_ech = crate::ech_client::PreparedClientEch::prepare_raw(
                raw, None, false, false,
            )
            .map_err(h2_tls_prepare_error)?;
        }
        Ok(self)
    }

    #[must_use]
    pub fn without_uplink_ack(mut self) -> Self {
        self.conventional_packets = true;
        self
    }

    /// Compiles one explicit packet-up VLESS/XHTTP-H1 endpoint over plain
    /// TCP, ordinary TLS, or Reality.
    ///
    /// Browser fetch shorthands and an omitted User-Agent are rejected: an H1
    /// transport must not silently claim a browser's HTTP/2-capable profile.
    ///
    /// # Errors
    ///
    /// Rejects unsupported wrappers, an H1-incompatible TLS ALPN set,
    /// non-packet modes, uncovered platform policy, malformed VLESS state, or
    /// request plans before DNS, threads, randomness, or sockets are used.
    pub fn from_outbound(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        policy: VlessXhttpH1ClientEndpointPolicy,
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
        let xhttp = stream
            .xhttp()
            .ok_or_else(|| unsupported("streamSettings.xhttpSettings"))?
            .clone();
        if xhttp.mode() != XhttpMode::PacketUp {
            return Err(unsupported("streamSettings.xhttpSettings.mode for H1"));
        }
        let (security, authority, endpoint) =
            prepare_h1_transport(stream.security(), &xhttp, vless_plan, &platform)?;
        let vless = VlessOutboundRuntime::from_plan(vless_plan)?;
        let headers = resolve_h1_fetch_headers(&xhttp)?;
        let upload = Arc::new(PacketRequestTemplate::from_xhttp(
            &xhttp,
            PacketUpSelection::Explicit,
            endpoint.clone(),
            headers.clone(),
        )?);
        let download = XhttpStreamRequestTemplate::from_xhttp(
            &xhttp,
            XhttpStreamRequestKind::PacketDown,
            endpoint,
            headers,
        )?;
        let max_payload_bytes = effective_packet_payload_bytes(&xhttp)?;

        Ok(Self {
            tag: outbound.tag().to_owned().into_boxed_str(),
            server_address: vless_plan.address().clone(),
            server_port: vless_plan.port(),
            source,
            native_sources: vless_plan.physical_sources(),
            authority: authority.into_boxed_str(),
            security,
            vless,
            upload,
            download,
            max_payload_bytes,
            packet_interval: native_packet_interval(&xhttp),
            xmux: xhttp.xmux().clone(),
            conventional_packets: xhttp.native().is_some(),
            native_xmux: match xhttp.native() {
                Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) => Some(xmux),
                _ => None,
            },
            native_tls: None,
            native_tls_meta: None,
            native_ech: None,
            platform,
            policy,
        })
    }

    /// Compiles one explicit packet-up VLESS/XHTTP-H1 endpoint, deriving the
    /// H1 pool policy from the plan's XMUX configuration through the
    /// legacy Xray fixed-pool mapping (constant six across every topology).
    /// This is the production construction point for the physical H1 pool;
    /// [`from_outbound`](Self::from_outbound) remains the operator-explicit
    /// variant for narrowed pools. XMUX extraction is validated first, so
    /// error precedence can differ from `from_outbound` only for inputs
    /// whose stream is absent or not XHTTP.
    ///
    /// # Errors
    ///
    /// Rejects the same unsupported wrappers as `from_outbound` plus zero or
    /// monotonic-clock-overflowing endpoint durations.
    pub fn from_outbound_with_xmux_pool(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        header_timeout: Duration,
        connect_poll_interval: Duration,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        let stream = outbound
            .stream()
            .ok_or(VlessXhttpClientEndpointBuildError::MissingStream)?;
        if stream.network() != StreamNetwork::Xhttp {
            return Err(unsupported("streamSettings.network"));
        }
        let xhttp = stream
            .xhttp()
            .ok_or_else(|| unsupported("streamSettings.xhttpSettings"))?;
        let mut policy = VlessXhttpH1ClientEndpointPolicy::for_xmux(
            xhttp.xmux(),
            header_timeout,
            connect_poll_interval,
        )?;
        if let Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) = xhttp.native()
            && let weneed_config_adapter::NativeXmuxCapacity::H1 {
                max_connections_per_entry,
                ..
            } = xmux.capacity
        {
            policy.pool = policy
                .pool
                .with_native_connection_limit(max_connections_per_entry);
        }
        Self::from_outbound(outbound, platform, policy)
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
    pub const fn policy(&self) -> VlessXhttpH1ClientEndpointPolicy {
        self.policy
    }

    /// The logical XMUX plan, resolved independently from the physical H1
    /// pool mapping.
    #[must_use]
    pub const fn xmux(&self) -> &XmuxPlan {
        &self.xmux
    }
}

pub(super) fn prepare_h1_transport(
    security_plan: &StreamSecurityPlan,
    xhttp: &XhttpPlan,
    vless: &VlessOutboundPlan,
    platform: &PlatformNetwork,
) -> Result<(PreparedH1Security, String, PacketHttpEndpoint), VlessXhttpClientEndpointBuildError> {
    let (security, purpose, scheme) = match security_plan {
        StreamSecurityPlan::None => (
            PreparedH1Security::Plain,
            PlatformNetworkPurpose::FreedomTcp,
            PacketHttpScheme::Http,
        ),
        StreamSecurityPlan::Tls(plan) => {
            let native_h1_without_alpn = plan.alpn().is_empty()
                && matches!(xhttp.native(), Some(weneed_config_adapter::NativeXhttpPlan::Outbound {
                    version: weneed_config_adapter::XhttpHttpVersion::H1, ..
                }));
            if !native_h1_without_alpn && !plan
                .alpn()
                .iter()
                .any(|protocol| protocol.as_ref() == "http/1.1")
            {
                return Err(unsupported("tlsSettings.alpn without http/1.1 for H1"));
            }
            (
                PreparedH1Security::Tls(plan.clone()),
                PlatformNetworkPurpose::FreedomTcp,
                PacketHttpScheme::Https,
            )
        }
        StreamSecurityPlan::Reality(RealityPlan::Client(plan)) => (
            PreparedH1Security::Reality(plan.clone()),
            PlatformNetworkPurpose::RealityTcp,
            PacketHttpScheme::Https,
        ),
        StreamSecurityPlan::Reality(RealityPlan::Server(_)) => {
            return Err(VlessXhttpClientEndpointBuildError::RealityServerRole);
        }
    };
    platform
        .validate_coverage(&[purpose])
        .map_err(VlessXhttpClientEndpointBuildError::PlatformCoverage)?;
    let authority = match &security {
        PreparedH1Security::Plain => h1_authority(xhttp, None, vless),
        PreparedH1Security::Tls(plan) => h1_authority(xhttp, plan.server_name(), vless),
        PreparedH1Security::Reality(plan) => effective_authority(xhttp, plan, vless),
    };
    let endpoint = PacketHttpEndpoint::new(scheme, authority.clone())?;
    Ok((security, authority, endpoint))
}

pub(super) fn unsupported(feature: &'static str) -> VlessXhttpClientEndpointBuildError {
    VlessXhttpClientEndpointBuildError::UnsupportedFeature { feature }
}

pub(super) fn h1_authority(
    xhttp: &XhttpPlan,
    security_server_name: Option<&str>,
    vless: &VlessOutboundPlan,
) -> String {
    if !xhttp.host().is_empty() {
        xhttp.host().to_owned()
    } else if let Some(server_name) = security_server_name {
        server_name.to_owned()
    } else {
        vless.address().as_text()
    }
}

pub(super) fn effective_authority(
    xhttp: &XhttpPlan,
    reality: &RealityClientPlan,
    vless: &VlessOutboundPlan,
) -> String {
    if !xhttp.host().is_empty() {
        xhttp.host().to_owned()
    } else if !reality.server_name().is_empty() {
        reality.server_name().to_owned()
    } else {
        vless.address().as_text()
    }
}

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn prepare_requests(
    xhttp: &XhttpPlan,
    endpoint: PacketHttpEndpoint,
    headers: ResolvedPacketFetchHeaders,
    reality: bool,
) -> Result<(VlessXhttpClientMode, PreparedRequestSet), PacketRequestBuildError> {
    match xhttp.mode() {
        XhttpMode::Auto if !reality => Ok((
            VlessXhttpClientMode::PacketUp,
            PreparedRequestSet::PacketUp {
                upload: Arc::new(PacketRequestTemplate::from_xhttp(
                    xhttp,
                    PacketUpSelection::ResolvedAuto,
                    endpoint.clone(),
                    headers.clone(),
                )?),
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::PacketDown,
                    endpoint,
                    headers,
                )?,
                max_payload_bytes: effective_packet_payload_bytes(xhttp)?,
            },
        )),
        XhttpMode::Auto | XhttpMode::StreamOne => Ok((
            VlessXhttpClientMode::StreamOne,
            PreparedRequestSet::StreamOne(XhttpStreamRequestTemplate::from_xhttp(
                xhttp,
                XhttpStreamRequestKind::StreamOneUpload,
                endpoint,
                headers,
            )?),
        )),
        XhttpMode::StreamUp => Ok((
            VlessXhttpClientMode::StreamUp,
            PreparedRequestSet::StreamUp {
                upload: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::StreamUpUpload,
                    endpoint.clone(),
                    headers.clone(),
                )?,
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::StreamDown,
                    endpoint,
                    headers,
                )?,
            },
        )),
        XhttpMode::PacketUp => Ok((
            VlessXhttpClientMode::PacketUp,
            PreparedRequestSet::PacketUp {
                upload: Arc::new(PacketRequestTemplate::from_xhttp(
                    xhttp,
                    PacketUpSelection::Explicit,
                    endpoint.clone(),
                    headers.clone(),
                )?),
                download: XhttpStreamRequestTemplate::from_xhttp(
                    xhttp,
                    XhttpStreamRequestKind::PacketDown,
                    endpoint,
                    headers,
                )?,
                max_payload_bytes: effective_packet_payload_bytes(xhttp)?,
            },
        )),
    }
}

pub(super) fn effective_packet_payload_bytes(xhttp: &XhttpPlan) -> Result<usize, PacketRequestBuildError> {
    let configured = xhttp.stream_up().max_each_post_bytes().to();
    if configured == 0 {
        return Ok(PACKET_WRITE_CHUNK_BYTES);
    }
    let configured =
        usize::try_from(configured).map_err(|_| PacketRequestBuildError::InvalidRequestPlan)?;
    Ok(configured.min(PACKET_WRITE_CHUNK_BYTES))
}

pub(super) fn native_packet_interval(xhttp: &XhttpPlan) -> Int32Range {
    xhttp.native().map_or_else(Int32Range::default, |_| xhttp.stream_up().min_posts_interval_ms())
}

pub const DEFAULT_NATIVE_XHTTP_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

/// # Errors
///
/// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
pub fn resolve_fetch_headers(
    xhttp: &XhttpPlan,
) -> Result<ResolvedPacketFetchHeaders, PacketRequestBuildError> {
    let header_pairs = xhttp.outbound_header_fields();
    let mut fields = if xhttp.native().is_some() && !header_pairs.is_empty() {
        header_pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect::<Vec<_>>()
    } else {
        xhttp
            .headers()
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>()
    };
    if xhttp.native().is_some() {
        if find_header(&fields, "User-Agent").is_none() {
            set_header(&mut fields, "User-Agent", DEFAULT_NATIVE_XHTTP_USER_AGENT);
        }
        return materialize_fetch_headers(fields);
    }
    let user_agent = find_header(&fields, "User-Agent").map(|(_, value)| value.to_owned());
    let browser = user_agent.as_deref().unwrap_or("chrome");
    match browser {
        "chrome" => apply_fetch_profile(&mut fields, FetchProfile::Chrome),
        "edge" => apply_fetch_profile(&mut fields, FetchProfile::Edge),
        "firefox" => apply_fetch_profile(&mut fields, FetchProfile::Firefox),
        "safari" => apply_fetch_profile(&mut fields, FetchProfile::Safari),
        "curl" => apply_fetch_profile(&mut fields, FetchProfile::Curl),
        "golang" => remove_header(&mut fields, "User-Agent"),
        _ => {}
    }
    materialize_fetch_headers(fields)
}

pub(super) fn resolve_h1_fetch_headers(
    xhttp: &XhttpPlan,
) -> Result<ResolvedPacketFetchHeaders, VlessXhttpClientEndpointBuildError> {
    if xhttp.native().is_some() {
        return resolve_fetch_headers(xhttp).map_err(Into::into);
    }
    let mut fields = xhttp
        .headers()
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<Vec<_>>();
    let user_agent = find_header(&fields, "User-Agent")
        .map(|(_, value)| value.as_str())
        .ok_or_else(|| unsupported("implicit browser fetch profile over H1"))?;
    match user_agent {
        "chrome" | "edge" | "firefox" | "safari" => {
            return Err(unsupported("browser fetch profile over H1"));
        }
        "curl" => apply_fetch_profile(&mut fields, FetchProfile::Curl),
        "golang" => remove_header(&mut fields, "User-Agent"),
        _ => {}
    }
    materialize_fetch_headers(fields).map_err(Into::into)
}

pub(super) fn materialize_fetch_headers(
    fields: Vec<(String, String)>,
) -> Result<ResolvedPacketFetchHeaders, PacketRequestBuildError> {
    ResolvedPacketFetchHeaders::new(
        fields
            .into_iter()
            .map(|(name, value)| PacketHeader::new(name, value.into_bytes()))
            .collect::<Result<Vec<_>, _>>()?,
    )
}

#[derive(Clone, Copy)]
pub(super) enum FetchProfile {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Curl,
}

pub(super) fn apply_fetch_profile(fields: &mut Vec<(String, String)>, profile: FetchProfile) {
    const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";
    const FIREFOX_UA: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0";
    const SAFARI_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15";

    match profile {
        FetchProfile::Chrome | FetchProfile::Edge => {
            set_header(
                fields,
                "Sec-CH-UA",
                if matches!(profile, FetchProfile::Chrome) {
                    "\"Not(A:Brand\";v=\"99\", \"Chromium\";v=\"133\", \"Google Chrome\";v=\"133\""
                } else {
                    "\"Not(A:Brand\";v=\"99\", \"Chromium\";v=\"133\", \"Microsoft Edge\";v=\"133\""
                },
            );
            set_header(fields, "Sec-CH-UA-Mobile", "?0");
            set_header(fields, "Sec-CH-UA-Platform", "\"Windows\"");
            set_header(fields, "DNT", "1");
            set_header(
                fields,
                "User-Agent",
                if matches!(profile, FetchProfile::Chrome) {
                    CHROME_UA
                } else {
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0"
                },
            );
            set_header(fields, "Accept-Language", "en-US,en;q=0.9");
        }
        FetchProfile::Firefox => {
            set_header(fields, "User-Agent", FIREFOX_UA);
            set_header(fields, "DNT", "1");
            set_header(fields, "Accept-Language", "en-US,en;q=0.5");
        }
        FetchProfile::Safari => {
            set_header(fields, "User-Agent", SAFARI_UA);
            set_header(fields, "Accept-Language", "en-US,en;q=0.9");
        }
        FetchProfile::Curl => {
            set_header(fields, "User-Agent", "curl/8.12.1");
            return;
        }
    }

    set_header(fields, "Sec-Fetch-Mode", "cors");
    set_header(fields, "Sec-Fetch-Dest", "empty");
    set_header(fields, "Sec-Fetch-Site", "same-origin");
    set_default_header(
        fields,
        "Priority",
        match profile {
            FetchProfile::Chrome | FetchProfile::Edge => "u=1, i",
            FetchProfile::Firefox => "u=4",
            FetchProfile::Safari => "u=3, i",
            FetchProfile::Curl => unreachable!(),
        },
    );
    set_default_header(fields, "Cache-Control", "no-cache");
    set_default_header(fields, "Pragma", "no-cache");
    set_default_header(fields, "Accept", "*/*");
}

pub(super) fn find_header<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a (String, String)> {
    fields
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
}

pub(super) fn set_header(fields: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, current)) = fields
        .iter_mut()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    {
        value.clone_into(current);
    } else {
        fields.push((name.to_owned(), value.to_owned()));
    }
}

pub(super) fn set_default_header(fields: &mut Vec<(String, String)>, name: &str, value: &str) {
    if find_header(fields, name).is_none() {
        fields.push((name.to_owned(), value.to_owned()));
    }
}

pub(super) fn remove_header(fields: &mut Vec<(String, String)>, name: &str) {
    fields.retain(|(candidate, _)| !candidate.eq_ignore_ascii_case(name));
}

