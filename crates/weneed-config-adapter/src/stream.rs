// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::grpc::parse_grpc_value;
use crate::http_upgrade::parse_http_upgrade_value;
use crate::json::{JsonObject, field_path, parse_root};
use crate::legacy_http::parse_legacy_http;
use crate::mkcp::parse_mkcp_value;
use crate::quic::parse_quic_value;
use crate::reality::parse_reality_value;
use crate::tls::{
    parse_grpc_tls_value, parse_http_upgrade_tls_value, parse_legacy_h2_tls_value,
    parse_quic_tls_value, parse_raw_tls_value, parse_tls_value, parse_ws_tls_value,
    parse_xhttp_inbound_tls_value,
};
use crate::ws::parse_ws_value;
use crate::xhttp::parse_xhttp_value;
use crate::{
    ConfigError, ConfigErrorKind, GrpcPlan, HttpUpgradePlan, LegacyHttpPlan, MkcpPlan, QuicPlan,
    RealityPlan, TcpHttpHeaderPlan, TlsPlan, WsPlan, XhttpPlan,
};

/// Transport protocol implemented by the current Rust executable boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamNetwork {
    Tcp,
    Xhttp,
    Ws,
    HttpUpgrade,
    Grpc,
    Http1,
    H2,
    Mkcp,
    Quic,
}

impl StreamNetwork {
    #[must_use]
    pub const fn is_legacy_http(self) -> bool {
        matches!(self, Self::Http1 | Self::H2)
    }
}

/// Validated stream security selection.
#[derive(Debug)]
pub enum StreamSecurityPlan {
    None,
    Tls(TlsPlan),
    Reality(RealityPlan),
}

impl StreamSecurityPlan {
    pub(crate) fn clear_server_ktls(&mut self) -> bool {
        match self {
            Self::None | Self::Reality(crate::RealityPlan::Client(_)) => false,
            Self::Tls(tls) => tls.clear_server_ktls(),
            Self::Reality(crate::RealityPlan::Server(server)) => server.clear_ktls(),
        }
    }

    pub(crate) fn reality_server_mut(&mut self) -> Option<&mut crate::RealityServerPlan> {
        match self {
            Self::Reality(crate::RealityPlan::Server(server)) => Some(server),
            Self::None | Self::Tls(_) | Self::Reality(crate::RealityPlan::Client(_)) => None,
        }
    }
}

pub(crate) enum NativeTransport {
    Tcp(Option<TcpHttpHeaderPlan>),
    Ws(WsPlan),
    HttpUpgrade(HttpUpgradePlan),
    Grpc(GrpcPlan),
    Http1(LegacyHttpPlan),
    H2(LegacyHttpPlan),
    Mkcp(MkcpPlan),
    Quic(QuicPlan),
    Xhttp(Box<XhttpPlan>),
}

/// Validated official `streamSettings` plan for the implemented R6 surface.
#[derive(Debug)]
pub struct StreamPlan {
    address: Option<String>,
    port: Option<u16>,
    network: StreamNetwork,
    security: StreamSecurityPlan,
    handshake_timeout_secs: Option<u64>,
    tcp_header: Option<TcpHttpHeaderPlan>,
    xhttp: Option<XhttpPlan>,
    xhttp_download: Option<Box<crate::NativeXhttpDownloadPlan>>,
    ws: Option<WsPlan>,
    grpc: Option<GrpcPlan>,
    http_upgrade: Option<HttpUpgradePlan>,
    legacy_http: Option<LegacyHttpPlan>,
    mkcp: Option<MkcpPlan>,
    quic: Option<QuicPlan>,
    pending_trusted_xff: Option<(Value, String)>,
    explicit_trusted_xff_unix_path: Option<Box<str>>,
    trusted_proxies: Option<Arc<crate::native::SourceList>>,
}

impl StreamPlan {
    pub(crate) fn native(transport: NativeTransport, security: StreamSecurityPlan) -> Self {
        let mut stream = Self {
            address: None,
            port: None,
            network: StreamNetwork::Tcp,
            security,
            handshake_timeout_secs: None,
            tcp_header: None,
            xhttp: None,
            xhttp_download: None,
            ws: None,
            grpc: None,
            http_upgrade: None,
            legacy_http: None,
            mkcp: None,
            quic: None,
            pending_trusted_xff: None,
            explicit_trusted_xff_unix_path: None,
            trusted_proxies: None,
        };
        stream.network = match transport {
            NativeTransport::Tcp(header) => {
                stream.tcp_header = header;
                StreamNetwork::Tcp
            }
            NativeTransport::Ws(plan) => {
                stream.ws = Some(plan);
                StreamNetwork::Ws
            }
            NativeTransport::HttpUpgrade(plan) => {
                stream.http_upgrade = Some(plan);
                StreamNetwork::HttpUpgrade
            }
            NativeTransport::Grpc(plan) => {
                stream.grpc = Some(plan);
                StreamNetwork::Grpc
            }
            NativeTransport::Http1(plan) => {
                stream.legacy_http = Some(plan);
                StreamNetwork::Http1
            }
            NativeTransport::H2(plan) => {
                stream.legacy_http = Some(plan);
                StreamNetwork::H2
            }
            NativeTransport::Mkcp(plan) => {
                stream.mkcp = Some(plan);
                StreamNetwork::Mkcp
            }
            NativeTransport::Quic(plan) => {
                stream.quic = Some(plan);
                StreamNetwork::Quic
            }
            NativeTransport::Xhttp(plan) => {
                stream.xhttp = Some(*plan);
                StreamNetwork::Xhttp
            }
        };
        stream
    }

    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    #[must_use]
    pub const fn network(&self) -> StreamNetwork {
        self.network
    }

    #[must_use]
    pub const fn security(&self) -> &StreamSecurityPlan {
        &self.security
    }

    pub(crate) const fn security_mut(&mut self) -> &mut StreamSecurityPlan {
        &mut self.security
    }

    pub(crate) fn with_handshake_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.handshake_timeout_secs = secs;
        self
    }

    /// Optional per-security `handshakeTimeoutSecs` override.
    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }

    #[must_use]
    pub const fn xhttp(&self) -> Option<&XhttpPlan> {
        self.xhttp.as_ref()
    }

    #[must_use]
    pub const fn tcp_header(&self) -> Option<&TcpHttpHeaderPlan> {
        self.tcp_header.as_ref()
    }

    pub(crate) fn with_xhttp_download(mut self, download: crate::NativeXhttpDownloadPlan) -> Self {
        self.xhttp_download = Some(Box::new(download));
        self
    }

    #[must_use]
    pub fn xhttp_download(&self) -> Option<&crate::NativeXhttpDownloadPlan> {
        self.xhttp_download.as_deref()
    }

    pub(crate) fn xhttp_mut(&mut self) -> Option<&mut XhttpPlan> {
        self.xhttp.as_mut()
    }

    pub(crate) fn xhttp_download_mut(&mut self) -> Option<&mut crate::NativeXhttpDownloadPlan> {
        self.xhttp_download.as_deref_mut()
    }

    #[must_use]
    pub const fn ws(&self) -> Option<&WsPlan> {
        self.ws.as_ref()
    }

    #[must_use]
    pub const fn http_upgrade(&self) -> Option<&HttpUpgradePlan> {
        self.http_upgrade.as_ref()
    }

    #[must_use]
    pub const fn grpc(&self) -> Option<&GrpcPlan> {
        self.grpc.as_ref()
    }

    #[must_use]
    pub const fn legacy_http(&self) -> Option<&LegacyHttpPlan> {
        self.legacy_http.as_ref()
    }

    #[must_use]
    pub const fn mkcp(&self) -> Option<&MkcpPlan> {
        self.mkcp.as_ref()
    }

    #[must_use]
    pub const fn quic(&self) -> Option<&QuicPlan> {
        self.quic.as_ref()
    }

    pub(crate) fn with_pending_trusted_xff(mut self, raw: Option<(Value, String)>) -> Self {
        self.pending_trusted_xff = raw;
        self
    }

    pub(crate) fn take_pending_trusted_xff(&mut self) -> Option<(Value, String)> {
        self.pending_trusted_xff.take()
    }

    pub(crate) fn set_trusted_proxies(
        &mut self,
        proxies: Option<Arc<crate::native::SourceList>>,
    ) {
        self.trusted_proxies = proxies;
    }

    pub(crate) fn set_explicit_trusted_xff_unix_path(&mut self, path: Option<Box<str>>) {
        self.explicit_trusted_xff_unix_path = path;
    }

    pub(crate) fn explicit_trusted_xff_unix_path(&self) -> Option<&str> {
        self.explicit_trusted_xff_unix_path.as_deref()
    }

    pub(crate) fn strip_unix_trusted_proxies(&mut self) {
        if let Some(ref list) = self.trusted_proxies
            && list.trusts_unix()
        {
            self.trusted_proxies = list.strip_unix().map(Arc::new);
        }
    }

    #[must_use]
    pub fn trusted_proxies(&self) -> Option<&Arc<crate::native::SourceList>> {
        self.trusted_proxies.as_ref()
    }
}

/// Parses and validates one official `streamSettings` object.
///
/// Official aliases retain their legacy Xray precedence: `rawSettings` replaces
/// `tcpSettings`, and `xhttpSettings` replaces `splithttpSettings`, when the
/// preferred field is non-null. A non-null `method` overrides `network`.
/// TCP/XHTTP admit their existing security combinations. WS and `HTTPUpgrade` admit none or
/// strict TLS1.3 with HTTP/1.1 ALPN. gRPC admits none, REALITY, or strict TLS1.3
/// with h2 ALPN. Legacy H1 uses plaintext and legacy H2 uses TLS. mKCP uses
/// stream security none. `V2Ray` QUIC requires strict TLS1.3. Other effective transport,
/// security, socket, and masking options fail explicitly.
///
/// # Errors
///
/// Returns a path-bearing error for malformed JSON, invalid composition,
/// unknown fields, or an effective option outside the current Rust surface.
pub fn parse_stream_json(input: &str) -> Result<StreamPlan, ConfigError> {
    parse_stream_object(parse_root(input)?)
}

struct NestedValue {
    path: String,
    value: Value,
}

pub(crate) fn parse_stream_object(object: JsonObject) -> Result<StreamPlan, ConfigError> {
    parse_stream_object_for_role(object, false)
}

pub(crate) fn parse_inbound_stream_object(object: JsonObject) -> Result<StreamPlan, ConfigError> {
    parse_stream_object_for_role(object, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "legacy streamSettings parser handles all official transport/security alias precedence and conflict checks in one pass"
)]
fn parse_stream_object_for_role(
    mut object: JsonObject,
    inbound: bool,
) -> Result<StreamPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let address = take_optional_string(&mut object, "address")?;
    let port = take_optional_port(&mut object, "port")?;
    let network_value = take_string_or_empty(&mut object, "network")?;
    let method = take_optional_method(&mut object)?;
    let security_value = take_string_or_empty(&mut object, "security")?;

    let final_mask = take_nested_value(&mut object, "finalmask")?;
    let tls_settings = take_nested_value(&mut object, "tlsSettings")?;
    let reality_settings = take_nested_value(&mut object, "realitySettings")?;
    let raw_settings = take_nested_value(&mut object, "rawSettings")?;
    let tcp_settings = take_nested_value(&mut object, "tcpSettings")?;
    let xhttp_settings = take_nested_value(&mut object, "xhttpSettings")?;
    let splithttp_settings = take_nested_value(&mut object, "splithttpSettings")?;
    let kcp_settings = take_nested_value(&mut object, "kcpSettings")?;
    let quic_settings = take_nested_value(&mut object, "quicSettings")?;
    let grpc_settings = take_nested_value(&mut object, "grpcSettings")?;
    let ws_settings = take_nested_value(&mut object, "wsSettings")?;
    let http_settings = take_nested_value(&mut object, "httpSettings")?;
    let httpupgrade_settings = take_nested_value(&mut object, "httpupgradeSettings")?;
    let hysteria_settings = take_nested_value(&mut object, "hysteriaSettings")?;
    let socket_settings = take_nested_value(&mut object, "sockopt")?;
    object.finish()?;

    reject_effective_value(final_mask.as_ref(), "finalmask")?;
    let effective_tcp = raw_settings
        .map(|settings| (settings, "rawSettings"))
        .or_else(|| tcp_settings.map(|settings| (settings, "tcpSettings")));
    if let Some((settings, field)) = effective_tcp.as_ref() {
        reject_effective_value(Some(settings), field)?;
    }
    reject_effective_value(hysteria_settings.as_ref(), "hysteriaSettings")?;
    reject_effective_value(socket_settings.as_ref(), "sockopt")?;

    let effective_xhttp = xhttp_settings.or(splithttp_settings);
    let (network_field, network_value) = method
        .as_deref()
        .map_or(("network", network_value.as_str()), |method| {
            ("method", method)
        });
    let (network, xhttp, ws, grpc, http_upgrade) = compile_network(
        &source_path,
        network_field,
        network_value,
        [
            effective_xhttp,
            ws_settings,
            grpc_settings,
            httpupgrade_settings,
        ],
        inbound,
    )?;
    let legacy_http = if network.is_legacy_http() {
        let settings = http_settings.ok_or_else(|| missing_field(&source_path, "httpSettings"))?;
        Some(parse_legacy_http(settings.value, settings.path)?.with_versions(
            if network == StreamNetwork::H2 {
                crate::LegacyHttpVersions::H2Only
            } else {
                crate::LegacyHttpVersions::H1Only
            },
        ))
    } else {
        reject_present_conflict(http_settings.as_ref(), "network", "httpSettings")?;
        None
    };
    let mkcp = if network == StreamNetwork::Mkcp {
        Some(match kcp_settings {
            Some(settings) => parse_mkcp_value(settings.value, settings.path)?,
            None => MkcpPlan::default(),
        })
    } else {
        reject_effective_value(kcp_settings.as_ref(), "kcpSettings")?;
        None
    };
    let quic = if network == StreamNetwork::Quic {
        Some(match quic_settings {
            Some(settings) => parse_quic_value(settings.value, settings.path)?,
            None => QuicPlan::default(),
        })
    } else {
        reject_present_conflict(quic_settings.as_ref(), "network", "quicSettings")?;
        None
    };
    let security = compile_security(
        &source_path,
        &security_value,
        tls_settings,
        reality_settings,
        network,
        inbound,
    )?;

    Ok(StreamPlan {
        address,
        port,
        network,
        security,
        handshake_timeout_secs: None,
        xhttp,
        xhttp_download: None,
        tcp_header: None,
        ws,
        grpc,
        http_upgrade,
        legacy_http,
        mkcp,
        quic,
        pending_trusted_xff: None,
        explicit_trusted_xff_unix_path: None,
        trusted_proxies: None,
    })
}

type CompiledNetwork = (
    StreamNetwork,
    Option<XhttpPlan>,
    Option<WsPlan>,
    Option<GrpcPlan>,
    Option<HttpUpgradePlan>,
);

fn compile_network(
    source_path: &str,
    network_field: &str,
    network_value: &str,
    [
        effective_xhttp,
        ws_settings,
        grpc_settings,
        httpupgrade_settings,
    ]: [Option<NestedValue>; 4],
    inbound: bool,
) -> Result<CompiledNetwork, ConfigError> {
    if network_field == "method" && network_value.is_empty() {
        return Err(unsupported_field(source_path, "method"));
    }
    let network = match network_value.to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => StreamNetwork::Tcp,
        "xhttp" | "splithttp" => StreamNetwork::Xhttp,
        "ws" | "websocket" => StreamNetwork::Ws,
        "httpupgrade" => StreamNetwork::HttpUpgrade,
        "grpc" => StreamNetwork::Grpc,
        "http1" => StreamNetwork::Http1,
        "h2" => StreamNetwork::H2,
        "kcp" | "mkcp" => StreamNetwork::Mkcp,
        "quic" => StreamNetwork::Quic,
        _ => return Err(unsupported_field(source_path, network_field)),
    };
    if network != StreamNetwork::HttpUpgrade {
        reject_effective_value(httpupgrade_settings.as_ref(), "httpupgradeSettings")?;
    }
    let (xhttp, ws, grpc, http_upgrade) = match network {
        StreamNetwork::Tcp => {
            reject_effective_conflict(effective_xhttp.as_ref(), "network", "xhttpSettings")?;
            reject_effective_conflict(ws_settings.as_ref(), "network", "wsSettings")?;
            reject_present_conflict(grpc_settings.as_ref(), "network", "grpcSettings")?;
            (None, None, None, None)
        }
        StreamNetwork::Xhttp => {
            reject_effective_conflict(ws_settings.as_ref(), "network", "wsSettings")?;
            reject_present_conflict(grpc_settings.as_ref(), "network", "grpcSettings")?;
            let settings = effective_xhttp.unwrap_or_else(|| NestedValue {
                path: field_path(source_path, "xhttpSettings"),
                value: Value::Object(Map::new()),
            });
            (
                Some(parse_xhttp_value(settings.value, settings.path)?),
                None,
                None,
                None,
            )
        }
        StreamNetwork::Ws => {
            reject_present_conflict(effective_xhttp.as_ref(), "network", "xhttpSettings")?;
            reject_present_conflict(grpc_settings.as_ref(), "network", "grpcSettings")?;
            let settings = ws_settings.unwrap_or_else(|| NestedValue {
                path: field_path(source_path, "wsSettings"),
                value: Value::Object(Map::new()),
            });
            (
                None,
                Some(parse_ws_value(settings.value, settings.path)?),
                None,
                None,
            )
        }
        StreamNetwork::Grpc => {
            reject_present_conflict(effective_xhttp.as_ref(), "network", "xhttpSettings")?;
            reject_present_conflict(ws_settings.as_ref(), "network", "wsSettings")?;
            let settings = grpc_settings.unwrap_or_else(|| NestedValue {
                path: field_path(source_path, "grpcSettings"),
                value: Value::Object(Map::new()),
            });
            (
                None,
                None,
                Some(parse_grpc_value(settings.value, settings.path, inbound)?),
                None,
            )
        }
        StreamNetwork::HttpUpgrade => {
            reject_present_conflict(effective_xhttp.as_ref(), "network", "xhttpSettings")?;
            reject_present_conflict(ws_settings.as_ref(), "network", "wsSettings")?;
            reject_present_conflict(grpc_settings.as_ref(), "network", "grpcSettings")?;
            let settings = httpupgrade_settings.unwrap_or_else(|| NestedValue {
                path: field_path(source_path, "httpupgradeSettings"),
                value: Value::Object(Map::new()),
            });
            (
                None,
                None,
                None,
                Some(parse_http_upgrade_value(
                    settings.value,
                    settings.path,
                    inbound,
                )?),
            )
        }
        StreamNetwork::Http1 | StreamNetwork::H2 | StreamNetwork::Mkcp | StreamNetwork::Quic => {
            reject_present_conflict(effective_xhttp.as_ref(), "network", "xhttpSettings")?;
            reject_present_conflict(ws_settings.as_ref(), "network", "wsSettings")?;
            reject_present_conflict(grpc_settings.as_ref(), "network", "grpcSettings")?;
            (None, None, None, None)
        }
    };
    Ok((network, xhttp, ws, grpc, http_upgrade))
}

#[allow(
    clippy::too_many_lines,
    reason = "stream security compiler validates the full transport-by-security compatibility matrix"
)]
fn compile_security(
    source_path: &str,
    security_value: &str,
    tls_settings: Option<NestedValue>,
    reality_settings: Option<NestedValue>,
    network: StreamNetwork,
    inbound: bool,
) -> Result<StreamSecurityPlan, ConfigError> {
    if network == StreamNetwork::Quic {
        reject_present_conflict(reality_settings.as_ref(), "network", "realitySettings")?;
        if !security_value.eq_ignore_ascii_case("tls") {
            return Err(ConfigError::new(
                field_path(source_path, "security"),
                ConfigErrorKind::InvalidValue { reason: "V2Ray QUIC requires stream security tls" },
            ));
        }
    }
    if network == StreamNetwork::Mkcp {
        reject_present_conflict(tls_settings.as_ref(), "network", "tlsSettings")?;
        reject_present_conflict(reality_settings.as_ref(), "network", "realitySettings")?;
        return if security_value.is_empty() || security_value.eq_ignore_ascii_case("none") {
            Ok(StreamSecurityPlan::None)
        } else {
            Err(ConfigError::new(
                field_path(source_path, "security"),
                ConfigErrorKind::InvalidValue {
                    reason: "mKCP requires stream security none",
                },
            ))
        };
    }
    if network.is_legacy_http() {
        reject_present_conflict(reality_settings.as_ref(), "network", "realitySettings")?;
        let reason = match network {
            StreamNetwork::Http1
                if !security_value.is_empty() && !security_value.eq_ignore_ascii_case("none") =>
            {
                Some("legacy HTTP/1.1 requires plaintext security")
            }
            StreamNetwork::H2 if !security_value.eq_ignore_ascii_case("tls") => {
                Some("legacy HTTP/2 requires ordinary TLS")
            }
            _ => None,
        };
        if let Some(reason) = reason {
            return Err(ConfigError::new(
                field_path(source_path, "security"),
                ConfigErrorKind::InvalidValue { reason },
            ));
        }
        if network == StreamNetwork::Http1 {
            reject_present_conflict(tls_settings.as_ref(), "network", "tlsSettings")?;
        }
    }
    if matches!(network, StreamNetwork::Ws | StreamNetwork::HttpUpgrade) {
        reject_present_conflict(reality_settings.as_ref(), "network", "realitySettings")?;
        if security_value.eq_ignore_ascii_case("reality") {
            return Err(ConfigError::new(
                field_path(source_path, "security"),
                ConfigErrorKind::InvalidValue {
                    reason: if network == StreamNetwork::HttpUpgrade {
                        "HTTPUpgrade does not support REALITY security"
                    } else {
                        "WebSocket does not support REALITY security"
                    },
                },
            ));
        }
        if !security_value.eq_ignore_ascii_case("tls") {
            reject_present_conflict(tls_settings.as_ref(), "security", "tlsSettings")?;
        }
    }
    if network == StreamNetwork::Grpc {
        if !security_value.eq_ignore_ascii_case("reality") {
            reject_present_conflict(reality_settings.as_ref(), "security", "realitySettings")?;
        }
        if !security_value.eq_ignore_ascii_case("tls") {
            reject_present_conflict(tls_settings.as_ref(), "security", "tlsSettings")?;
        }
    }
    match security_value.to_ascii_lowercase().as_str() {
        "" | "none" => {
            reject_effective_conflict(tls_settings.as_ref(), "security", "tlsSettings")?;
            reject_effective_conflict(reality_settings.as_ref(), "security", "realitySettings")?;
            Ok(StreamSecurityPlan::None)
        }
        "tls" => {
            reject_effective_conflict(reality_settings.as_ref(), "security", "realitySettings")?;
            let settings = tls_settings.unwrap_or_else(|| NestedValue {
                path: field_path(source_path, "tlsSettings"),
                value: Value::Object(Map::new()),
            });
            let tls = match network {
                StreamNetwork::Tcp => parse_raw_tls_value(settings.value, settings.path, inbound)?,
                StreamNetwork::Xhttp if inbound => {
                    parse_xhttp_inbound_tls_value(settings.value, settings.path)?
                }
                StreamNetwork::Xhttp => parse_tls_value(settings.value, settings.path)?,
                StreamNetwork::Ws => parse_ws_tls_value(settings.value, settings.path, inbound)?,
                StreamNetwork::HttpUpgrade => {
                    parse_http_upgrade_tls_value(settings.value, settings.path, inbound)?
                }
                StreamNetwork::Grpc => {
                    parse_grpc_tls_value(settings.value, settings.path, inbound)?
                }
                StreamNetwork::H2 => {
                    parse_legacy_h2_tls_value(settings.value, settings.path, inbound)?
                }
                StreamNetwork::Http1 => unreachable!("plaintext security checked above"),
                StreamNetwork::Mkcp => unreachable!("mKCP security validated above"),
                StreamNetwork::Quic => parse_quic_tls_value(settings.value, settings.path, inbound)?,
            };
            Ok(StreamSecurityPlan::Tls(tls))
        }
        "reality" => {
            reject_effective_conflict(tls_settings.as_ref(), "security", "tlsSettings")?;
            let settings =
                reality_settings.ok_or_else(|| missing_field(source_path, "realitySettings"))?;
            Ok(StreamSecurityPlan::Reality(parse_reality_value(
                settings.value,
                settings.path,
            )?))
        }
        _ => Err(unsupported_field(source_path, "security")),
    }
}

fn reject_present_conflict(
    settings: Option<&NestedValue>,
    first: &'static str,
    second: &'static str,
) -> Result<(), ConfigError> {
    if let Some(settings) = settings {
        return Err(ConfigError::new(
            settings.path.clone(),
            ConfigErrorKind::ConflictingFields { first, second },
        ));
    }
    Ok(())
}

fn reject_effective_conflict(
    settings: Option<&NestedValue>,
    first: &'static str,
    second: &'static str,
) -> Result<(), ConfigError> {
    if let Some(settings) = settings
        && value_is_effective(&settings.value)
    {
        return Err(ConfigError::new(
            settings.path.clone(),
            ConfigErrorKind::ConflictingFields { first, second },
        ));
    }
    Ok(())
}

fn take_optional_string(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.is_empty() => Ok(None),
        Some(Value::String(value)) if value.starts_with("env:") => Err(ConfigError::new(
            path,
            ConfigErrorKind::UnsupportedField {
                field: field.to_owned(),
            },
        )),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_optional_port(object: &mut JsonObject, field: &str) -> Result<Option<u16>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => {
            let port = value
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .ok_or_else(|| {
                    ConfigError::new(
                        path.clone(),
                        ConfigErrorKind::IntegerOutOfRange { target: "u16" },
                    )
                })?;
            Ok((port != 0).then_some(port))
        }
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 16-bit integer",
            },
        )),
    }
}

fn take_string_or_empty(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_optional_method(object: &mut JsonObject) -> Result<Option<String>, ConfigError> {
    match object.take("method")? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(ConfigError::new(
            object.field_path("method"),
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_nested_value(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<NestedValue>, ConfigError> {
    let path = object.field_path(field);
    Ok(object
        .take(field)?
        .filter(|value| !value.is_null())
        .map(|value| NestedValue { path, value }))
}

fn reject_effective_value(
    nested: Option<&NestedValue>,
    canonical: &str,
) -> Result<(), ConfigError> {
    if let Some(nested) = nested.filter(|nested| value_is_effective(&nested.value)) {
        return Err(ConfigError::new(
            nested.path.clone(),
            ConfigErrorKind::UnsupportedField {
                field: canonical.to_owned(),
            },
        ));
    }
    Ok(())
}

fn value_is_effective(value: &Value) -> bool {
    !matches!(value, Value::Null) && !matches!(value, Value::Object(fields) if fields.is_empty())
}

fn missing_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::MissingField {
            field: field.to_owned(),
        },
    )
}

fn unsupported_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RealityFingerprint, RealityPlan, XhttpMode};

    const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn composes_xhttp_and_reality_client_plans() {
        let plan = parse_stream_json(&format!(
            r#"{{
                "network":"xhttp",
                "security":"reality",
                "realitySettings":{{
                    "fingerprint":"chrome",
                    "serverName":"example.com",
                    "password":"{ZERO_KEY}",
                    "shortId":"0102"
                }},
                "xhttpSettings":{{"mode":"packet-up","path":"/api"}}
            }}"#
        ))
        .unwrap();
        assert_eq!(plan.network(), StreamNetwork::Xhttp);
        assert_eq!(plan.xhttp().map(XhttpPlan::mode), Some(XhttpMode::PacketUp));
        let StreamSecurityPlan::Reality(RealityPlan::Client(reality)) = plan.security() else {
            panic!("expected Reality client security");
        };
        assert_eq!(reality.fingerprint(), Some(RealityFingerprint::Chrome133));
    }

    #[test]
    fn composes_xhttp_and_strict_ordinary_tls() {
        let plan = parse_stream_json(
            r#"{
                "network":"xhttp",
                "security":"tls",
                "tlsSettings":{
                    "serverName":"edge.example",
                    "alpn":["h2","http/1.1"],
                    "allowInsecure":false
                },
                "xhttpSettings":{"mode":"packet-up","path":"/api"}
            }"#,
        )
        .unwrap();
        let StreamSecurityPlan::Tls(tls) = plan.security() else {
            panic!("expected ordinary TLS security");
        };
        assert_eq!(tls.server_name(), Some("edge.example"));
        assert_eq!(
            tls.alpn().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            ["h2", "http/1.1"]
        );
    }

    #[test]
    fn xhttp_alias_has_official_precedence() {
        let plan = parse_stream_json(
            r#"{
            "network":"splithttp",
            "xhttpSettings":{"mode":"stream-one"},
            "splithttpSettings":{"unknownIgnoredByAlias":true}
        }"#,
        )
        .unwrap();
        assert_eq!(
            plan.xhttp().map(XhttpPlan::mode),
            Some(XhttpMode::StreamOne)
        );
    }

    #[test]
    fn raw_alias_has_official_precedence() {
        let plan = parse_stream_json(
            r#"{
            "network":"tcp",
            "rawSettings":{},
            "tcpSettings":{"header":{"type":"unsupported-shadow"}}
        }"#,
        )
        .unwrap();
        assert_eq!(plan.network(), StreamNetwork::Tcp);

        let raw_error =
            parse_stream_json(r#"{"network":"tcp","rawSettings":{"header":{"type":"http"}}}"#)
                .unwrap_err();
        assert_eq!(raw_error.path(), "$.rawSettings");

        let tcp_error = parse_stream_json(
            r#"{"network":"tcp","rawSettings":null,"tcpSettings":{"header":{"type":"http"}}}"#,
        )
        .unwrap_err();
        assert_eq!(tcp_error.path(), "$.tcpSettings");
    }

    #[test]
    fn defaults_to_plain_tcp() {
        let plan = parse_stream_json("{}").unwrap();
        assert_eq!(plan.network(), StreamNetwork::Tcp);
        assert!(matches!(plan.security(), StreamSecurityPlan::None));
        assert!(plan.xhttp().is_none());
    }

    #[test]
    fn rejects_reality_settings_without_reality_security() {
        let error = parse_stream_json(
            r#"{
            "network":"xhttp",
            "realitySettings":{"serverName":"example.com"}
        }"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.realitySettings");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::ConflictingFields { .. }
        ));
    }

    #[test]
    fn rejects_tls_settings_without_tls_security_and_cross_security_settings() {
        let tls_without_security = parse_stream_json(
            r#"{
                "network":"xhttp",
                "tlsSettings":{"serverName":"edge.example"}
            }"#,
        )
        .unwrap_err();
        assert_eq!(tls_without_security.path(), "$.tlsSettings");
        assert!(matches!(
            tls_without_security.kind(),
            ConfigErrorKind::ConflictingFields { .. }
        ));

        let reality_with_tls = parse_stream_json(&format!(
            r#"{{
                "network":"xhttp","security":"reality",
                "tlsSettings":{{"serverName":"edge.example"}},
                "realitySettings":{{
                    "fingerprint":"chrome","serverName":"example.com",
                    "password":"{ZERO_KEY}","shortId":"0102"
                }}
            }}"#
        ))
        .unwrap_err();
        assert_eq!(reality_with_tls.path(), "$.tlsSettings");
    }

    #[test]
    fn validates_explicit_empty_reality_settings_as_present() {
        let error = parse_stream_json(
            r#"{
            "security":"reality",
            "realitySettings":{}
        }"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.realitySettings.serverName");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::MissingField { field } if field == "serverName"
        ));
    }

    #[test]
    fn rejects_effective_socket_and_unimplemented_transport_options() {
        let socket_error = parse_stream_json(r#"{"sockopt":{"mark":1}}"#).unwrap_err();
        assert_eq!(socket_error.path(), "$.sockopt");

        let network_error = parse_stream_json(r#"{"network":"unimplemented"}"#).unwrap_err();
        assert_eq!(network_error.path(), "$.network");
    }
}
