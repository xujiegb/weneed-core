// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Legacy JSON inbound/outbound handler parsers (`parse_inbound_handler_json`, `parse_outbound_handler_json`).

use std::net::IpAddr;

use serde_json::{Map, Value};

use super::{
    DirectDialSources, DomainStrategyPlan, FreedomOutboundPlan, InboundHandlerPlan,
    InboundListenPlan, InboundListenerCaps, InboundProtocolPlan, InboundSocketOptions,
    OutboundDialOptions, OutboundHandlerPlan, OutboundProtocolPlan, PortRangePlan,
    SendThroughAddressPlan, SendThroughPlan, SessionMuxPlan, SniffingPlan, SniffingProtocol,
};
use crate::anytls::parse_anytls_outbound_object;
use crate::json::{JsonObject, field_path, parse_root};
use crate::socks::parse_socks_inbound_object;
use crate::stream::{parse_inbound_stream_object, parse_stream_object};
use crate::trojan::parse_trojan_outbound_object;
use crate::vless::{parse_address, parse_vless_inbound_object, parse_vless_outbound_object};
use crate::vmess::parse_vmess_outbound_object;
use crate::{
    AddressPlan, ConfigError, ConfigErrorKind, StreamNetwork, StreamPlan, StreamSecurityPlan,
    VlessFlow, VlessInboundDecryptionPlan, VlessOutboundEncryptionPlan,
};

/// Parses one official inbound handler object.
///
/// # Errors
///
/// Rejects malformed wrappers, unsupported protocols/listeners/exclusions,
/// missing ports, and any nested plan outside the current Rust surface.
pub fn parse_inbound_handler_json(input: &str) -> Result<InboundHandlerPlan, ConfigError> {
    parse_inbound_handler_object(parse_root(input)?)
}

/// Parses one official outbound handler object.
///
/// # Errors
///
/// Rejects malformed wrappers, unsupported protocols and chain proxies, and
/// effective protocol features not represented by the validated plan.
pub fn parse_outbound_handler_json(input: &str) -> Result<OutboundHandlerPlan, ConfigError> {
    parse_outbound_handler_object(parse_root(input)?)
}

#[allow(
    clippy::too_many_lines,
    reason = "legacy inbound handler parser validates protocol, stream transport, and flow/encryption combinations together"
)]
pub(crate) fn parse_inbound_handler_object(
    mut object: JsonObject,
) -> Result<InboundHandlerPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let protocol = take_string_or_empty(&mut object, "protocol")?;
    let port = object.take("port")?;
    let listen = object.take("listen")?;
    let settings = take_settings_object(&mut object, "settings")?;
    let tag = take_string_or_empty(&mut object, "tag")?;
    let stream = take_optional_object(&mut object, "streamSettings")?;
    let sniffing = take_optional_object(&mut object, "sniffing")?;
    object.finish()?;

    let port_path = field_path(&source_path, "port");
    let ports = match port {
        None | Some(Value::Null) => {
            return Err(ConfigError::new(
                port_path,
                ConfigErrorKind::MissingField {
                    field: "port".to_owned(),
                },
            ));
        }
        Some(value) => parse_port_list(value, &port_path)?,
    };

    let listen = parse_listen_address(listen, &field_path(&source_path, "listen"))?;
    let stream = stream.map(parse_inbound_stream_object).transpose()?;
    let sniffing = sniffing.map(parse_sniffing_object).transpose()?;
    let protocol = if protocol.eq_ignore_ascii_case("vless") {
        InboundProtocolPlan::Vless(parse_vless_inbound_object(settings)?)
    } else if protocol.eq_ignore_ascii_case("socks") {
        InboundProtocolPlan::Socks(parse_socks_inbound_object(settings)?)
    } else {
        return Err(ConfigError::new(
            field_path(&source_path, "protocol"),
            ConfigErrorKind::InvalidValue {
                reason: "only the VLESS and SOCKS inbound protocols are implemented",
            },
        ));
    };

    if matches!(&protocol, InboundProtocolPlan::Socks(_)) {
        validate_socks_handler_wrapper(
            &listen,
            &ports,
            stream.as_ref(),
            sniffing.as_ref(),
            &source_path,
        )?;
    }
    if let InboundProtocolPlan::Vless(vless) = &protocol
        && stream
            .as_ref()
            .is_some_and(|plan| plan.network().is_legacy_http())
        && let Some(user) = vless
            .users()
            .iter()
            .find(|user| user.flow() != VlessFlow::None)
    {
        return Err(invalid_value(
            user.flow_source_path(),
            "legacy HTTP requires empty VLESS flow",
        ));
    }
    if let InboundProtocolPlan::Vless(vless) = &protocol
        && stream.as_ref().is_some_and(|stream| {
            matches!(
                stream.network(),
                StreamNetwork::Ws | StreamNetwork::Grpc | StreamNetwork::HttpUpgrade
            )
        })
        && matches!(vless.decryption(), VlessInboundDecryptionPlan::None)
        && let Some(user) = vless
            .users()
            .iter()
            .find(|user| user.flow() != VlessFlow::None)
    {
        return Err(invalid_value(
            user.flow_source_path(),
            match stream.as_ref().map(StreamPlan::network) {
                Some(StreamNetwork::Grpc) => "Vision over gRPC requires VLESS Encryption",
                Some(StreamNetwork::HttpUpgrade) => {
                    "Vision over HTTPUpgrade requires VLESS Encryption"
                }
                _ => "Vision over WebSocket requires VLESS Encryption",
            },
        ));
    }
    let stream_network = stream.as_ref().map(StreamPlan::network);
    if stream_network == Some(StreamNetwork::Quic)
        && !matches!(&protocol, InboundProtocolPlan::Vless(_))
    {
        return Err(invalid_value(
            &field_path(&field_path(&source_path, "streamSettings"), "network"),
            "V2Ray QUIC inbound requires the VLESS protocol",
        ));
    }
    if let InboundProtocolPlan::Vless(vless) = &protocol
        && let Some(network @ (StreamNetwork::Mkcp | StreamNetwork::Quic)) = stream_network
    {
        let quic = network == StreamNetwork::Quic;
        if !quic && !matches!(vless.decryption(), VlessInboundDecryptionPlan::None) {
            return Err(invalid_value(
                &field_path(&field_path(&source_path, "settings"), "decryption"),
                "mKCP requires VLESS decryption none",
            ));
        }
        if let Some(user) = vless
            .users()
            .iter()
            .find(|user| user.flow() != VlessFlow::None)
        {
            return Err(invalid_value(
                user.flow_source_path(),
                if quic {
                    "V2Ray QUIC requires empty VLESS flow"
                } else {
                    "mKCP requires empty VLESS flow"
                },
            ));
        }
    }

    Ok(InboundHandlerPlan {
        tag,
        name: None,
        listen,
        ports,
        stream,
        sniffing,
        protocol,
        access_control: None,
        socket_options: InboundSocketOptions::default(),
        additional_tcp_listeners: Box::default(),
        additional_udp_listeners: Box::default(),
        host_selections: Box::default(),
        unix_listeners: Box::default(),
        detour: None,
        policy: None,
        handshake_timeout_secs: None,
        listener_caps: InboundListenerCaps::native_tcp(),
    })
}

fn validate_socks_handler_wrapper(
    listen: &InboundListenPlan,
    ports: &[PortRangePlan],
    stream: Option<&StreamPlan>,
    sniffing: Option<&SniffingPlan>,
    source_path: &str,
) -> Result<(), ConfigError> {
    if matches!(listen, InboundListenPlan::Any) {
        return Err(invalid_value(
            &field_path(source_path, "listen"),
            "SOCKS inbound requires an explicit IP or localhost listener",
        ));
    }
    if !matches!(ports, [port] if port.from != 0 && port.from == port.to) {
        return Err(invalid_value(
            &field_path(source_path, "port"),
            "SOCKS inbound requires exactly one non-zero port",
        ));
    }
    if sniffing.is_some_and(SniffingPlan::enabled) {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "sniffing"), "enabled"),
            "SOCKS inbound sniffing is not implemented by R7U",
        ));
    }
    let Some(stream) = stream else {
        return Ok(());
    };
    let stream_path = field_path(source_path, "streamSettings");
    if stream.address().is_some() {
        return Err(unsupported(&stream_path, "address"));
    }
    if stream.port().is_some() {
        return Err(unsupported(&stream_path, "port"));
    }
    if stream.network() != StreamNetwork::Tcp {
        return Err(invalid_value(
            &field_path(&stream_path, "network"),
            "SOCKS inbound requires the plain TCP transport",
        ));
    }
    if !matches!(stream.security(), StreamSecurityPlan::None) {
        return Err(invalid_value(
            &field_path(&stream_path, "security"),
            "SOCKS inbound transport security is not implemented by R7U",
        ));
    }
    Ok(())
}

pub(crate) fn parse_outbound_handler_object(
    mut object: JsonObject,
) -> Result<OutboundHandlerPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let protocol = take_string_or_empty(&mut object, "protocol")?;
    let send_through = take_optional_string(&mut object, "sendThrough")?;
    let tag = take_string_or_empty(&mut object, "tag")?;
    let settings = take_settings_object(&mut object, "settings")?;
    let stream = take_optional_object(&mut object, "streamSettings")?;
    let proxy_settings = object.take("proxySettings")?;
    let mux = take_optional_object(&mut object, "mux")?;
    let target_strategy = take_string_or_empty(&mut object, "targetStrategy")?;
    object.finish()?;

    if let Some(value) = proxy_settings
        && !value.is_null()
    {
        return Err(ConfigError::new(
            field_path(&source_path, "proxySettings"),
            ConfigErrorKind::UnsupportedField {
                field: "proxySettings".to_owned(),
            },
        ));
    }

    let send_through = send_through
        .map(|value| parse_send_through(&value, &field_path(&source_path, "sendThrough")))
        .transpose()?;
    let target_strategy = parse_domain_strategy(
        &target_strategy,
        &field_path(&source_path, "targetStrategy"),
    )?;
    let stream = stream.map(parse_stream_object).transpose()?;
    let mux = mux.map(parse_session_mux_object).transpose()?;

    let protocol = match protocol.to_ascii_lowercase().as_str() {
        "vless" => OutboundProtocolPlan::Vless(parse_vless_outbound_object(settings)?),
        "trojan" => OutboundProtocolPlan::Trojan(parse_trojan_outbound_object(settings)?),
        "anytls" => OutboundProtocolPlan::AnyTls(parse_anytls_outbound_object(settings)?),
        "vmess" => OutboundProtocolPlan::Vmess(parse_vmess_outbound_object(settings)?),
        "direct" | "freedom" => OutboundProtocolPlan::Freedom(parse_freedom_object(settings)?),
        "block" | "blackhole" => {
            parse_blackhole_object(settings)?;
            OutboundProtocolPlan::Blackhole
        }
        _ => {
            return Err(ConfigError::new(
                field_path(&source_path, "protocol"),
                ConfigErrorKind::InvalidValue {
                    reason: "outbound protocol is not implemented",
                },
            ));
        }
    };

    validate_vmess_outbound(&protocol, stream.as_ref(), mux.as_ref(), &source_path)?;
    validate_tunnel_outbound(&protocol, stream.as_ref(), mux.as_ref(), &source_path)?;

    Ok(OutboundHandlerPlan {
        tag,
        name: None,
        send_through,
        target_strategy,
        stream,
        mux,
        protocol,
        egress_filter: None,
        dial_options: OutboundDialOptions::default(),
        policy: None,
        connect_timeout_secs: None,
    })
}

fn validate_vmess_outbound(
    protocol: &OutboundProtocolPlan,
    stream: Option<&StreamPlan>,
    mux: Option<&SessionMuxPlan>,
    source_path: &str,
) -> Result<(), ConfigError> {
    if !matches!(protocol, OutboundProtocolPlan::Vmess(_)) {
        return Ok(());
    }

    let stream_path = field_path(source_path, "streamSettings");
    if let Some(stream) = stream {
        if stream.network() != StreamNetwork::Tcp {
            return Err(invalid_value(
                &field_path(&stream_path, "network"),
                "VMess outbound currently supports only native TCP transport",
            ));
        }
        if !matches!(stream.security(), StreamSecurityPlan::None) {
            return Err(invalid_value(
                &field_path(&stream_path, "security"),
                "VMess outbound currently requires stream security none",
            ));
        }
    }
    if mux.is_some_and(SessionMuxPlan::enabled) {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "mux"), "enabled"),
            "VMess outbound session Mux is not implemented",
        ));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "tunnel outbound validator enforces transport-by-protocol compatibility matrix across all legacy transports"
)]
fn validate_tunnel_outbound(
    protocol: &OutboundProtocolPlan,
    stream: Option<&StreamPlan>,
    mux: Option<&SessionMuxPlan>,
    source_path: &str,
) -> Result<(), ConfigError> {
    if stream.is_some_and(|plan| plan.network().is_legacy_http()) {
        let OutboundProtocolPlan::Vless(vless) = protocol else {
            return Err(invalid_value(
                &field_path(&field_path(source_path, "streamSettings"), "network"),
                "legacy HTTP outbound requires the VLESS protocol",
            ));
        };
        if vless.user().flow() != VlessFlow::None {
            return Err(invalid_value(
                vless.user().flow_source_path(),
                "legacy HTTP requires empty VLESS flow",
            ));
        }
        if mux.is_some_and(SessionMuxPlan::enabled) {
            return Err(invalid_value(
                &field_path(&field_path(source_path, "mux"), "enabled"),
                "legacy HTTP does not support session Mux",
            ));
        }
        return Ok(());
    }
    if let Some(network @ (StreamNetwork::Mkcp | StreamNetwork::Quic)) =
        stream.map(StreamPlan::network)
    {
        let quic = network == StreamNetwork::Quic;
        let OutboundProtocolPlan::Vless(vless) = protocol else {
            return Err(invalid_value(
                &field_path(&field_path(source_path, "streamSettings"), "network"),
                if quic {
                    "V2Ray QUIC outbound requires the VLESS protocol"
                } else {
                    "mKCP outbound requires the VLESS protocol"
                },
            ));
        };
        if vless.user().flow() != VlessFlow::None {
            return Err(invalid_value(
                vless.user().flow_source_path(),
                if quic {
                    "V2Ray QUIC requires empty VLESS flow"
                } else {
                    "mKCP requires empty VLESS flow"
                },
            ));
        }
        if !quic && !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None) {
            return Err(invalid_value(
                &field_path(&field_path(source_path, "settings"), "encryption"),
                "mKCP requires VLESS encryption none",
            ));
        }
        if mux.is_some_and(SessionMuxPlan::enabled) {
            return Err(invalid_value(
                &field_path(&field_path(source_path, "mux"), "enabled"),
                if quic {
                    "V2Ray QUIC does not support session Mux"
                } else {
                    "mKCP does not support session Mux"
                },
            ));
        }
        return Ok(());
    }
    if matches!(protocol, OutboundProtocolPlan::Trojan(_)) {
        return validate_trojan_outbound(stream, mux, source_path);
    }
    if matches!(protocol, OutboundProtocolPlan::AnyTls(_)) {
        return validate_anytls_outbound(stream, mux, source_path);
    }
    let Some(network @ (StreamNetwork::Ws | StreamNetwork::Grpc | StreamNetwork::HttpUpgrade)) =
        stream.map(StreamPlan::network)
    else {
        return Ok(());
    };
    let OutboundProtocolPlan::Vless(vless) = protocol else {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "streamSettings"), "network"),
            match network {
                StreamNetwork::Grpc => "gRPC outbound requires the VLESS protocol",
                StreamNetwork::HttpUpgrade => "HTTPUpgrade outbound requires the VLESS protocol",
                _ => "WebSocket outbound requires the VLESS protocol",
            },
        ));
    };
    if vless.user().flow() != VlessFlow::None
        && matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None)
    {
        return Err(invalid_value(
            vless.user().flow_source_path(),
            match network {
                StreamNetwork::Grpc => "Vision over gRPC requires VLESS Encryption",
                StreamNetwork::HttpUpgrade => "Vision over HTTPUpgrade requires VLESS Encryption",
                _ => "Vision over WebSocket requires VLESS Encryption",
            },
        ));
    }
    if mux.is_some_and(SessionMuxPlan::enabled) {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "mux"), "enabled"),
            match network {
                StreamNetwork::Grpc => "gRPC does not support session Mux",
                StreamNetwork::HttpUpgrade => "HTTPUpgrade does not support session Mux",
                _ => "WebSocket does not support session Mux",
            },
        ));
    }
    if let Some(plan) = stream.and_then(StreamPlan::http_upgrade)
        && (plan.fast_open() || plan.early_data().is_some())
        && !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None)
    {
        return Err(invalid_value(
            &field_path(
                &field_path(source_path, "streamSettings"),
                "httpupgradeSettings",
            ),
            "HTTPUpgrade early data and fastOpen require encryption=none",
        ));
    }
    Ok(())
}

fn validate_trojan_outbound(
    stream: Option<&StreamPlan>,
    mux: Option<&SessionMuxPlan>,
    source_path: &str,
) -> Result<(), ConfigError> {
    let stream_path = field_path(source_path, "streamSettings");
    let stream = stream.ok_or_else(|| {
        ConfigError::new(
            stream_path.clone(),
            ConfigErrorKind::MissingField {
                field: "streamSettings".to_owned(),
            },
        )
    })?;
    if stream.network() != StreamNetwork::Tcp {
        return Err(invalid_value(
            &field_path(&stream_path, "network"),
            "Trojan outbound requires the raw/TCP transport",
        ));
    }
    if !matches!(stream.security(), StreamSecurityPlan::Tls(_)) {
        return Err(invalid_value(
            &field_path(&stream_path, "security"),
            "Trojan outbound requires ordinary TLS security",
        ));
    }
    if mux.is_some_and(SessionMuxPlan::enabled) {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "mux"), "enabled"),
            "Trojan outbound does not support session Mux",
        ));
    }
    Ok(())
}

fn validate_anytls_outbound(
    stream: Option<&StreamPlan>,
    mux: Option<&SessionMuxPlan>,
    source_path: &str,
) -> Result<(), ConfigError> {
    let stream_path = field_path(source_path, "streamSettings");
    let Some(stream) = stream else {
        return Err(ConfigError::new(
            stream_path,
            ConfigErrorKind::MissingField {
                field: "streamSettings".to_owned(),
            },
        ));
    };
    if stream.address().is_some() {
        return Err(unsupported(&stream_path, "address"));
    }
    if stream.port().is_some() {
        return Err(unsupported(&stream_path, "port"));
    }
    if stream.network() != StreamNetwork::Tcp {
        return Err(invalid_value(
            &field_path(&stream_path, "network"),
            "AnyTLS outbound requires the TCP/raw transport",
        ));
    }
    if !matches!(stream.security(), StreamSecurityPlan::Tls(_)) {
        return Err(invalid_value(
            &field_path(&stream_path, "security"),
            "AnyTLS outbound requires TLS security",
        ));
    }
    if mux.is_some_and(SessionMuxPlan::enabled) {
        return Err(invalid_value(
            &field_path(&field_path(source_path, "mux"), "enabled"),
            "AnyTLS outbound does not support outer session Mux",
        ));
    }
    Ok(())
}

fn parse_sniffing_object(mut object: JsonObject) -> Result<SniffingPlan, ConfigError> {
    let enabled = take_bool_or_false(&mut object, "enabled")?;
    let overrides = take_string_list(&mut object, "destOverride")?;
    let domains_excluded = take_string_list(&mut object, "domainsExcluded")?;
    let ips_excluded = take_string_list(&mut object, "ipsExcluded")?;
    let metadata_only = take_bool_or_false(&mut object, "metadataOnly")?;
    let route_only = take_bool_or_false(&mut object, "routeOnly")?;
    let path = object.path().to_owned();
    object.finish()?;

    let destination_override = overrides
        .into_iter()
        .map(|protocol| match protocol.to_ascii_lowercase().as_str() {
            "http" => Ok(SniffingProtocol::Http),
            "tls" | "https" | "ssl" => Ok(SniffingProtocol::Tls),
            "quic" => Ok(SniffingProtocol::Quic),
            "fakedns" | "fakedns+others" => Ok(SniffingProtocol::FakeDns),
            _ => Err(ConfigError::new(
                field_path(&path, "destOverride"),
                ConfigErrorKind::InvalidValue {
                    reason: "unknown sniffing destination override",
                },
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;

    if !domains_excluded.is_empty() {
        return Err(ConfigError::new(
            field_path(&path, "domainsExcluded"),
            ConfigErrorKind::UnsupportedField {
                field: "domainsExcluded".to_owned(),
            },
        ));
    }
    if !ips_excluded.is_empty() {
        return Err(ConfigError::new(
            field_path(&path, "ipsExcluded"),
            ConfigErrorKind::UnsupportedField {
                field: "ipsExcluded".to_owned(),
            },
        ));
    }

    Ok(SniffingPlan {
        enabled,
        destination_override,
        metadata_only,
        route_only,
    })
}

fn parse_session_mux_object(mut object: JsonObject) -> Result<SessionMuxPlan, ConfigError> {
    let enabled = take_bool_or_false(&mut object, "enabled")?;
    let concurrency = take_i16_or_zero(&mut object, "concurrency")?;
    let xudp_concurrency = take_i16_or_zero(&mut object, "xudpConcurrency")?;
    let mut xudp_proxy_udp443 = take_string_or_empty(&mut object, "xudpProxyUDP443")?;
    let path = object.path().to_owned();
    object.finish()?;

    if xudp_proxy_udp443.is_empty() {
        "reject".clone_into(&mut xudp_proxy_udp443);
    } else if !matches!(xudp_proxy_udp443.as_str(), "reject" | "allow" | "skip") {
        return Err(ConfigError::new(
            field_path(&path, "xudpProxyUDP443"),
            ConfigErrorKind::InvalidValue {
                reason: "xudpProxyUDP443 must be reject, allow, or skip",
            },
        ));
    }

    Ok(SessionMuxPlan {
        enabled,
        concurrency,
        xudp_concurrency,
        xudp_proxy_udp443,
    })
}

fn parse_freedom_object(mut object: JsonObject) -> Result<FreedomOutboundPlan, ConfigError> {
    let target_strategy = take_string_or_empty(&mut object, "targetStrategy")?;
    let domain_strategy = take_string_or_empty(&mut object, "domainStrategy")?;
    let redirect = take_string_or_empty(&mut object, "redirect")?;
    let user_level = take_u32_or_zero(&mut object, "userLevel")?;
    let fragment = object.take("fragment")?;
    let noise = object.take("noise")?;
    let noises = take_array_or_empty(&mut object, "noises")?;
    let proxy_protocol = take_u32_or_zero(&mut object, "proxyProtocol")?;
    let ips_blocked = object.take("ipsBlocked")?;
    let final_rules = take_array_or_empty(&mut object, "finalRules")?;
    let path = object.path().to_owned();
    object.finish()?;

    reject_non_null(fragment, &path, "fragment")?;
    reject_non_null(noise, &path, "noise")?;
    if !noises.is_empty() {
        return Err(unsupported(&path, "noises"));
    }
    if proxy_protocol != 0 {
        return Err(unsupported(&path, "proxyProtocol"));
    }
    if let Some(value) = ips_blocked {
        let is_empty =
            value.is_null() || matches!(&value, Value::Array(values) if values.is_empty());
        if !is_empty {
            return Err(unsupported(&path, "ipsBlocked"));
        }
    }
    if !final_rules.is_empty() {
        return Err(unsupported(&path, "finalRules"));
    }
    if !redirect.is_empty() {
        return Err(unsupported(&path, "redirect"));
    }

    let (selected, selected_path) = if target_strategy.is_empty() {
        (domain_strategy, field_path(&path, "domainStrategy"))
    } else {
        (target_strategy, field_path(&path, "targetStrategy"))
    };
    let domain_strategy = parse_domain_strategy(&selected, &selected_path)?;

    Ok(FreedomOutboundPlan {
        domain_strategy,
        domain_resolver: None,
        sources: DirectDialSources::default(),
        user_level,
        proxy_protocol: 0,
    })
}

fn parse_blackhole_object(mut object: JsonObject) -> Result<(), ConfigError> {
    let response = object.take("response")?;
    let path = object.path().to_owned();
    object.finish()?;

    let Some(response) = response else {
        return Ok(());
    };
    if response.is_null() {
        return Err(invalid_value(
            &field_path(&path, "response"),
            "blackhole response cannot be null",
        ));
    }
    let response_path = field_path(&path, "response");
    let mut response = JsonObject::from_value(response, response_path.clone())?;
    let response_type = take_string_or_empty(&mut response, "type")?;
    response.finish()?;
    match response_type.to_ascii_lowercase().as_str() {
        "none" => Ok(()),
        "http" => Err(ConfigError::new(
            response_path,
            ConfigErrorKind::UnsupportedField {
                field: "response".to_owned(),
            },
        )),
        _ => Err(ConfigError::new(
            field_path(&response_path, "type"),
            ConfigErrorKind::InvalidValue {
                reason: "blackhole response type must be none or http",
            },
        )),
    }
}

pub(super) fn parse_port_list(value: Value, path: &str) -> Result<Vec<PortRangePlan>, ConfigError> {
    match value {
        Value::Number(number) => {
            let value = number.as_u64().ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
            })?;
            let value = u16::try_from(value).map_err(|_| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
            })?;
            if value == 0 {
                Ok(Vec::new())
            } else {
                Ok(vec![PortRangePlan {
                    from: value,
                    to: value,
                }])
            }
        }
        Value::String(value) => {
            let mut ranges = Vec::new();
            for component in value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
            {
                if component.starts_with("env:") {
                    return Err(unsupported_path(path, "port"));
                }
                let (from, to) = match component.split_once('-') {
                    None => {
                        let port = parse_port(component, path)?;
                        (port, port)
                    }
                    Some((from, to)) if !to.contains('-') => {
                        (parse_port(from, path)?, parse_port(to, path)?)
                    }
                    Some(_) => return Err(invalid_value(path, "invalid port range")),
                };
                if from > to {
                    return Err(invalid_value(path, "port range is inverted"));
                }
                ranges.push(PortRangePlan { from, to });
            }
            Ok(ranges)
        }
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer or string",
            },
        )),
    }
}

fn parse_port(value: &str, path: &str) -> Result<u16, ConfigError> {
    value
        .parse::<u16>()
        .map_err(|_| invalid_value(path, "invalid port"))
}

pub(super) fn parse_listen_address(
    value: Option<Value>,
    path: &str,
) -> Result<InboundListenPlan, ConfigError> {
    let Some(value) = value else {
        return Ok(InboundListenPlan::Any);
    };
    match value {
        Value::Null => Ok(InboundListenPlan::Any),
        Value::String(value) if value.starts_with("env:") => Err(unsupported_path(path, "listen")),
        Value::String(value) => {
            if let Ok(address) = value.parse::<IpAddr>() {
                return Ok(InboundListenPlan::Ip(normalize_ip(address)));
            }
            if value == "localhost" {
                return Ok(InboundListenPlan::Localhost);
            }
            if looks_like_domain_socket(&value) {
                return Err(unsupported_path(path, "listen"));
            }
            Err(invalid_value(path, "listen domain must be localhost"))
        }
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

pub(super) fn parse_send_through(value: &str, path: &str) -> Result<SendThroughPlan, ConfigError> {
    if value.starts_with("env:") {
        return Err(unsupported_path(path, "sendThrough"));
    }
    let mut parts = value.split('/');
    let address_text = parts.next().unwrap_or_default();
    let prefix_text = parts.next();
    if parts.next().is_some() {
        return Err(invalid_value(path, "invalid sendThrough CIDR"));
    }
    let address = parse_address(address_text.to_owned(), path)?;
    let address = match address {
        AddressPlan::Ip(address) => SendThroughAddressPlan::Ip(normalize_ip(address)),
        AddressPlan::Domain(domain) if domain == "origin" => SendThroughAddressPlan::Origin,
        AddressPlan::Domain(domain) if domain == "srcip" => SendThroughAddressPlan::SourceIp,
        AddressPlan::Domain(_) => {
            return Err(invalid_value(
                path,
                "sendThrough domain must be origin or srcip",
            ));
        }
    };

    let prefix = prefix_text
        .map(|value| {
            let prefix = value
                .parse::<u8>()
                .map_err(|_| invalid_value(path, "invalid sendThrough prefix"))?;
            let maximum = match address {
                SendThroughAddressPlan::Ip(IpAddr::V4(_)) => 32,
                SendThroughAddressPlan::Ip(IpAddr::V6(_)) => 128,
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => {
                    return Err(invalid_value(
                        path,
                        "special sendThrough addresses cannot have a prefix",
                    ));
                }
            };
            if prefix > maximum {
                return Err(invalid_value(path, "sendThrough prefix is out of range"));
            }
            Ok(prefix)
        })
        .transpose()?;

    Ok(SendThroughPlan { address, prefix })
}

fn parse_domain_strategy(value: &str, path: &str) -> Result<DomainStrategyPlan, ConfigError> {
    match value.to_ascii_lowercase().as_str() {
        "" | "asis" => Ok(DomainStrategyPlan::AsIs),
        "useip" => Ok(DomainStrategyPlan::UseIp),
        "useipv4" => Ok(DomainStrategyPlan::UseIpv4),
        "useipv6" => Ok(DomainStrategyPlan::UseIpv6),
        "useipv4v6" => Ok(DomainStrategyPlan::UseIpv4ThenIpv6),
        "useipv6v4" => Ok(DomainStrategyPlan::UseIpv6ThenIpv4),
        "forceip" => Ok(DomainStrategyPlan::ForceIp),
        "forceipv4" => Ok(DomainStrategyPlan::ForceIpv4),
        "forceipv6" => Ok(DomainStrategyPlan::ForceIpv6),
        "forceipv4v6" => Ok(DomainStrategyPlan::ForceIpv4ThenIpv6),
        "forceipv6v4" => Ok(DomainStrategyPlan::ForceIpv6ThenIpv4),
        _ => Err(invalid_value(path, "unsupported domain strategy")),
    }
}

fn take_settings_object(object: &mut JsonObject, field: &str) -> Result<JsonObject, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => JsonObject::from_value(Value::Object(Map::new()), path),
        Some(value) => JsonObject::from_value(value, path),
    }
}

fn take_optional_object(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<JsonObject>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(value) => JsonObject::from_value(value, path).map(Some),
    }
}

fn take_optional_string(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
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

fn take_bool_or_false(object: &mut JsonObject, field: &str) -> Result<bool, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "boolean",
            },
        )),
    }
}

fn take_i16_or_zero(object: &mut JsonObject, field: &str) -> Result<i16, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_i64()
            .and_then(|value| i16::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "i16" })
            }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer",
            },
        )),
    }
}

fn take_u32_or_zero(object: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u32" })
            }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer",
            },
        )),
    }
}

fn take_string_list(object: &mut JsonObject, field: &str) -> Result<Vec<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) => Ok(value.split(',').map(str::to_owned).collect()),
        Some(Value::Array(values)) => values
            .into_iter()
            .map(|value| match value {
                Value::String(value) => Ok(value),
                _ => Err(ConfigError::new(
                    path.clone(),
                    ConfigErrorKind::WrongType {
                        expected: "array of strings",
                    },
                )),
            })
            .collect(),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "string or array of strings",
            },
        )),
    }
}

fn take_array_or_empty(object: &mut JsonObject, field: &str) -> Result<Vec<Value>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn reject_non_null(value: Option<Value>, parent: &str, field: &str) -> Result<(), ConfigError> {
    if value.is_some_and(|value| !value.is_null()) {
        return Err(unsupported(parent, field));
    }
    Ok(())
}

fn normalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        IpAddr::V4(address) => IpAddr::V4(address),
    }
}

fn looks_like_domain_socket(value: &str) -> bool {
    value.starts_with(['@', '/', '\\'])
        || matches!(
            value.as_bytes(),
            [drive, b':', separator, ..]
                if drive.is_ascii_alphabetic() && matches!(separator, b'/' | b'\\')
        )
}

fn unsupported(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

fn unsupported_path(path: &str, field: &str) -> ConfigError {
    ConfigError::new(
        path,
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

