// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use serde_json::{Value, json};
use weneed_config_adapter::{
    AddressPlan, DomainStrategyPlan, InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, SendThroughAddressPlan, SniffingProtocol, StreamNetwork, StreamPlan,
    StreamSecurityPlan, VlessInboundDecryptionPlan, parse_inbound_handler_json,
    parse_outbound_handler_json,
};

const FIXTURE: &str = include_str!("../fixtures/v9d-handler-config.txt");
const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[test]
fn matches_frozen_v9d_handler_plans() {
    let cases = [
        (
            "inbound_vless",
            format!(
                r#"{{
                    "protocol":"VLESS","tag":"entry","listen":"0.0.0.0",
                    "port":"443, 8443-8444",
                    "settings":{{"clients":[{{"id":"{ID}","flow":"xtls-rprx-vision"}}],"decryption":"none"}},
                    "streamSettings":{{"network":"xhttp","xhttpSettings":{{}}}},
                    "sniffing":{{"enabled":true,"destOverride":"http,https,quic,fakedns+others","metadataOnly":true,"routeOnly":true}}
                }}"#
            ),
            true,
        ),
        (
            "inbound_numeric_zero",
            r#"{
                "protocol":"vless","port":0,
                "settings":{"clients":[],"decryption":"none"}
            }"#
            .to_owned(),
            true,
        ),
        (
            "inbound_string_zero_mapped",
            r#"{
                "protocol":"vless","listen":"::ffff:192.0.2.1","port":"0",
                "settings":{"clients":[],"decryption":"none"}
            }"#
            .to_owned(),
            true,
        ),
        (
            "outbound_vless",
            format!(
                r#"{{
                    "protocol":"vless","tag":"proxy","sendThrough":"192.0.2.9/24",
                    "targetStrategy":"UseIPv4V6",
                    "settings":{{"address":"proxy.example","port":443,"id":"{ID}","encryption":"none"}},
                    "streamSettings":{{"network":"xhttp","xhttpSettings":{{}}}},
                    "mux":{{"enabled":false,"concurrency":8,"xudpConcurrency":4}}
                }}"#
            ),
            false,
        ),
        (
            "outbound_freedom",
            r#"{
                "protocol":"direct","tag":"direct","sendThrough":"origin",
                "targetStrategy":"ForceIPv6",
                "settings":{"targetStrategy":"UseIPv4V6","domainStrategy":"ForceIPv4","userLevel":7,"noises":[],"finalRules":[]},
                "mux":{}
            }"#
            .to_owned(),
            false,
        ),
        (
            "outbound_blackhole",
            r#"{
                "protocol":"block","tag":"blocked","settings":{"response":{"type":"NONE"}}
            }"#
            .to_owned(),
            false,
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source, inbound)| {
            let summary = if inbound {
                inbound_summary(&parse_inbound_handler_json(&source).unwrap())
            } else {
                outbound_summary(&parse_outbound_handler_json(&source).unwrap())
            };
            format!("{name}|{summary}")
        })
        .collect::<Vec<_>>();
    let expected = FIXTURE.lines().collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

fn inbound_summary(plan: &InboundHandlerPlan) -> Value {
    let (listen, listen_kind) = match plan.listen() {
        InboundListenPlan::Any => (String::new(), ""),
        InboundListenPlan::Ip(value) => (value.to_string(), "ip"),
        InboundListenPlan::Localhost => ("localhost".to_owned(), "domain"),
    };
    let sniffing = plan.sniffing().map(|value| {
        json!({
            "destinationOverride": value.destination_override().iter().copied().map(sniffing_text).collect::<Vec<_>>(),
            "enabled": value.enabled(),
            "metadataOnly": value.metadata_only(),
            "routeOnly": value.route_only(),
        })
    });
    json!({
        "listen": listen,
        "listenKind": listen_kind,
        "ports": plan.ports().iter().map(|value| json!({"from": value.from(), "to": value.to()})).collect::<Vec<_>>(),
        "protocol": "vless",
        "sniffing": sniffing,
        "streamNetwork": stream_network(plan.stream()),
        "streamSecurity": stream_security(plan.stream()),
        "tag": plan.tag(),
        "vlessDecryption": match plan.vless().expect("fixture inbound is VLESS").decryption() {
            VlessInboundDecryptionPlan::None => "none",
            VlessInboundDecryptionPlan::MlKem768X25519Plus { .. } => "mlkem768x25519plus",
        },
        "vlessUserCount": plan
            .vless()
            .expect("fixture inbound is VLESS")
            .users()
            .len(),
    })
}

fn outbound_summary(plan: &OutboundHandlerPlan) -> Value {
    let (via, via_kind, via_cidr) = match plan.send_through() {
        None => (String::new(), "", String::new()),
        Some(value) => {
            let (address, kind) = match value.address() {
                SendThroughAddressPlan::Ip(address) => (address.to_string(), "ip"),
                SendThroughAddressPlan::Origin => ("origin".to_owned(), "domain"),
                SendThroughAddressPlan::SourceIp => ("srcip".to_owned(), "domain"),
            };
            (
                address,
                kind,
                value
                    .prefix()
                    .map_or_else(String::new, |prefix| prefix.to_string()),
            )
        }
    };
    let mux = plan.mux().map(|value| {
        json!({
            "concurrency": value.concurrency(),
            "enabled": value.enabled(),
            "xudpConcurrency": value.xudp_concurrency(),
            "xudpProxyUDP443": value.xudp_proxy_udp443(),
        })
    });
    let (protocol, freedom_strategy, freedom_user_level, vless_address, vless_port) =
        match plan.protocol() {
            OutboundProtocolPlan::Vless(value) => (
                "vless",
                "",
                0,
                address_text(value.address()),
                u32::from(value.port()),
            ),
            OutboundProtocolPlan::AnyTls(_) => ("anytls", "", 0, String::new(), 0),
            OutboundProtocolPlan::Hysteria2(_) => ("hysteria2", "", 0, String::new(), 0),
            OutboundProtocolPlan::Tuic(_) => ("tuic", "", 0, String::new(), 0),
            OutboundProtocolPlan::Freedom(value) => (
                "freedom",
                strategy_text(value.domain_strategy()),
                value.user_level(),
                String::new(),
                0,
            ),
            OutboundProtocolPlan::Blackhole => ("blackhole", "", 0, String::new(), 0),
            OutboundProtocolPlan::Trojan(_) => ("trojan", "", 0, String::new(), 0),
            OutboundProtocolPlan::Shadowsocks(_) => ("shadowsocks", "", 0, String::new(), 0),
            OutboundProtocolPlan::Vmess(_) => ("vmess", "", 0, String::new(), 0),
            OutboundProtocolPlan::Http(_) => ("http", "", 0, String::new(), 0),
            OutboundProtocolPlan::Socks(_) => ("socks", "", 0, String::new(), 0),
            OutboundProtocolPlan::Group(_) => ("group", "", 0, String::new(), 0),
            OutboundProtocolPlan::VlessReverse(_) => ("vlessReverse", "", 0, String::new(), 0),
            OutboundProtocolPlan::Wireguard(_) => ("wireguard", "", 0, String::new(), 0),
        };
    json!({
        "freedomStrategy": freedom_strategy,
        "freedomUserLevel": freedom_user_level,
        "mux": mux,
        "protocol": protocol,
        "streamNetwork": stream_network(plan.stream()),
        "streamSecurity": stream_security(plan.stream()),
        "tag": plan.tag(),
        "targetStrategy": strategy_text(plan.target_strategy()),
        "via": via,
        "viaCidr": via_cidr,
        "viaKind": via_kind,
        "vlessAddress": vless_address,
        "vlessPort": vless_port,
    })
}

const fn sniffing_text(value: SniffingProtocol) -> &'static str {
    match value {
        SniffingProtocol::Http => "http",
        SniffingProtocol::Tls => "tls",
        SniffingProtocol::Quic => "quic",
        SniffingProtocol::FakeDns => "fakedns",
    }
}

fn stream_network(stream: Option<&StreamPlan>) -> &'static str {
    match stream.map(StreamPlan::network) {
        None => "",
        Some(StreamNetwork::Tcp) => "raw",
        Some(StreamNetwork::Xhttp) => "splithttp",
        Some(StreamNetwork::Ws) => "websocket",
        Some(StreamNetwork::Grpc) => "grpc",
        Some(StreamNetwork::HttpUpgrade) => "httpupgrade",
        Some(StreamNetwork::Http1) => "http1",
        Some(StreamNetwork::H2) => "h2",
        Some(StreamNetwork::Mkcp) => "mkcp",
        Some(StreamNetwork::Quic) => "quic",
    }
}

fn stream_security(stream: Option<&StreamPlan>) -> &'static str {
    match stream.map(StreamPlan::security) {
        None | Some(StreamSecurityPlan::None) => "",
        Some(StreamSecurityPlan::Tls(_)) => "tls",
        Some(StreamSecurityPlan::Reality(_)) => "reality",
    }
}

fn address_text(address: &AddressPlan) -> String {
    match address {
        AddressPlan::Ip(IpAddr::V6(value)) => format!("[{value}]"),
        AddressPlan::Ip(IpAddr::V4(value)) => value.to_string(),
        AddressPlan::Domain(value) => value.clone(),
    }
}

const fn strategy_text(value: DomainStrategyPlan) -> &'static str {
    match value {
        DomainStrategyPlan::AsIs => "AS_IS",
        DomainStrategyPlan::UseIp => "USE_IP",
        DomainStrategyPlan::UseIpv4 => "USE_IP4",
        DomainStrategyPlan::UseIpv6 => "USE_IP6",
        DomainStrategyPlan::UseIpv4ThenIpv6 => "USE_IP46",
        DomainStrategyPlan::UseIpv6ThenIpv4 => "USE_IP64",
        DomainStrategyPlan::ForceIp => "FORCE_IP",
        DomainStrategyPlan::ForceIpv4 => "FORCE_IP4",
        DomainStrategyPlan::ForceIpv6 => "FORCE_IP6",
        DomainStrategyPlan::ForceIpv4ThenIpv6 => "FORCE_IP46",
        DomainStrategyPlan::ForceIpv6ThenIpv4 => "FORCE_IP64",
    }
}
