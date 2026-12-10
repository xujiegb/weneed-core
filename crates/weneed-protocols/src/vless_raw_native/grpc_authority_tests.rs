// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! gRPC `:authority` fallback precedence at the prepared endpoint boundary.
use super::helpers::grpc_default_authority;
use serde_json::{Value, json};

fn authority_with_port(
    address: &str,
    port: u16,
    security: &str,
    settings: Value,
    explicit: Option<&str>,
) -> String {
    let mut stream = json!({"network":"grpc","security":security,"grpcSettings":{}});
    if security != "none" {
        stream[format!("{security}Settings")] = settings;
    }
    if let Some(explicit) = explicit {
        stream["grpcSettings"]["authority"] = json!(explicit);
    }
    let config = weneed_config_adapter::parse_core_config_json(
        &json!({
            "inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":1081,"protocol":"socks"}],
            "outbounds":[{"tag":"grpc-out","protocol":"vless","settings":{
                "address":address,"port":port,
                "id":"00000000-0000-0000-0000-000000000001","encryption":"none"
            },"streamSettings":stream}]
        })
        .to_string(),
    )
    .unwrap();
    let outbound = &config.outbounds()[0];
    let plan = outbound.stream().unwrap().grpc().unwrap();
    let fallback_endpoint = format!("{address}:{port}");
    crate::grpc_client::GrpcClientOptions::from_plan(
        plan,
        &grpc_default_authority(outbound, &fallback_endpoint),
        security != "none",
    )
    .authority
}

fn native_authority_with_port(
    address: &str,
    port: u16,
    security: &Value,
    explicit: Option<&str>,
) -> String {
    let mut grpc_settings = json!({});
    if let Some(explicit) = explicit {
        grpc_settings["authority"] = json!(explicit);
    }
    let config = weneed_config_adapter::parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1081}}],
            "outbound": [{
                "tag": "grpc-out",
                "protocol": "vless",
                "server": {"address": address, "port": port},
                "settings": {"uuid": "00000000-0000-0000-0000-000000000001"},
                "transport": {"type": "grpc", "settings": grpc_settings},
                "security": security
            }],
            "route": {"final": "grpc-out"}
        })
        .to_string(),
    )
    .unwrap();
    let outbound = &config.outbounds()[0];
    let plan = outbound.stream().unwrap().grpc().unwrap();
    let fallback_endpoint = format!("{address}:{port}");
    let is_tls = !matches!(
        outbound.stream().unwrap().security(),
        weneed_config_adapter::StreamSecurityPlan::None
    );
    crate::grpc_client::GrpcClientOptions::from_plan(
        plan,
        &grpc_default_authority(outbound, &fallback_endpoint),
        is_tls,
    )
    .authority
}

fn authority(address: &str, security: &str, settings: Value, explicit: Option<&str>) -> String {
    authority_with_port(address, 443, security, settings, explicit)
}

#[test]
fn grpc_authority_explicit_tls_name_destination_and_reality_are_independent() {
    // Plaintext on non-default port 443 retains :443, while default port 80 omits :80.
    assert_eq!(
        authority_with_port("dest.example.test", 80, "none", Value::Null, None),
        "dest.example.test"
    );
    assert_eq!(
        authority_with_port("dest.example.test", 443, "none", Value::Null, None),
        "dest.example.test:443"
    );
    assert_eq!(
        authority_with_port("127.0.0.1", 80, "none", Value::Null, None),
        "127.0.0.1"
    );
    assert_eq!(
        authority("127.0.0.1", "none", Value::Null, None),
        "127.0.0.1:443"
    );
    // IPv6 literals are bracketed, default ports (:80 for none, :443 for tls) are omitted,
    // and non-default ports are preserved after brackets.
    assert_eq!(
        authority_with_port("::1", 80, "none", Value::Null, None),
        "[::1]"
    );
    assert_eq!(
        authority_with_port("::1", 8080, "none", Value::Null, None),
        "[::1]:8080"
    );
    assert_eq!(
        native_authority_with_port("::1", 443, &json!({"type": "tls"}), None),
        "[::1]"
    );
    assert_eq!(
        native_authority_with_port("2001:db8::1", 8443, &json!({"type": "tls"}), None),
        "[2001:db8::1]:8443"
    );
    assert_eq!(
        native_authority_with_port("dest.example.test", 443, &json!({"type": "tls"}), None),
        "dest.example.test"
    );
    assert_eq!(
        native_authority_with_port("dest.example.test", 8443, &json!({"type": "tls"}), None),
        "dest.example.test:8443"
    );
    // TLS serverName takes precedence over server.address; explicit authority overrides both.
    assert_eq!(
        authority(
            "dest.example.test",
            "tls",
            json!({"serverName":"TLS.Example.Test"}),
            None
        ),
        "TLS.Example.Test"
    );
    assert_eq!(
        authority(
            "dest.example.test",
            "tls",
            json!({"serverName":"tls.example.test"}),
            Some("rpc.example.test:8443")
        ),
        "rpc.example.test:8443"
    );
    // REALITY falls back to reality.serverName when explicit authority is omitted.
    let reality = json!({
        "serverName":"reality.example.test",
        "publicKey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
        "shortId":"aabb"
    });
    assert_eq!(
        authority("dest.example.test", "reality", reality.clone(), None),
        "reality.example.test"
    );
    assert_eq!(
        authority(
            "dest.example.test",
            "reality",
            reality,
            Some("rpc.example.test")
        ),
        "rpc.example.test"
    );
}
