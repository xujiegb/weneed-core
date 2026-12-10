// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, StreamNetwork, StreamSecurityPlan, VlessFlow, WS_MAX_EARLY_DATA,
    parse_core_config_json, parse_inbound_handler_json, parse_outbound_handler_json,
    parse_stream_json, parse_ws_json,
};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn outbound(encryption: &str, flow: &str) -> Value {
    json!({
        "protocol":"vless",
        "settings":{
            "address":"physical.example","port":443,"id":ID,
            "encryption":encryption,"flow":flow
        },
        "streamSettings":{"network":"ws"}
    })
}

fn inbound(decryption: &str, users: &Value) -> Value {
    json!({
        "protocol":"vless","listen":"127.0.0.1","port":12345,
        "settings":{"decryption":decryption,"users":users},
        "streamSettings":{"network":"websocket"}
    })
}

fn client_tls() -> Value {
    json!({"serverName":"identity.example","minVersion":"1.3","maxVersion":"1.3"})
}

fn server_tls() -> Value {
    let material = std::env::temp_dir().join("ws-config-static.pem");
    json!({"certificates":[{"certificateFile":material,"keyFile":material}]})
}

#[test]
fn ws_preserves_host_headers_and_fixed_early_data_query_semantics() {
    let plan = parse_ws_json(
        r#"{
            "host":"host.example","path":"api%2Fedge?z=last&ed=2048&b=x%20y&b=z",
            "headers":{"hOsT":"legacy.example","X-Test":"value","User-Agent":"my-agent"},
            "heartbeatPeriod":7,"acceptProxyProtocol":false
        }"#,
    )
    .unwrap();
    assert_eq!(plan.path(), "/api%2Fedge?b=x+y&b=z&z=last");
    assert_eq!(plan.url_path(), "/api/edge");
    assert_eq!(plan.query(), Some("b=x+y&b=z&z=last"));
    assert_eq!(plan.host(), Some("host.example"));
    assert_eq!(plan.headers().len(), 2);
    assert_eq!(
        plan.headers().get("User-Agent").map(String::as_str),
        Some("my-agent")
    );
    assert_eq!(plan.heartbeat_period(), 7);
    assert_eq!(plan.max_early_data(), 2048);

    let legacy = parse_ws_json(r#"{"headers":{"HOST":"legacy.example:8080"}}"#).unwrap();
    assert_eq!(legacy.host(), Some("legacy.example:8080"));
    assert!(legacy.headers().is_empty());
}

#[test]
fn ws_empty_path_unicode_and_unmodified_queries_remain_distinct() {
    let defaults = parse_ws_json("{}").unwrap();
    assert_eq!(defaults.path(), "/");
    assert_eq!(defaults.url_path(), "/");
    assert_eq!(defaults.query(), None);
    assert_eq!(defaults.max_early_data(), 0);
    assert_eq!(defaults.heartbeat_period(), 0);
    let encoded = parse_ws_json(r#"{"path":"空间 hello/%20?z=x%20y&a=+&ed="}"#).unwrap();
    assert_eq!(
        encoded.path(),
        "/%E7%A9%BA%E9%97%B4%20hello/%20?z=x%20y&a=+&ed="
    );
    assert_eq!(encoded.url_path(), "/空间 hello/ ");
    assert_eq!(encoded.query(), Some("z=x%20y&a=+&ed="));
    assert_eq!(parse_ws_json(r#"{"path":"?"}"#).unwrap().path(), "/?");
}

#[test]
fn ws_early_data_uses_first_value_and_removes_all_ed_only_when_nonempty() {
    for (path, expected, limit) in [
        ("/a?ed=0", "/a", 0),
        ("/a?ed=2&ed=90000&a=1", "/a?a=1", 2),
        ("/a?ed=&ed=2", "/a?ed=&ed=2", 0),
        ("/a?%65d=%2B3&z=~", "/a?z=~", 3),
    ] {
        let plan = parse_ws_json(&json!({"path":path}).to_string()).unwrap();
        assert_eq!(plan.path(), expected);
        assert_eq!(plan.max_early_data(), limit);
    }
    assert_eq!(
        parse_ws_json(&json!({"path":format!("/a?ed={WS_MAX_EARLY_DATA}")}).to_string())
            .unwrap()
            .max_early_data(),
        WS_MAX_EARLY_DATA
    );
}

#[test]
fn ws_rejects_bad_or_unbounded_targets_at_the_path_field() {
    for path in [
        "/a?ed=-1".to_owned(),
        "/a?ed=garbage".to_owned(),
        "/a?ed=4294967296".to_owned(),
        format!("/a?ed={}", WS_MAX_EARLY_DATA + 1),
        "/a%".to_owned(),
        "/a?x=%xz".to_owned(),
        "/a?x=raw space".to_owned(),
        "/a?x=a;b".to_owned(),
        "/a#fragment".to_owned(),
        "//other.example/a".to_owned(),
        "https://other.example/a".to_owned(),
        "/a%0d%0a".to_owned(),
        "/a\r\n".to_owned(),
        "a".repeat(8193),
    ] {
        let error = parse_ws_json(&json!({"path":path}).to_string()).unwrap_err();
        assert_eq!(error.path(), "$.path");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }
}

#[test]
fn ws_protects_upgrade_framing_and_header_syntax() {
    for name in [
        "Connection",
        "uPgRaDe",
        "Sec-WebSocket-Key",
        "Sec-WebSocket-Version",
        "Sec-WebSocket-Accept",
        "Sec-WebSocket-Protocol",
        "Sec-WebSocket-Extensions",
        "Content-Length",
        "Transfer-Encoding",
        "Trailer",
        "Proxy-Connection",
    ] {
        let error = parse_ws_json(&json!({"headers":{name:"unsafe"}}).to_string()).unwrap_err();
        assert_eq!(error.path(), format!("$.headers.{name}"));
    }
    for headers in [
        json!({"Bad Header":"x"}),
        json!({"X-Test":"x\r\nInjected: yes"}),
        json!({"X-Test":"x\0"}),
        json!({"X-Test":"one","x-test":"two"}),
        json!({"Host":"one.example","HOST":"two.example"}),
    ] {
        assert!(parse_ws_json(&json!({"headers":headers}).to_string()).is_err());
    }
    for host in [
        "a\r\nInjected: yes",
        "a b",
        "a/b",
        "user@host",
        "[bad]",
        "a:65536",
        "*.example",
    ] {
        let error = parse_ws_json(&json!({"host":host}).to_string()).unwrap_err();
        assert_eq!(error.path(), "$.host");
    }
    assert!(parse_ws_json(r#"{"host":"[2001:db8::1]:443"}"#).is_ok());
}

#[test]
fn ws_header_values_reject_non_ascii_at_source_paths_before_core_prepare() {
    for value in ["你好", "\u{80}", "\u{a0}", "\u{8}", "\u{1f}", "\u{7f}"] {
        let ws = json!({"headers":{"X-Label":value}});
        let error = parse_ws_json(&ws.to_string()).unwrap_err();
        assert_eq!(error.path(), "$.headers.X-Label");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));

        let mut client = outbound("none", "");
        client["streamSettings"]["wsSettings"] = ws.clone();
        let mut server = inbound("none", &json!([{"id":ID}]));
        server["streamSettings"]["wsSettings"] = ws;
        for (field, handler) in [("outbounds", client), ("inbounds", server)] {
            let mut core = json!({});
            core[field] = json!([handler]);
            // No Core plan is produced: neither prepare nor dialing/listening
            // can begin for either role with the rejected configuration.
            let error = parse_core_config_json(&core.to_string()).unwrap_err();
            assert_eq!(
                error.path(),
                format!("$.{field}[0].streamSettings.wsSettings.headers.X-Label")
            );
            assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
        }
    }
}

#[test]
fn ws_header_values_allow_htab_and_all_printable_ascii_boundaries() {
    let printable = (0x20_u8..=0x7e).map(char::from).collect::<String>();
    for value in [
        String::new(),
        "\t".to_owned(),
        " ".to_owned(),
        "~".to_owned(),
        format!("\t{printable}\t"),
    ] {
        let ws = json!({"headers":{"X-Label":value}});
        let plan = parse_ws_json(&ws.to_string()).unwrap();
        assert_eq!(plan.headers().get("X-Label"), Some(&value));
        let mut client = outbound("none", "");
        client["streamSettings"]["wsSettings"] = ws;
        let plan = parse_core_config_json(&json!({"outbounds":[client]}).to_string()).unwrap();
        assert_eq!(
            plan.outbounds()[0]
                .stream()
                .unwrap()
                .ws()
                .unwrap()
                .headers()
                .get("X-Label"),
            Some(&value)
        );
    }
}

#[test]
fn ws_rejects_unimplemented_fields_proxy_protocol_and_header_capacity() {
    for (value, path) in [
        (json!({"acceptProxyProtocol":true}), "$.acceptProxyProtocol"),
        (json!({"heartbeatPing":1}), "$.heartbeatPing"),
        (json!({"heartbeatPeriod":-1}), "$.heartbeatPeriod"),
        (
            json!({"heartbeatPeriod":4_294_967_296_u64}),
            "$.heartbeatPeriod",
        ),
        (json!({"headers":{"X-Test":[]}}), "$.headers.X-Test"),
        (json!({"maxEarlyData":16}), "$.maxEarlyData"),
        (
            json!({"earlyDataHeaderName":"X-ED"}),
            "$.earlyDataHeaderName",
        ),
        (json!({"mldsa65Seed":"never-print-this"}), "$.mldsa65Seed"),
        (
            json!({"headers":{"X-Large":"a".repeat(16384)}}),
            "$.headers",
        ),
    ] {
        let error = parse_ws_json(&value.to_string()).unwrap_err();
        assert_eq!(error.path(), path);
        assert!(!error.to_string().contains("never-print-this"));
    }
    let headers = (0..65)
        .map(|i| (format!("X-{i}"), json!("x")))
        .collect::<serde_json::Map<_, _>>();
    assert_eq!(
        parse_ws_json(&json!({"headers":headers}).to_string())
            .unwrap_err()
            .path(),
        "$.headers"
    );
    assert_eq!(
        parse_ws_json(r#"{"heartbeatPeriod":null}"#)
            .unwrap()
            .heartbeat_period(),
        0
    );
}

#[test]
fn ws_aliases_and_method_override_network_at_the_official_boundary() {
    for network in ["ws", "websocket", "WEBSOCKET"] {
        let plan = parse_stream_json(&json!({"network":network}).to_string()).unwrap();
        assert_eq!(plan.network(), StreamNetwork::Ws);
        assert_eq!(plan.ws().unwrap().path(), "/");
        assert!(plan.xhttp().is_none());
    }
    let plan = parse_stream_json(
        r#"{"network":"unimplemented","method":"ws","wsSettings":{"path":"/edge"}}"#,
    )
    .unwrap();
    assert_eq!(plan.ws().unwrap().path(), "/edge");
    let plan = parse_stream_json(r#"{"network":"ws","method":"raw"}"#).unwrap();
    assert_eq!(plan.network(), StreamNetwork::Tcp);
    assert!(plan.ws().is_none());
    assert_eq!(
        parse_stream_json(r#"{"network":"ws","method":null}"#)
            .unwrap()
            .network(),
        StreamNetwork::Ws
    );
    for method in ["", "unimplemented"] {
        assert_eq!(
            parse_stream_json(&json!({"network":"ws","method":method}).to_string())
                .unwrap_err()
                .path(),
            "$.method"
        );
    }
    assert_eq!(
        parse_stream_json(r#"{"network":"ws","xhttpSettings":{}}"#)
            .unwrap_err()
            .path(),
        "$.xhttpSettings"
    );
}

#[test]
fn ws_rejects_reality_even_empty_or_misplaced_before_core_side_effects() {
    for stream in [
        json!({"network":"ws","security":"reality"}),
        json!({"network":"ws","realitySettings":{}}),
        json!({"network":"ws","security":"tls","tlsSettings":client_tls(),"realitySettings":{"mldsa65Verify":"never-print-this"}}),
        json!({"network":"ws","tlsSettings":{}}),
        json!({"network":"ws","mldsa65Verify":"never-print-this"}),
        json!({"network":"ws","wsSettings":{"mldsa65Seed":"never-print-this"}}),
        json!({"network":"ws","security":"tls","tlsSettings":{"serverName":"identity.example","mldsa65Verify":"never-print-this"}}),
    ] {
        let mut handler = outbound("none", "");
        handler["streamSettings"] = stream;
        let error =
            parse_core_config_json(&json!({"outbounds":[handler]}).to_string()).unwrap_err();
        assert!(error.path().starts_with("$.outbounds[0].streamSettings."));
        assert!(!error.to_string().contains("never-print-this"));
    }
}

#[test]
fn wss_uses_strict_role_specific_tls13_and_only_http1_alpn() {
    let client = parse_stream_json(
        &json!({"network":"ws","security":"tls","tlsSettings":client_tls()}).to_string(),
    )
    .unwrap();
    let StreamSecurityPlan::Tls(tls) = client.security() else {
        panic!("expected TLS");
    };
    assert_eq!(
        tls.alpn().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        ["http/1.1"]
    );
    assert_eq!(tls.raw_client().unwrap().server_name(), "identity.example");
    assert!(tls.raw_server().is_none());
    let mut server = inbound("none", &json!([{"id":ID}]));
    server["streamSettings"] = json!({"network":"ws","security":"tls","tlsSettings":server_tls()});
    let server = parse_inbound_handler_json(&server.to_string()).unwrap();
    let StreamSecurityPlan::Tls(tls) = server.stream().unwrap().security() else {
        panic!("expected TLS");
    };
    assert!(tls.raw_client().is_none());
    assert_eq!(tls.raw_server().unwrap().alpn()[0].as_ref(), "http/1.1");

    for (field, value) in [
        ("alpn", json!(["h2"])),
        ("alpn", json!(["h2", "http/1.1"])),
        ("alpn", json!(["h3"])),
        ("minVersion", json!("1.2")),
        ("maxVersion", json!("1.2")),
        ("allowInsecure", json!(true)),
        ("fingerprint", json!("unknown-browser")),
        ("enableSessionResumption", json!(true)),
        ("enableEarlyData", json!(true)),
    ] {
        let mut tls = client_tls();
        tls[field] = value;
        let error = parse_stream_json(
            &json!({"network":"ws","security":"tls","tlsSettings":tls}).to_string(),
        )
        .unwrap_err();
        assert_eq!(error.path(), format!("$.tlsSettings.{field}"));
    }
}

#[test]
fn wss_formal_config_preserves_browser_profiles_and_http1_handshake_policy() {
    for alias in ["chrome", "firefox", "safari", "HelloGolang_1_26_8"] {
        let mut tls = client_tls();
        tls["fingerprint"] = json!(alias);
        let plan = parse_stream_json(
            &json!({"network":"ws","security":"tls","tlsSettings":tls}).to_string(),
        )
        .unwrap();
        let StreamSecurityPlan::Tls(tls) = plan.security() else {
            panic!("TLS plan");
        };
        assert!(tls.fingerprint().is_some());
        assert!(tls.raw_client().unwrap().fingerprint_http1_only());
    }
}

#[test]
fn ws_core_all_six_valid_encryption_vision_outer_combinations_parse() {
    let encryption = format!("mlkem768x25519plus.native.1rtt.{KEY}");
    let decryption = format!("mlkem768x25519plus.native.0s.{KEY}");
    for encrypted in [false, true] {
        for vision in [false, true]
            .into_iter()
            .filter(|vision| !vision || encrypted)
        {
            for tls in [false, true] {
                let flow = if vision { "xtls-rprx-vision" } else { "" };
                let mut client = outbound(if encrypted { &encryption } else { "none" }, flow);
                let mut server = inbound(
                    if encrypted { &decryption } else { "none" },
                    &json!([{"id":ID,"flow":flow}]),
                );
                client["streamSettings"]["wsSettings"] = json!({"path":"/edge?ed=1024"});
                server["streamSettings"]["wsSettings"] = json!({"path":"/edge"});
                if tls {
                    client["streamSettings"]["security"] = json!("tls");
                    client["streamSettings"]["tlsSettings"] = client_tls();
                    server["streamSettings"]["security"] = json!("tls");
                    server["streamSettings"]["tlsSettings"] = server_tls();
                }
                let plan = parse_core_config_json(
                    &json!({"outbounds":[client],"inbounds":[server]}).to_string(),
                )
                .unwrap();
                assert_eq!(
                    plan.outbounds()[0].stream().unwrap().network(),
                    StreamNetwork::Ws
                );
                assert_eq!(
                    plan.inbounds()[0].vless().unwrap().users()[0].flow(),
                    if vision {
                        VlessFlow::Vision
                    } else {
                        VlessFlow::None
                    }
                );
            }
        }
    }
}

#[test]
fn ws_core_checks_every_inbound_user_and_inherited_flow_at_source_paths() {
    for alias in ["users", "clients"] {
        let mut server = inbound("none", &json!([]));
        server["settings"][alias] =
            json!([{"id":ID},{"id":"second-user","flow":"xtls-rprx-vision"}]);
        let error = parse_core_config_json(&json!({"inbounds":[server]}).to_string()).unwrap_err();
        assert_eq!(
            error.path(),
            format!("$.inbounds[0].settings.{alias}[1].flow")
        );
    }
    let mut inherited = inbound("none", &json!([{"id":ID}]));
    inherited["settings"]["flow"] = json!("xtls-rprx-vision");
    assert_eq!(
        parse_inbound_handler_json(&inherited.to_string())
            .unwrap_err()
            .path(),
        "$.settings.flow"
    );
}

#[test]
fn wss_does_not_authorize_vision_without_encryption_in_either_outbound_syntax() {
    for legacy in [false, true] {
        let mut client = outbound("none", "xtls-rprx-vision");
        if legacy {
            client["settings"] = json!({"vnext":[{"address":"physical.example","port":443,"users":[{"id":ID,"flow":"xtls-rprx-vision","encryption":"none"}]}]});
        }
        client["streamSettings"]["security"] = json!("tls");
        client["streamSettings"]["tlsSettings"] = client_tls();
        let error = parse_outbound_handler_json(&client.to_string()).unwrap_err();
        assert_eq!(
            error.path(),
            if legacy {
                "$.settings.vnext[0].users[0].flow"
            } else {
                "$.settings.flow"
            }
        );
    }
}

#[test]
fn ws_rejects_mux_and_protocols_outside_vless_at_the_handler_boundary() {
    let mut client = outbound("none", "");
    client["mux"] = json!({"enabled":true});
    assert_eq!(
        parse_outbound_handler_json(&client.to_string())
            .unwrap_err()
            .path(),
        "$.mux.enabled"
    );
    for protocol in ["freedom", "blackhole"] {
        let handler = json!({"protocol":protocol,"streamSettings":{"network":"ws"}});
        assert_eq!(
            parse_outbound_handler_json(&handler.to_string())
                .unwrap_err()
                .path(),
            "$.streamSettings.network"
        );
    }
}

#[test]
fn ws_query_constraints_do_not_require_query_free_listener_configuration() {
    let mut server = inbound("none", &json!([{"id":ID}]));
    server["streamSettings"]["wsSettings"] = json!({"path":"/edge?z=2&ed=64&a=1"});
    let plan = parse_inbound_handler_json(&server.to_string()).unwrap();
    let ws = plan.stream().unwrap().ws().unwrap();
    assert_eq!(ws.url_path(), "/edge");
    assert_eq!(ws.path(), "/edge?a=1&z=2");
    assert_eq!(ws.query(), Some("a=1&z=2"));
}

#[test]
fn ws_addition_preserves_raw_and_xhttp_security_and_alias_behavior() {
    let raw = parse_stream_json(&json!({"network":"raw","security":"tls","tlsSettings":{"serverName":"edge.example","alpn":["h2","h3"]}}).to_string()).unwrap();
    let StreamSecurityPlan::Tls(tls) = raw.security() else {
        panic!("expected TLS");
    };
    assert_eq!(tls.alpn().len(), 2);
    assert!(raw.ws().is_none());
    let xhttp = parse_stream_json(r#"{"network":"splithttp","security":"tls","xhttpSettings":{},"splithttpSettings":{"ignored":"alias"}}"#).unwrap();
    let StreamSecurityPlan::Tls(tls) = xhttp.security() else {
        panic!("expected TLS");
    };
    assert_eq!(tls.alpn()[0].as_ref(), "h2");
    let mut old_vision = outbound("none", "xtls-rprx-vision");
    old_vision["streamSettings"] = json!({"network":"xhttp"});
    assert!(parse_outbound_handler_json(&old_vision.to_string()).is_ok());
}
