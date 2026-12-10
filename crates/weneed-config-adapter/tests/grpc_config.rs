// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, GrpcMode, RealityPlan, StreamNetwork, StreamSecurityPlan, VlessFlow,
    parse_core_config_json, parse_grpc_json, parse_inbound_handler_json,
    parse_outbound_handler_json, parse_stream_json,
};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MLDSA_SEED: &str = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn outbound(encryption: &str, flow: &str) -> Value {
    json!({
        "protocol":"vless",
        "settings":{
            "address":"physical.example","port":443,"id":ID,
            "encryption":encryption,"flow":flow
        },
        "streamSettings":{"network":"grpc"}
    })
}

fn inbound(decryption: &str, users: &Value) -> Value {
    json!({
        "protocol":"vless","listen":"127.0.0.1","port":12345,
        "settings":{"decryption":decryption,"users":users},
        "streamSettings":{"network":"grpc"}
    })
}

fn client_tls() -> Value {
    json!({"serverName":"identity.example","minVersion":"1.3","maxVersion":"1.3"})
}

fn server_tls() -> Value {
    let material = std::env::temp_dir().join("grpc-config-static.pem");
    json!({"certificates":[{"certificateFile":material,"keyFile":material}]})
}

fn client_reality() -> Value {
    json!({
        "fingerprint":"chrome","serverName":"identity.example",
        "password":KEY,"shortId":"0102"
    })
}

fn server_reality() -> Value {
    json!({
        "target":"127.0.0.1:12346","serverNames":["identity.example"],
        "privateKey":KEY,"shortIds":["0102"]
    })
}

#[test]
fn grpc_defaults_select_tun_and_keep_security_identity_separate() {
    let plan = parse_grpc_json("{}").unwrap();
    assert_eq!(plan.mode(), GrpcMode::Tun);
    assert_eq!(plan.service_name(), "");
    assert_eq!(plan.tun_path(), "//Tun");
    assert_eq!(plan.tun_multi_path(), "//TunMulti");
    assert_eq!(plan.path(), "//Tun");
    assert_eq!(plan.authority(), None);
    assert_eq!(plan.idle_timeout(), 0);
    assert_eq!(plan.health_check_timeout(), 0);
    assert!(!plan.permit_without_stream());
    assert_eq!(plan.initial_windows_size(), 0);
    assert_eq!(plan.user_agent(), "grpc-go/1.68.0");

    let stream = parse_stream_json(
        &json!({
            "network":"grpc","address":"dial.example","port":8443,"security":"tls",
            "tlsSettings":client_tls(),
            "grpcSettings":{"serviceName":"rpc","authority":"authority.example:9443"}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(stream.address(), Some("dial.example"));
    assert_eq!(stream.port(), Some(8443));
    assert_eq!(
        stream.grpc().unwrap().authority(),
        Some("authority.example:9443")
    );
    assert_eq!(stream.grpc().unwrap().path(), "/rpc/Tun");
    let StreamSecurityPlan::Tls(tls) = stream.security() else {
        panic!("expected strict TLS");
    };
    assert_eq!(tls.raw_client().unwrap().server_name(), "identity.example");
}

#[test]
fn grpc_paths_follow_fixed_xray_segment_escaping_and_custom_method_names() {
    for (service, tun, multi) in [
        ("hello", "/hello/Tun", "/hello/TunMulti"),
        (
            "hello/world!",
            "/hello%2Fworld%21/Tun",
            "/hello%2Fworld%21/TunMulti",
        ),
        ("%2F", "/%252F/Tun", "/%252F/TunMulti"),
        (
            "a+b $&:=@;,?",
            "/a+b%20$&:=@%3B%2C%3F/Tun",
            "/a+b%20$&:=@%3B%2C%3F/TunMulti",
        ),
        (
            "服务",
            "/%E6%9C%8D%E5%8A%A1/Tun",
            "/%E6%9C%8D%E5%8A%A1/TunMulti",
        ),
        (
            "/my/sample/path/a|b",
            "/my/sample/path/a",
            "/my/sample/path/b",
        ),
        (
            "/hello /world!/a|b",
            "/hello%20/world%21/a",
            "/hello%20/world%21/b",
        ),
        ("/RPC/Tun|tUnMulti|ignored", "/RPC/Tun", "/RPC/tUnMulti"),
        ("/rpc/custom", "/rpc/custom", "/rpc/custom"),
        ("/foo", "//foo", "//foo"),
        ("/", "//", "//"),
        ("/service/", "/service/", "/service/"),
        ("/rpc/a%2Fb|m\\n", "/rpc/a%252Fb", "/rpc/m%5Cn"),
        ("/a//b/x|y", "/a//b/x", "/a//b/y"),
    ] {
        for mode in [false, true] {
            let plan =
                parse_grpc_json(&json!({"serviceName":service,"multiMode":mode}).to_string())
                    .unwrap();
            assert_eq!(plan.service_name(), service);
            assert_eq!(plan.tun_path(), tun);
            assert_eq!(plan.tun_multi_path(), multi);
            assert_eq!(plan.path(), if mode { multi } else { tun });
            assert_eq!(
                plan.mode(),
                if mode {
                    GrpcMode::TunMulti
                } else {
                    GrpcMode::Tun
                }
            );
        }
    }
}

#[test]
fn grpc_path_limits_apply_after_percent_encoding_to_both_methods() {
    assert!(parse_grpc_json(&json!({"serviceName":"a".repeat(8182)}).to_string()).is_ok());
    for service in ["a".repeat(8183), "a".repeat(8193), " ".repeat(3000)] {
        let error = parse_grpc_json(&json!({"serviceName":service}).to_string()).unwrap_err();
        assert_eq!(error.path(), "$.serviceName");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }
}

#[test]
fn grpc_signed_i32_fields_preserve_effective_positive_values_and_normalize_nonpositive() {
    for value in [-2_147_483_648_i64, -1, 0, 1, 65_534, 65_535, 2_147_483_647] {
        let plan = parse_grpc_json(
            &json!({
                "idle_timeout":value,"health_check_timeout":value,
                "initial_windows_size":value,"permit_without_stream":true
            })
            .to_string(),
        )
        .unwrap();
        let expected = u32::try_from(value).unwrap_or_default();
        assert_eq!(plan.idle_timeout(), expected);
        assert_eq!(plan.health_check_timeout(), expected);
        assert_eq!(plan.initial_windows_size(), expected);
        assert!(plan.permit_without_stream());
    }
    for field in [
        "idle_timeout",
        "health_check_timeout",
        "initial_windows_size",
    ] {
        for value in [
            json!(-2_147_483_649_i64),
            json!(2_147_483_648_i64),
            json!(1.5),
        ] {
            let error = parse_grpc_json(&json!({field:value}).to_string()).unwrap_err();
            assert_eq!(error.path(), format!("$.{field}"));
            assert!(matches!(
                error.kind(),
                ConfigErrorKind::IntegerOutOfRange { target: "i32" }
            ));
        }
    }
}

#[test]
fn grpc_authority_and_user_agent_are_bounded_http_values() {
    for authority in [
        "",
        "edge.example",
        "edge.example:443",
        "[::1]",
        "[2001:db8::1]:9443",
    ] {
        let plan = parse_grpc_json(&json!({"authority":authority}).to_string()).unwrap();
        assert_eq!(
            plan.authority(),
            (!authority.is_empty()).then_some(authority)
        );
    }
    for authority in [
        "https://host/a",
        "host/path",
        "user@host",
        "host:65536",
        "host:",
        "::1",
        "[invalid]",
        "a\r\nb",
        "空间",
        " host",
    ] {
        assert_eq!(
            parse_grpc_json(&json!({"authority":authority}).to_string())
                .unwrap_err()
                .path(),
            "$.authority"
        );
    }
    assert_eq!(
        parse_grpc_json(r#"{"user_agent":"golang"}"#)
            .unwrap()
            .user_agent(),
        ""
    );
    assert_eq!(
        parse_grpc_json(r#"{"user_agent":"Custom/1.0"}"#)
            .unwrap()
            .user_agent(),
        "Custom/1.0"
    );
    for agent in [
        "chrome",
        "firefox",
        "edge",
        "bad\r\nheader",
        "bad\0header",
        "空间",
    ] {
        assert_eq!(
            parse_grpc_json(&json!({"user_agent":agent}).to_string())
                .unwrap_err()
                .path(),
            "$.user_agent"
        );
    }
    for field in ["authority", "user_agent"] {
        assert_eq!(
            parse_grpc_json(&json!({field:"a".repeat(1025)}).to_string())
                .unwrap_err()
                .path(),
            format!("$.{field}")
        );
    }
}

#[test]
fn grpc_types_alias_collisions_and_unsupported_fields_report_original_paths() {
    let plan =
        parse_grpc_json(r#"{"SERVICENAME":"Rpc","MULTIMODE":true,"IDLE_TIMEOUT":12}"#).unwrap();
    assert_eq!(plan.path(), "/Rpc/TunMulti");
    assert_eq!(plan.idle_timeout(), 12);
    let collision = parse_grpc_json(r#"{"serviceName":"a","SERVICENAME":"b"}"#).unwrap_err();
    assert_eq!(collision.path(), "$");
    assert!(
        matches!(collision.kind(), ConfigErrorKind::AmbiguousField { canonical, .. } if canonical == "serviceName")
    );
    for (field, value) in [
        ("serviceName", json!(1)),
        ("authority", json!(false)),
        ("multiMode", json!(1)),
        ("permit_without_stream", json!("true")),
        ("idle_timeout", json!("1")),
        ("health_check_timeout", json!(true)),
        ("initial_windows_size", json!([])),
        ("user_agent", json!({})),
    ] {
        let error = parse_grpc_json(&json!({field:value}).to_string()).unwrap_err();
        assert_eq!(error.path(), format!("$.{field}"));
        assert!(matches!(error.kind(), ConfigErrorKind::WrongType { .. }));
    }
    for field in [
        "statusPolicy",
        "legacy",
        "compression",
        "initial_window_size",
    ] {
        let error = parse_grpc_json(&json!({field:"never-print-this"}).to_string()).unwrap_err();
        assert_eq!(error.path(), format!("$.{field}"));
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::UnsupportedField { .. }
        ));
        assert!(!error.to_string().contains("never-print-this"));
    }
}

#[test]
fn grpc_method_precedence_is_fixed_xray_and_other_transport_settings_conflict() {
    for network in ["grpc", "GRPC", "gRpC"] {
        let plan = parse_stream_json(&json!({"network":network}).to_string()).unwrap();
        assert_eq!(plan.network(), StreamNetwork::Grpc);
        assert!(plan.grpc().is_some());
        assert!(plan.ws().is_none());
        assert!(plan.xhttp().is_none());
    }
    let overridden = parse_stream_json(
        r#"{"network":"unknown","method":"grpc","grpcSettings":{"serviceName":"rpc"}}"#,
    )
    .unwrap();
    assert_eq!(overridden.grpc().unwrap().path(), "/rpc/Tun");
    assert_eq!(
        parse_stream_json(r#"{"network":"grpc","method":"raw"}"#)
            .unwrap()
            .network(),
        StreamNetwork::Tcp
    );
    assert_eq!(
        parse_stream_json(r#"{"network":"grpc","method":null}"#)
            .unwrap()
            .network(),
        StreamNetwork::Grpc
    );
    for method in ["", "unknown"] {
        assert_eq!(
            parse_stream_json(&json!({"network":"grpc","method":method}).to_string())
                .unwrap_err()
                .path(),
            "$.method"
        );
    }
    for field in ["wsSettings", "xhttpSettings", "splithttpSettings"] {
        let error = parse_stream_json(&json!({"network":"grpc",field:{}}).to_string()).unwrap_err();
        assert_eq!(error.path(), format!("$.{field}"));
    }
    for network in ["tcp", "xhttp", "ws"] {
        assert_eq!(
            parse_stream_json(&json!({"network":network,"grpcSettings":{}}).to_string())
                .unwrap_err()
                .path(),
            "$.grpcSettings"
        );
    }
}

#[test]
fn grpc_inbound_rejects_effective_client_only_options_and_retains_both_paths() {
    for (field, value) in [
        ("authority", json!("edge.example")),
        ("permit_without_stream", json!(true)),
        ("initial_windows_size", json!(1)),
        ("user_agent", json!("Custom/1.0")),
    ] {
        let mut server = inbound("none", &json!([{"id":ID}]));
        server["streamSettings"]["grpcSettings"] = json!({field:value});
        let error = parse_inbound_handler_json(&server.to_string()).unwrap_err();
        assert_eq!(
            error.path(),
            format!("$.streamSettings.grpcSettings.{field}")
        );
    }
    let mut server = inbound("none", &json!([{"id":ID}]));
    server["streamSettings"]["grpcSettings"] = json!({
        "serviceName":"/rpc/One|Many","multiMode":true,
        "idle_timeout":15,"health_check_timeout":6
    });
    let plan = parse_inbound_handler_json(&server.to_string()).unwrap();
    let grpc = plan.stream().unwrap().grpc().unwrap();
    assert_eq!(grpc.tun_path(), "/rpc/One");
    assert_eq!(grpc.tun_multi_path(), "/rpc/Many");
    assert_eq!(grpc.idle_timeout(), 15);
    assert_eq!(grpc.health_check_timeout(), 6);
}

#[test]
fn grpc_tls_is_role_specific_strict_tls13_with_exact_h2_alpn() {
    let client = parse_stream_json(
        &json!({"network":"grpc","security":"tls","tlsSettings":client_tls()}).to_string(),
    )
    .unwrap();
    let StreamSecurityPlan::Tls(tls) = client.security() else {
        panic!("expected TLS");
    };
    assert_eq!(tls.alpn()[0].as_ref(), "h2");
    assert_eq!(tls.raw_client().unwrap().alpn()[0].as_ref(), "h2");
    let mut server = inbound("none", &json!([{"id":ID}]));
    server["streamSettings"] =
        json!({"network":"grpc","security":"tls","tlsSettings":server_tls()});
    let server = parse_inbound_handler_json(&server.to_string()).unwrap();
    let StreamSecurityPlan::Tls(tls) = server.stream().unwrap().security() else {
        panic!("expected TLS");
    };
    assert_eq!(tls.raw_server().unwrap().alpn()[0].as_ref(), "h2");
    for (field, value) in [
        ("alpn", json!(["http/1.1"])),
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
            &json!({"network":"grpc","security":"tls","tlsSettings":tls}).to_string(),
        )
        .unwrap_err();
        assert_eq!(error.path(), format!("$.tlsSettings.{field}"));
    }
}

#[test]
fn grpc_formal_config_preserves_browser_profiles_without_overriding_template_alpn() {
    for multi in [false, true] {
        for alias in ["chrome", "firefox", "safari", "HelloGolang_1_26_8"] {
            let mut tls = client_tls();
            tls["fingerprint"] = json!(alias);
            let plan = parse_stream_json(&json!({"network":"grpc","security":"tls","tlsSettings":tls,"grpcSettings":{"serviceName":"wire","multiMode":multi}}).to_string()).unwrap();
            let StreamSecurityPlan::Tls(tls) = plan.security() else {
                panic!("TLS plan");
            };
            assert!(tls.fingerprint().is_some());
            assert!(!tls.raw_client().unwrap().fingerprint_http1_only());
        }
    }
}

#[test]
fn grpc_all_nine_legal_outer_encryption_and_vision_combinations_parse_in_both_roles() {
    let encryption = format!("mlkem768x25519plus.native.1rtt.{KEY}");
    let decryption = format!("mlkem768x25519plus.native.0s.{KEY}");
    for multi in [false, true] {
        for encrypted in [false, true] {
            for vision in [false, true]
                .into_iter()
                .filter(|vision| !vision || encrypted)
            {
                for security in ["none", "tls", "reality"] {
                    let flow = if vision { "xtls-rprx-vision" } else { "" };
                    let mut client = outbound(if encrypted { &encryption } else { "none" }, flow);
                    let mut server = inbound(
                        if encrypted { &decryption } else { "none" },
                        &json!([{"id":ID,"flow":flow}]),
                    );
                    client["streamSettings"]["grpcSettings"] =
                        json!({"serviceName":"rpc","multiMode":multi});
                    server["streamSettings"]["grpcSettings"] = json!({"serviceName":"rpc"});
                    client["streamSettings"]["security"] = json!(security);
                    server["streamSettings"]["security"] = json!(security);
                    if security == "tls" {
                        client["streamSettings"]["tlsSettings"] = client_tls();
                        server["streamSettings"]["tlsSettings"] = server_tls();
                    } else if security == "reality" {
                        client["streamSettings"]["realitySettings"] = client_reality();
                        server["streamSettings"]["realitySettings"] = server_reality();
                    }
                    let plan = parse_core_config_json(
                        &json!({"outbounds":[client],"inbounds":[server]}).to_string(),
                    )
                    .unwrap();
                    assert_eq!(
                        plan.outbounds()[0].stream().unwrap().network(),
                        StreamNetwork::Grpc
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
}

#[test]
fn grpc_reality_mldsa65_plans_reach_both_roles_without_downgrade() {
    let mut client = outbound("none", "");
    let mut server = inbound("none", &json!([{"id":ID}]));
    client["streamSettings"]["security"] = json!("reality");
    client["streamSettings"]["realitySettings"] = client_reality();
    client["streamSettings"]["realitySettings"]["mldsa65Verify"] = json!("A".repeat(2603));
    server["streamSettings"]["security"] = json!("reality");
    server["streamSettings"]["realitySettings"] = server_reality();
    server["streamSettings"]["realitySettings"]["mldsa65Seed"] = json!(MLDSA_SEED);
    let client = parse_outbound_handler_json(&client.to_string()).unwrap();
    let server = parse_inbound_handler_json(&server.to_string()).unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(reality)) =
        client.stream().unwrap().security()
    else {
        panic!("expected REALITY client");
    };
    assert_eq!(reality.mldsa65_verify().unwrap().len(), 1952);
    let StreamSecurityPlan::Reality(RealityPlan::Server(reality)) =
        server.stream().unwrap().security()
    else {
        panic!("expected REALITY server");
    };
    assert!(reality.mldsa65_seed().is_some());
}

#[test]
fn grpc_rejects_unencrypted_vision_at_each_source_path_for_every_outer_security() {
    for security in ["none", "tls", "reality"] {
        for legacy in [false, true] {
            let mut client = outbound("none", "xtls-rprx-vision");
            if legacy {
                client["settings"] = json!({"vnext":[{"address":"physical.example","port":443,"users":[{"id":ID,"flow":"xtls-rprx-vision","encryption":"none"}]}]});
            }
            client["streamSettings"]["security"] = json!(security);
            if security == "tls" {
                client["streamSettings"]["tlsSettings"] = client_tls();
            } else if security == "reality" {
                client["streamSettings"]["realitySettings"] = client_reality();
            }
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
        for alias in ["users", "clients"] {
            let mut server = inbound("none", &json!([]));
            server["settings"][alias] =
                json!([{"id":ID},{"id":"second-user","flow":"xtls-rprx-vision"}]);
            server["streamSettings"]["security"] = json!(security);
            if security == "tls" {
                server["streamSettings"]["tlsSettings"] = server_tls();
            } else if security == "reality" {
                server["streamSettings"]["realitySettings"] = server_reality();
            }
            assert_eq!(
                parse_inbound_handler_json(&server.to_string())
                    .unwrap_err()
                    .path(),
                format!("$.settings.{alias}[1].flow")
            );
        }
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
fn grpc_rejects_misplaced_reality_mldsa_and_session_mux_without_disclosing_values() {
    for stream in [
        json!({"network":"grpc","realitySettings":{}}),
        json!({"network":"grpc","tlsSettings":{}}),
        json!({"network":"grpc","security":"tls","tlsSettings":client_tls(),"realitySettings":{"mldsa65Verify":"never-print-this"}}),
        json!({"network":"grpc","mldsa65Verify":"never-print-this"}),
        json!({"network":"grpc","grpcSettings":{"mldsa65Seed":"never-print-this"}}),
        json!({"network":"grpc","security":"tls","tlsSettings":{"serverName":"identity.example","mldsa65Verify":"never-print-this"}}),
    ] {
        let mut client = outbound("none", "");
        client["streamSettings"] = stream;
        let error = parse_core_config_json(&json!({"outbounds":[client]}).to_string()).unwrap_err();
        assert!(error.path().starts_with("$.outbounds[0].streamSettings."));
        assert!(!error.to_string().contains("never-print-this"));
    }
    let mut client = outbound("none", "");
    client["mux"] = json!({"enabled":true});
    assert_eq!(
        parse_outbound_handler_json(&client.to_string())
            .unwrap_err()
            .path(),
        "$.mux.enabled"
    );
    for protocol in ["freedom", "blackhole"] {
        let handler = json!({"protocol":protocol,"streamSettings":{"network":"grpc"}});
        assert_eq!(
            parse_outbound_handler_json(&handler.to_string())
                .unwrap_err()
                .path(),
            "$.streamSettings.network"
        );
    }
}
