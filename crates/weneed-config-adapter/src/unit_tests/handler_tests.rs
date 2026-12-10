// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{SocksAuthPlan, StreamNetwork, VlessFlow};

const ID: &str = "b820ce30-20e4-423e-8647-372a872d614f";

#[test]
fn parses_socks5_password_inbound_with_accounts_presence_precedence() {
    let plan = parse_inbound_handler_json(
        r#"{
            "protocol":"socks","tag":"local-socks",
            "listen":"127.0.0.1","port":1080,
            "settings":{
                "auth":"password",
                "users":[{"user":"ignored-user","pass":"ignored-pass"}],
                "accounts":[{"user":"selected-user","pass":"selected-pass"}],
                "udp":false,"userLevel":0
            }
        }"#,
    )
    .unwrap();

    let InboundProtocolPlan::Socks(socks) = plan.protocol() else {
        panic!("SOCKS protocol must produce the typed SOCKS plan");
    };
    assert_eq!(socks.auth(), SocksAuthPlan::Password);
    assert_eq!(socks.account_count(), 1);
    assert!(socks.verify_credentials(b"selected-user", b"selected-pass"));
    assert!(!socks.verify_credentials(b"ignored-user", b"ignored-pass"));

    let debug = format!("{plan:?}");
    assert!(!debug.contains("selected-user"));
    assert!(!debug.contains("selected-pass"));
    assert!(!debug.contains("ignored-pass"));
}

#[test]
fn socks_noauth_discards_ineffective_accounts_and_null_accounts_do_not_shadow_users() {
    let noauth = parse_inbound_handler_json(
        r#"{
            "protocol":"socks","listen":"127.0.0.1","port":1080,
            "settings":{
                "users":[{"user":"ignored-user","pass":"ignored-pass"}]
            }
        }"#,
    )
    .unwrap();
    let socks = noauth.socks().unwrap();
    assert_eq!(socks.auth(), SocksAuthPlan::NoAuth);
    assert_eq!(socks.account_count(), 0);
    assert!(!socks.verify_credentials(b"ignored-user", b"ignored-pass"));
    let debug = format!("{noauth:?}");
    assert!(!debug.contains("ignored-user"));
    assert!(!debug.contains("ignored-pass"));

    let password = parse_inbound_handler_json(
        r#"{
            "protocol":"socks","listen":"127.0.0.1","port":1080,
            "settings":{
                "auth":"password",
                "users":[{"user":"selected","pass":"secret"}],
                "accounts":null
            }
        }"#,
    )
    .unwrap();
    assert!(
        password
            .socks()
            .unwrap()
            .verify_credentials(b"selected", b"secret")
    );
}

#[test]
fn socks_explicit_empty_accounts_shadow_users_and_duplicate_usernames_are_last_wins() {
    let empty = parse_inbound_handler_json(
        r#"{
            "protocol":"socks","listen":"127.0.0.1","port":1080,
            "settings":{
                "auth":"password",
                "users":[{"user":"ignored","pass":"ignored"}],
                "accounts":[]
            }
        }"#,
    )
    .unwrap();
    assert_eq!(empty.socks().unwrap().account_count(), 0);
    assert!(
        !empty
            .socks()
            .unwrap()
            .verify_credentials(b"ignored", b"ignored")
    );

    let duplicate = parse_inbound_handler_json(
        r#"{
            "protocol":"socks","listen":"127.0.0.1","port":1080,
            "settings":{
                "auth":"password",
                "accounts":[
                    {"user":"same","pass":"old"},
                    {"user":"same","pass":"new"}
                ]
            }
        }"#,
    )
    .unwrap();
    let socks = duplicate.socks().unwrap();
    assert_eq!(socks.account_count(), 1);
    assert!(!socks.verify_credentials(b"same", b"old"));
    assert!(socks.verify_credentials(b"same", b"new"));
}

#[test]
fn socks_effective_unsupported_and_invalid_settings_keep_exact_paths() {
    let cases = [
        (r#"{"auth":"unknown"}"#, "$.settings.auth"),
        (r#"{"udp":true}"#, "$.settings.udp"),
        (r#"{"ip":"127.0.0.1"}"#, "$.settings.ip"),
        (r#"{"userLevel":1}"#, "$.settings.userLevel"),
        (
            r#"{"auth":"password","users":[{"user":"","pass":"secret"}]}"#,
            "$.settings.users[0].user",
        ),
        (
            r#"{"auth":"password","users":[{"user":"name","pass":""}]}"#,
            "$.settings.users[0].pass",
        ),
        (
            r#"{"auth":"password","users":[{"user":"name","pass":"secret","extra":true}]}"#,
            "$.settings.users[0].extra",
        ),
    ];

    for (settings, expected_path) in cases {
        let input = format!(
            r#"{{"protocol":"socks","listen":"127.0.0.1","port":1080,"settings":{settings}}}"#
        );
        let error = parse_inbound_handler_json(&input).unwrap_err();
        assert_eq!(error.path(), expected_path, "settings={settings}");
    }
}

#[test]
fn socks_credentials_are_bounded_by_the_rfc1929_length_byte() {
    let overlong = "x".repeat(256);
    let error = parse_inbound_handler_json(&format!(
        r#"{{
            "protocol":"socks","listen":"127.0.0.1","port":1080,
            "settings":{{
                "auth":"password",
                "accounts":[{{"user":"{overlong}","pass":"secret"}}]
            }}
        }}"#
    ))
    .unwrap_err();
    assert_eq!(error.path(), "$.settings.accounts[0].user");
}

#[test]
fn socks_wrapper_requires_one_explicit_listener_and_plain_tcp() {
    let accepted = [
        r#""listen":"127.0.0.1","port":1080"#,
        r#""listen":"::1","port":"1080""#,
        r#""listen":"localhost","port":1080,"streamSettings":{"network":"tcp","security":"none"},"sniffing":{"enabled":false}"#,
    ];
    for wrapper in accepted {
        parse_inbound_handler_json(&format!(
            r#"{{"protocol":"socks",{wrapper},"settings":{{}}}}"#
        ))
        .unwrap();
    }

    let rejected = [
        (r#""port":1080"#, "$.listen"),
        (r#""listen":null,"port":1080"#, "$.listen"),
        (r#""listen":"127.0.0.1","port":0"#, "$.port"),
        (r#""listen":"127.0.0.1","port":"0""#, "$.port"),
        (r#""listen":"127.0.0.1","port":"1080-1081""#, "$.port"),
        (r#""listen":"127.0.0.1","port":"1080,1081""#, "$.port"),
        (
            r#""listen":"127.0.0.1","port":1080,"sniffing":{"enabled":true}"#,
            "$.sniffing.enabled",
        ),
        (
            r#""listen":"127.0.0.1","port":1080,"streamSettings":{"network":"xhttp","xhttpSettings":{}}"#,
            "$.streamSettings.network",
        ),
        (
            r#""listen":"127.0.0.1","port":1080,"streamSettings":{"address":"127.0.0.2"}"#,
            "$.streamSettings.address",
        ),
    ];
    for (wrapper, expected_path) in rejected {
        let error = parse_inbound_handler_json(&format!(
            r#"{{"protocol":"socks",{wrapper},"settings":{{}}}}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), expected_path, "wrapper={wrapper}");
    }
}

#[test]
fn parses_vless_inbound_wrapper_and_sniffing_aliases() {
    let plan = parse_inbound_handler_json(&format!(
        r#"{{
            "protocol":"VLESS","tag":"entry","listen":"0.0.0.0",
            "port":"443, 8443-8444",
            "settings":{{
                "clients":[{{"id":"{ID}","flow":"xtls-rprx-vision"}}],
                "decryption":"none"
            }},
            "streamSettings":{{"network":"xhttp","xhttpSettings":{{}}}},
            "sniffing":{{
                "enabled":true,"destOverride":"http,https,quic,fakedns+others",
                "metadataOnly":true,"routeOnly":true
            }}
        }}"#
    ))
    .unwrap();

    assert_eq!(plan.tag(), "entry");
    assert_eq!(
        plan.listen(),
        &InboundListenPlan::Ip("0.0.0.0".parse().unwrap())
    );
    assert_eq!(
        plan.ports(),
        &[
            PortRangePlan { from: 443, to: 443 },
            PortRangePlan {
                from: 8443,
                to: 8444
            }
        ]
    );
    assert_eq!(plan.stream().unwrap().network(), StreamNetwork::Xhttp);
    assert_eq!(plan.vless().unwrap().users()[0].flow(), VlessFlow::Vision);
    assert_eq!(
        plan.sniffing().unwrap().destination_override(),
        &[
            SniffingProtocol::Http,
            SniffingProtocol::Tls,
            SniffingProtocol::Quic,
            SniffingProtocol::FakeDns
        ]
    );
}

#[test]
fn inbound_requires_a_port_and_rejects_exclusion_side_effects() {
    let error = parse_inbound_handler_json(&format!(
        r#"{{"protocol":"vless","settings":{{"clients":[{{"id":"{ID}"}}]}}}}"#
    ))
    .unwrap_err();
    assert_eq!(error.path(), "$.port");

    let error = parse_inbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","port":443,
            "settings":{{"clients":[{{"id":"{ID}"}}]}},
            "sniffing":{{"domainsExcluded":["full:secret.example"]}}
        }}"#
    ))
    .unwrap_err();
    assert_eq!(error.path(), "$.sniffing.domainsExcluded");
}

#[test]
fn numeric_and_string_zero_ports_remain_distinct() {
    assert_eq!(
        parse_port_list(Value::from(0), "$.port").unwrap(),
        Vec::<PortRangePlan>::new()
    );
    assert_eq!(
        parse_port_list(Value::String("0".to_owned()), "$.port").unwrap(),
        vec![PortRangePlan { from: 0, to: 0 }]
    );
}

#[test]
fn parses_vless_outbound_wrapper_source_strategy_and_mux() {
    let plan = parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"proxy","sendThrough":"192.0.2.9/24",
            "targetStrategy":"UseIPv4V6",
            "settings":{{
                "address":"proxy.example","port":443,"id":"{ID}",
                "encryption":"none"
            }},
            "streamSettings":{{"network":"xhttp","xhttpSettings":{{}}}},
            "mux":{{"enabled":false,"concurrency":8,"xudpConcurrency":4}}
        }}"#
    ))
    .unwrap();

    assert_eq!(plan.target_strategy(), DomainStrategyPlan::UseIpv4ThenIpv6);
    assert_eq!(plan.send_through().unwrap().prefix(), Some(24));
    assert_eq!(plan.mux().unwrap().xudp_proxy_udp443(), "reject");
    assert!(matches!(plan.protocol(), OutboundProtocolPlan::Vless(_)));
}

#[test]
fn freedom_target_strategy_precedes_domain_strategy() {
    let plan = parse_outbound_handler_json(
        r#"{
            "protocol":"direct","targetStrategy":"ForceIPv6",
            "settings":{
                "targetStrategy":"UseIPv4V6","domainStrategy":"ForceIPv4",
                "userLevel":7,"noises":[],"finalRules":[]
            }
        }"#,
    )
    .unwrap();
    assert_eq!(plan.target_strategy(), DomainStrategyPlan::ForceIpv6);
    let OutboundProtocolPlan::Freedom(freedom) = plan.protocol() else {
        panic!("direct alias must select Freedom");
    };
    assert_eq!(
        freedom.domain_strategy(),
        DomainStrategyPlan::UseIpv4ThenIpv6
    );
    assert_eq!(freedom.user_level(), 7);

    let error = parse_outbound_handler_json(
        r#"{"protocol":"freedom","settings":{"domainStrategy":"invalid"}}"#,
    )
    .unwrap_err();
    assert_eq!(error.path(), "$.settings.domainStrategy");
}

#[test]
fn block_alias_accepts_only_none_response() {
    let plan = parse_outbound_handler_json(
        r#"{"protocol":"block","settings":{"response":{"type":"NONE"}}}"#,
    )
    .unwrap();
    assert!(matches!(plan.protocol(), OutboundProtocolPlan::Blackhole));

    let error = parse_outbound_handler_json(
        r#"{"protocol":"blackhole","settings":{"response":{"type":"http"}}}"#,
    )
    .unwrap_err();
    assert_eq!(error.path(), "$.settings.response");

    let error =
        parse_outbound_handler_json(r#"{"protocol":"blackhole","settings":{"response":null}}"#)
            .unwrap_err();
    assert_eq!(error.path(), "$.settings.response");
}

#[test]
fn chain_proxy_and_effective_freedom_mutators_fail_closed() {
    let error =
        parse_outbound_handler_json(r#"{"protocol":"direct","proxySettings":{"tag":"next"}}"#)
            .unwrap_err();
    assert_eq!(error.path(), "$.proxySettings");

    let error =
        parse_outbound_handler_json(r#"{"protocol":"freedom","settings":{"fragment":{}}}"#)
            .unwrap_err();
    assert_eq!(error.path(), "$.settings.fragment");
}

#[test]
fn vmess_outbound_accepts_default_and_explicit_plain_tcp() {
    for wrapper in [
        "",
        r#","streamSettings":{"network":"raw","security":"none"}"#,
        r#","streamSettings":{"network":"tcp"},"mux":{"enabled":false}"#,
    ] {
        let plan = parse_outbound_handler_json(&format!(
            r#"{{"protocol":"VMess","settings":{{"address":"edge.example","port":443,"id":"{ID}"}}{wrapper}}}"#
        ))
        .unwrap();
        let OutboundProtocolPlan::Vmess(vmess) = plan.protocol() else {
            panic!("VMess protocol must produce the typed VMess plan");
        };
        assert_eq!(vmess.port(), 443);
        assert_eq!(vmess.user().security(), crate::VmessSecurity::Auto);
        if let Some(stream) = plan.stream() {
            assert_eq!(stream.network(), StreamNetwork::Tcp);
            assert!(matches!(stream.security(), StreamSecurityPlan::None));
        }
    }
}

#[test]
fn vmess_rejects_valid_but_uncovered_transport_combinations() {
    let cases = [
        (
            r#"{"network":"ws","wsSettings":{}}"#,
            "$.streamSettings.network",
        ),
        (
            r#"{"network":"ws","security":"tls","tlsSettings":{"serverName":"identity.example","minVersion":"1.3","maxVersion":"1.3"},"wsSettings":{}}"#,
            "$.streamSettings.network",
        ),
        (
            r#"{"network":"grpc","grpcSettings":{}}"#,
            "$.streamSettings.network",
        ),
        (
            r#"{"network":"xhttp","xhttpSettings":{}}"#,
            "$.streamSettings.network",
        ),
        (
            r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"identity.example","minVersion":"1.3","maxVersion":"1.3"}}"#,
            "$.streamSettings.security",
        ),
        (
            r#"{"network":"raw","security":"reality","realitySettings":{"fingerprint":"chrome","serverName":"example.com","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0102"}}"#,
            "$.streamSettings.security",
        ),
    ];
    for (stream, expected_path) in cases {
        let error = parse_outbound_handler_json(&format!(
            r#"{{"protocol":"vmess","settings":{{"address":"edge.example","port":443,"id":"{ID}"}},"streamSettings":{stream}}}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), expected_path, "stream={stream}");
    }
}

#[test]
fn vmess_rejects_enabled_session_mux() {
    let error = parse_outbound_handler_json(&format!(
        r#"{{"protocol":"vmess","settings":{{"address":"edge.example","port":443,"id":"{ID}"}},"mux":{{"enabled":true}}}}"#
    ))
    .unwrap_err();
    assert_eq!(error.path(), "$.mux.enabled");
    assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
}

#[test]
fn mapped_listen_and_send_through_addresses_normalize_to_ipv4() {
    assert_eq!(
        parse_listen_address(
            Some(Value::String("::ffff:192.0.2.1".to_owned())),
            "$.listen"
        )
        .unwrap(),
        InboundListenPlan::Ip("192.0.2.1".parse().unwrap())
    );
    assert_eq!(
        parse_send_through("::ffff:192.0.2.2/32", "$.sendThrough")
            .unwrap()
            .address(),
        &SendThroughAddressPlan::Ip("192.0.2.2".parse().unwrap())
    );

    for socket in ["/run/xray.sock", r"C:\\run\\xray.sock", "@xray"] {
        let error = parse_listen_address(Some(Value::String(socket.to_owned())), "$.listen")
            .unwrap_err();
        assert_eq!(error.path(), "$.listen");
    }
}

fn anytls_handler_with_stream(stream: &str) -> String {
    format!(
        r#"{{
            "protocol":"anytls","tag":"anytls-proxy",
            "settings":{{"address":"edge.example","port":443,"password":"handler-secret"}},
            "streamSettings":{stream}
        }}"#
    )
}

#[test]
fn anytls_outbound_accepts_default_tcp_raw_aliases_and_disabled_mux() {
    for stream in [
        r#"{"security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
        r#"{"network":"raw","security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
    ] {
        let plan = parse_outbound_handler_json(&anytls_handler_with_stream(stream)).unwrap();
        let OutboundProtocolPlan::AnyTls(anytls) = plan.protocol() else {
            panic!("anytls protocol must produce the typed AnyTLS plan");
        };
        assert_eq!(anytls.password(), "handler-secret");
        assert_eq!(plan.stream().unwrap().network(), StreamNetwork::Tcp);
        assert!(matches!(
            plan.stream().unwrap().security(),
            StreamSecurityPlan::Tls(_)
        ));
        assert!(!format!("{plan:?}").contains("handler-secret"));
    }

    let mut input = anytls_handler_with_stream(
        r#"{"network":"raw","security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
    );
    input.insert_str(input.len() - 1, r#", "mux":{"enabled":false}"#);
    parse_outbound_handler_json(&input).unwrap();
}

#[test]
fn anytls_outbound_requires_stream_settings_and_tls() {
    let missing = parse_outbound_handler_json(
        r#"{
            "protocol":"anytls",
            "settings":{"address":"edge.example","port":443,"password":"secret"}
        }"#,
    )
    .unwrap_err();
    assert_eq!(missing.path(), "$.streamSettings");
    assert!(matches!(
        missing.kind(),
        ConfigErrorKind::MissingField { field } if field == "streamSettings"
    ));

    for stream in [
        r#"{"network":"tcp"}"#,
        r#"{"network":"tcp","security":"none"}"#,
    ] {
        let error =
            parse_outbound_handler_json(&anytls_handler_with_stream(stream)).unwrap_err();
        assert_eq!(error.path(), "$.streamSettings.security");
    }

    let reality = parse_outbound_handler_json(&anytls_handler_with_stream(
        r#"{
            "network":"tcp","security":"reality",
            "realitySettings":{
                "fingerprint":"chrome","serverName":"example.com",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0102"
            }
        }"#,
    ))
    .unwrap_err();
    assert_eq!(reality.path(), "$.streamSettings.security");
}

#[test]
fn anytls_outbound_rejects_other_transports_stream_overrides_and_outer_mux() {
    for network in ["ws", "grpc", "xhttp"] {
        let stream = format!(
            r#"{{"network":"{network}","security":"tls","tlsSettings":{{"serverName":"edge.example"}}}}"#
        );
        let error =
            parse_outbound_handler_json(&anytls_handler_with_stream(&stream)).unwrap_err();
        assert_eq!(
            error.path(),
            "$.streamSettings.network",
            "network={network}"
        );
    }

    for (field, value) in [("address", r#""override.example""#), ("port", "8443")] {
        let stream = format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{{"serverName":"edge.example"}},"{field}":{value}}}"#
        );
        let error =
            parse_outbound_handler_json(&anytls_handler_with_stream(&stream)).unwrap_err();
        assert_eq!(error.path(), format!("$.streamSettings.{field}"));
    }

    let mut input = anytls_handler_with_stream(
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
    );
    input.insert_str(input.len() - 1, r#", "mux":{"enabled":true}"#);
    let error = parse_outbound_handler_json(&input).unwrap_err();
    assert_eq!(error.path(), "$.mux.enabled");
}
fn parse_trojan_stream(stream: &str) -> Result<OutboundHandlerPlan, ConfigError> {
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"trojan",
            "settings":{{"address":"edge.example","port":443,"password":"secret"}},
            "streamSettings":{stream}
        }}"#
    ))
}

#[test]
fn trojan_protocol_is_case_insensitive_and_uses_raw_strict_tls13() {
    let plan = parse_outbound_handler_json(
        r#"{
            "protocol":"TrOjAn","tag":"trojan-proxy",
            "settings":{"address":"edge.example","port":443,"password":"secret"},
            "streamSettings":{
                "network":"raw","security":"TLS",
                "tlsSettings":{
                    "serverName":"edge.example","minVersion":"1.3","maxVersion":"1.3",
                    "allowInsecure":false
                }
            },
            "mux":{"enabled":false,"concurrency":8}
        }"#,
    )
    .unwrap();
    assert_eq!(plan.tag(), "trojan-proxy");
    assert_eq!(plan.stream().unwrap().network(), StreamNetwork::Tcp);
    let StreamSecurityPlan::Tls(tls) = plan.stream().unwrap().security() else {
        panic!("Trojan requires ordinary TLS");
    };
    assert_eq!(tls.raw_client().unwrap().server_name(), "edge.example");
    let OutboundProtocolPlan::Trojan(trojan) = plan.protocol() else {
        panic!("mixed-case protocol must select Trojan");
    };
    assert_eq!(trojan.port(), 443);
    assert!(plan.mux().is_some_and(|mux| !mux.enabled()));
}

#[test]
fn trojan_requires_stream_settings_and_tls_instead_of_plaintext() {
    let error = parse_outbound_handler_json(
        r#"{
            "protocol":"trojan",
            "settings":{"address":"edge.example","port":443,"password":"secret"}
        }"#,
    )
    .unwrap_err();
    assert_eq!(error.path(), "$.streamSettings");
    assert!(matches!(
        error.kind(),
        ConfigErrorKind::MissingField { field } if field == "streamSettings"
    ));

    for stream in [r"{}", r#"{"network":"tcp","security":"none"}"#] {
        let error = parse_trojan_stream(stream).unwrap_err();
        assert_eq!(error.path(), "$.streamSettings.security");
    }
}

#[test]
fn trojan_rejects_reality_and_non_tcp_transports_at_composition_paths() {
    let reality = parse_trojan_stream(
        r#"{
            "network":"tcp","security":"reality",
            "realitySettings":{
                "fingerprint":"chrome","serverName":"example.com",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0102"
            }
        }"#,
    )
    .unwrap_err();
    assert_eq!(reality.path(), "$.streamSettings.security");

    for stream in [
        r#"{"network":"ws","security":"tls","tlsSettings":{"serverName":"edge.example"}}"#,
        r#"{"network":"grpc","security":"tls","tlsSettings":{"serverName":"edge.example"},"grpcSettings":{"serviceName":"trojan"}}"#,
        r#"{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"edge.example"},"xhttpSettings":{}}"#,
    ] {
        let error = parse_trojan_stream(stream).unwrap_err();
        assert_eq!(error.path(), "$.streamSettings.network", "stream={stream}");
    }
}

#[test]
fn trojan_preserves_strict_tls_errors_and_rejects_enabled_mux() {
    for (tls_settings, suffix) in [
        (r"{}", "serverName"),
        (
            r#"{"serverName":"edge.example","minVersion":"1.2"}"#,
            "minVersion",
        ),
        (
            r#"{"serverName":"edge.example","maxVersion":"1.2"}"#,
            "maxVersion",
        ),
        (
            r#"{"serverName":"edge.example","allowInsecure":true}"#,
            "allowInsecure",
        ),
    ] {
        let error = parse_trojan_stream(&format!(
            r#"{{"network":"tcp","security":"tls","tlsSettings":{tls_settings}}}"#
        ))
        .unwrap_err();
        assert_eq!(
            error.path(),
            format!("$.streamSettings.tlsSettings.{suffix}")
        );
    }

    let error = parse_outbound_handler_json(
        r#"{
            "protocol":"trojan",
            "settings":{"address":"edge.example","port":443,"password":"secret"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"edge.example"}},
            "mux":{"enabled":true}
        }"#,
    )
    .unwrap_err();
    assert_eq!(error.path(), "$.mux.enabled");
}

#[test]
fn d6a_compat_allows_vless_encryption_on_legacy_http_and_rejects_vision() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = format!("mlkem768x25519plus.native.1rtt.{key}");
    let dec = format!("mlkem768x25519plus.native.60s.{key}");

    let cert_path = serde_json::to_string(&std::env::temp_dir().join("d6a_cert.pem")).unwrap();
    let key_path = serde_json::to_string(&std::env::temp_dir().join("d6a_key.pem")).unwrap();
    let tls_in_sec = format!(
        r#""security":"tls","tlsSettings":{{"certificates":[{{"certificateFile":{cert_path},"keyFile":{key_path}}}]}}"#
    );
    // Positive: legacy HTTP (http1 plaintext, h2 TLS) accepts VLESS encryption/decryption.
    for (network, in_sec, out_sec) in [
        ("http1", r#""security":"none""#, r#""security":"none""#),
        (
            "h2",
            tls_in_sec.as_str(),
            r#""security":"tls","tlsSettings":{"serverName":"http.test"}"#,
        ),
    ] {
        let inbound = parse_inbound_handler_json(&format!(
            r#"{{
                "protocol":"vless","listen":"127.0.0.1","port":18443,
                "settings":{{"clients":[{{"id":"{ID}"}}],"decryption":"{dec}"}},
                "streamSettings":{{"network":"{network}",{in_sec},"httpSettings":{{"host":"http.test","path":"/h"}}}}
            }}"#
        ))
        .unwrap_or_else(|e| panic!("legacy HTTP inbound {network} with decryption failed: {e:?}"));
        assert!(!matches!(
            inbound.vless().unwrap().decryption(),
            VlessInboundDecryptionPlan::None
        ));

        let outbound = parse_outbound_handler_json(&format!(
            r#"{{
                "protocol":"vless",
                "settings":{{"address":"127.0.0.1","port":18443,"id":"{ID}","encryption":"{enc}"}},
                "streamSettings":{{"network":"{network}",{out_sec},"httpSettings":{{"host":"http.test","path":"/h"}}}}
            }}"#
        ))
        .unwrap_or_else(|e| panic!("legacy HTTP outbound {network} with encryption failed: {e:?}"));
        let OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
            panic!("expected VLESS outbound");
        };
        assert!(!matches!(
            vless.user().encryption(),
            VlessOutboundEncryptionPlan::None
        ));

        // Negative: Vision still rejected on legacy HTTP even with encryption/decryption.
        assert!(
            parse_inbound_handler_json(&format!(
                r#"{{
                    "protocol":"vless","listen":"127.0.0.1","port":18443,
                    "settings":{{"clients":[{{"id":"{ID}","flow":"xtls-rprx-vision"}}],"decryption":"{dec}"}},
                    "streamSettings":{{"network":"{network}",{in_sec},"httpSettings":{{"host":"http.test","path":"/h"}}}}
                }}"#
            ))
            .is_err()
        );
        assert!(
            parse_outbound_handler_json(&format!(
                r#"{{
                    "protocol":"vless",
                    "settings":{{"address":"127.0.0.1","port":18443,"id":"{ID}","flow":"xtls-rprx-vision","encryption":"{enc}"}},
                    "streamSettings":{{"network":"{network}",{out_sec},"httpSettings":{{"host":"http.test","path":"/h"}}}}
                }}"#
            ))
            .is_err()
        );
    }
}

#[test]
fn d6a_compat_allows_vless_encryption_on_quic_and_rejects_vision_mkcp_httpupgrade() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = format!("mlkem768x25519plus.native.1rtt.{key}");
    let dec = format!("mlkem768x25519plus.native.60s.{key}");
    let cert_path = serde_json::to_string(&std::env::temp_dir().join("d6a_cert.pem")).unwrap();
    let key_path = serde_json::to_string(&std::env::temp_dir().join("d6a_key.pem")).unwrap();
    let tls_in_sec = format!(
        r#""security":"tls","tlsSettings":{{"certificates":[{{"certificateFile":{cert_path},"keyFile":{key_path}}}]}}"#
    );

    // Positive: V2Ray QUIC accepts VLESS encryption/decryption.
    let quic_in = parse_inbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","listen":"127.0.0.1","port":18444,
            "settings":{{"clients":[{{"id":"{ID}"}}],"decryption":"{dec}"}},
            "streamSettings":{{
                "network":"quic",{tls_in_sec},
                "quicSettings":{{"security":"aes-128-gcm","key":"k"}}
            }}
        }}"#
    ))
    .expect("V2Ray QUIC inbound with decryption must parse");
    assert!(!matches!(
        quic_in.vless().unwrap().decryption(),
        VlessInboundDecryptionPlan::None
    ));

    let quic_out = parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless",
            "settings":{{"address":"127.0.0.1","port":18444,"id":"{ID}","encryption":"{enc}"}},
            "streamSettings":{{
                "network":"quic","security":"tls",
                "tlsSettings":{{"serverName":"quic.test"}},
                "quicSettings":{{"security":"aes-128-gcm","key":"k"}}
            }}
        }}"#
    ))
    .expect("V2Ray QUIC outbound with encryption must parse");
    let OutboundProtocolPlan::Vless(quic_vless) = quic_out.protocol() else {
        panic!("expected VLESS QUIC outbound");
    };
    assert!(!matches!(
        quic_vless.user().encryption(),
        VlessOutboundEncryptionPlan::None
    ));

    // Negative: Vision still rejected on V2Ray QUIC even with encryption/decryption.
    assert!(
        parse_inbound_handler_json(&format!(
            r#"{{
                "protocol":"vless","listen":"127.0.0.1","port":18444,
                "settings":{{"clients":[{{"id":"{ID}","flow":"xtls-rprx-vision"}}],"decryption":"{dec}"}},
                "streamSettings":{{"network":"quic",{tls_in_sec}}}
            }}"#
        ))
        .is_err()
    );
    assert!(
        parse_outbound_handler_json(&format!(
            r#"{{
                "protocol":"vless",
                "settings":{{"address":"127.0.0.1","port":18444,"id":"{ID}","flow":"xtls-rprx-vision","encryption":"{enc}"}},
                "streamSettings":{{"network":"quic","security":"tls","tlsSettings":{{"serverName":"quic.test"}}}}
            }}"#
        ))
        .is_err()
    );

    // Negative: mKCP still strictly rejects encryption/decryption.
    assert!(
        parse_inbound_handler_json(&format!(
            r#"{{
                "protocol":"vless","listen":"127.0.0.1","port":18445,
                "settings":{{"clients":[{{"id":"{ID}"}}],"decryption":"{dec}"}},
                "streamSettings":{{"network":"kcp","security":"none"}}
            }}"#
        ))
        .is_err()
    );
    assert!(
        parse_outbound_handler_json(&format!(
            r#"{{
                "protocol":"vless",
                "settings":{{"address":"127.0.0.1","port":18445,"id":"{ID}","encryption":"{enc}"}},
                "streamSettings":{{"network":"kcp","security":"none"}}
            }}"#
        ))
        .is_err()
    );

    // Negative: HTTPUpgrade earlyData / fastOpen still strictly reject encryption.
    assert!(
        parse_outbound_handler_json(&format!(
            r#"{{
                "protocol":"vless",
                "settings":{{"address":"127.0.0.1","port":18446,"id":"{ID}","encryption":"{enc}"}},
                "streamSettings":{{
                    "network":"httpupgrade","security":"none",
                    "httpupgradeSettings":{{"path":"/up","fastOpen":true}}
                }}
            }}"#
        ))
        .is_err()
    );
}

#[test]
fn d6a_native_allows_xhttp_shaping_and_negotiated_with_encryption() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "rtt": "1rtt",
        "publicKeys": [key]
    });
    let dec = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "ticketSecs": 60,
        "privateKeys": [key]
    });
    let ok_xhttp = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xh-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18501},
            "transport": {"type": "xhttp", "settings": {"path": "/x"}},
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": ID}], "decryption": dec}
        }],
        "outbound": [
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "xh-out-h2",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18501},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/x",
                        "mode": "packet-up",
                        "httpVersion": "h2",
                        "maxHeaderBytes": 8192,
                        "packetUp": {"pipelineDepth": 4},
                        "placement": {"uplinkData": {"in": "header", "key": "X-Data"}}
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            },
            {
                "tag": "xh-out-auto",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18501},
                "transport": {
                    "type": "xhttp",
                    "settings": {"path": "/x", "mode": "packet-up", "httpVersion": "auto"}
                },
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ],
        "route": {"final": "d"}
    })
    .to_string();
    let plan = crate::parse_native_config_json(&ok_xhttp)
        .expect("native XHTTP packetUp + shaping + negotiated + encryption must succeed");
    assert!(plan.inbounds()[0].vless().unwrap().allows_vision());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers positive encrypted Vision/mKCP and negative unencrypted/HTTPUpgrade matrix in one fixture"
)]
fn d6a_native_enforces_vision_mkcp_and_httpupgrade_encryption_rules() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "rtt": "1rtt",
        "publicKeys": [key]
    });
    let dec = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "ticketSecs": 60,
        "privateKeys": [key]
    });
    let doc = |inbounds: serde_json::Value, outbounds: serde_json::Value| {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbounds,
            "outbound": outbounds,
            "route": {"final": "d"}
        })
        .to_string()
    };

    // Positive: Vision + native encryption/decryption is accepted
    // XHTTP, legacy HTTP, and mKCP; negative: unencrypted Vision is strictly rejected.
    for transport in [
        serde_json::json!({"type": "xhttp", "settings": {"path": "/x"}}),
        serde_json::json!({"type": "http", "settings": {"path": "/h"}}),
        serde_json::json!({"type": "mkcp"}),
    ] {
        let ok_in = doc(
            serde_json::json!([{
                "tag": "ok-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18502},
                "transport": transport,
                "security": {"type": "none"},
                "settings": {"flow": "vision", "users": [{"uuid": ID}], "decryption": dec}
            }]),
            serde_json::json!([{"tag": "d", "protocol": "direct"}]),
        );
        let plan_in = crate::parse_native_config_json(&ok_in)
            .expect("native Vision + decryption must be accepted on xhttp/http/mkcp");
        assert!(plan_in.inbounds()[0].vless().unwrap().allows_vision());

        let ok_out = doc(
            serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18503}}]),
            serde_json::json!([
                {"tag": "d", "protocol": "direct"},
                {
                    "tag": "ok-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18502},
                    "transport": transport,
                    "security": {"type": "none"},
                    "settings": {"uuid": ID, "flow": "vision", "encryption": enc}
                }
            ]),
        );
        assert!(crate::parse_native_config_json(&ok_out).is_ok());

        let bad_plain_in = doc(
            serde_json::json!([{
                "tag": "bad-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18502},
                "transport": transport,
                "security": {"type": "none"},
                "settings": {"flow": "vision", "users": []}
            }]),
            serde_json::json!([{"tag": "d", "protocol": "direct"}]),
        );
        assert!(crate::parse_native_config_json(&bad_plain_in).is_err());

        let bad_plain_out = doc(
            serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18503}}]),
            serde_json::json!([
                {"tag": "d", "protocol": "direct"},
                {
                    "tag": "bad-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18502},
                    "transport": transport,
                    "security": {"type": "none"},
                    "settings": {"uuid": ID, "flow": "vision"}
                }
            ]),
        );
        assert!(crate::parse_native_config_json(&bad_plain_out).is_err());
    }

    // Positive: native mKCP accepts encryption/decryption.
    let ok_mkcp_in = doc(
        serde_json::json!([{
            "tag": "mkcp-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18504},
            "transport": {"type": "mkcp"},
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": ID}], "decryption": dec}
        }]),
        serde_json::json!([{"tag": "d", "protocol": "direct"}]),
    );
    assert!(crate::parse_native_config_json(&ok_mkcp_in).is_ok());

    let ok_mkcp_out = doc(
        serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18505}}]),
        serde_json::json!([
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "mkcp-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18504},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ]),
    );
    assert!(crate::parse_native_config_json(&ok_mkcp_out).is_ok());

    // Negative: native HTTPUpgrade fastOpen with encryption rejected.
    let bad_hu_out = doc(
        serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18506}}]),
        serde_json::json!([
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "hu-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18504},
                "transport": {"type": "httpupgrade", "settings": {"path": "/up", "fastOpen": true}},
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ]),
    );
    assert!(crate::parse_native_config_json(&bad_hu_out).is_err());
}
