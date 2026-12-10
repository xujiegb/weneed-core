// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_config_adapter::{
    BrowserFingerprint, ConfigError, ConfigErrorKind, NativeDnsResolverKind, OutboundProtocolPlan,
    RealityPlan, StreamSecurityPlan, Tls12CipherSuite, TlsKeyExchangeGroup, TlsVersions,
    parse_core_config_json, parse_native_config_json,
};

fn client_fingerprint(
    security: &str,
    value: Option<&str>,
) -> Result<Option<BrowserFingerprint>, ConfigError> {
    let mut settings = json!({"serverName":"edge.example"});
    if security == "reality" {
        settings["publicKey"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    }
    if let Some(value) = value {
        settings["fingerprint"] = json!(value);
    }
    let mut stream = json!({"network":"raw","security":security});
    stream[format!("{security}Settings")] = settings;
    let plan = parse_core_config_json(
        &json!({
            "outbounds":[{
                "tag":"proxy",
                "protocol":"vless",
                "settings":{
                    "address":"127.0.0.1","port":443,
                    "id":"11111111-2222-3333-4444-555555555555","encryption":"none"
                },
                "streamSettings":stream
            }]
        })
        .to_string(),
    )?;
    match plan.outbounds()[0].stream().unwrap().security() {
        StreamSecurityPlan::Tls(tls) => {
            assert_eq!(tls.raw_client().unwrap().fingerprint(), tls.fingerprint());
            Ok(tls.fingerprint())
        }
        StreamSecurityPlan::Reality(RealityPlan::Client(reality)) => Ok(reality.fingerprint()),
        _ => panic!("expected client TLS or REALITY"),
    }
}

#[test]
fn client_fingerprint_names_and_native_defaults_match_in_tls_and_reality() {
    let templates = [
        (
            BrowserFingerprint::Chrome133,
            [
                "chrome",
                "hellochrome",
                "hellochrome_auto",
                "helloChrome_133",
            ],
        ),
        (
            BrowserFingerprint::Firefox148,
            [
                "firefox",
                "hellofirefox",
                "hellofirefox_auto",
                "helloFirefox_148",
            ],
        ),
        (
            BrowserFingerprint::Safari26_3,
            [
                "safari",
                "hellosafari",
                "hellosafari_auto",
                "helloSafari_26_3",
            ],
        ),
        (
            BrowserFingerprint::Golang1_26_8,
            [
                "golang",
                "hellogolang",
                "hellogolang_auto",
                "HelloGolang_1_26_8",
            ],
        ),
        (
            BrowserFingerprint::Randomized,
            [
                "randomized",
                "hellorandomized",
                "hellorandomized_auto",
                "HelloRandomized_Auto",
            ],
        ),
    ];
    for security in ["tls", "reality"] {
        for value in [None, Some(""), Some("rustls"), Some("RuStLs")] {
            assert_eq!(
                client_fingerprint(security, value).unwrap(),
                None,
                "{security}: {value:?}"
            );
        }
        for (expected, aliases) in templates {
            for alias in aliases {
                let mixed = alias
                    .chars()
                    .enumerate()
                    .map(|(index, ch)| {
                        if index % 2 == 0 {
                            ch.to_ascii_uppercase()
                        } else {
                            ch.to_ascii_lowercase()
                        }
                    })
                    .collect::<String>();
                for value in [alias, &mixed] {
                    assert_eq!(
                        client_fingerprint(security, Some(value)).unwrap(),
                        Some(expected),
                        "{security}: {value:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn unknown_fingerprints_report_the_correct_core_configuration_field() {
    for security in ["tls", "reality"] {
        for value in [
            "none",
            "golang1_26_8",
            "helloFhrome_148",
            "helloFirefox_147",
            "HelloGolang_1_26_7",
            "HelloGolang_1_26_9",
            "HelloGolang_1_6_28",
            "golang1.26.8",
            "chrome134",
            " rustls",
            "rustls ",
            " firefox",
            "HelloGolang_1_26_8 ",
            "ios",
            "hellosafari_ios_26_3",
            "random",
            "unknown",
        ] {
            let error = client_fingerprint(security, Some(value)).unwrap_err();
            assert_eq!(
                error.path(),
                format!("$.outbounds[0].streamSettings.{security}Settings.fingerprint"),
                "{security}: {value:?}"
            );
            assert!(matches!(
                error.kind(),
                ConfigErrorKind::UnsupportedField { field } if field == "fingerprint"
            ));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "randomized TLS fingerprint carrier/defaults/overrides matrix")]
fn native_json_supports_randomized_across_carriers_defaults_and_overrides() {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {
                "outbound": {
                    "fingerprint": "randomized"
                }
            }
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10808},
            "settings": {"udpRelay": false}
        }],
        "dns": {
            "resolvers": [
                {"tag": "udp", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}},
                {
                    "tag": "dot-explicit",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {
                        "serverName": "dns.example",
                        "fingerprint": "randomized",
                        "alpn": ["dot"],
                        "trust": {"systemRoots": true}
                    }
                },
                {
                    "tag": "doh-explicit",
                    "type": "https",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "tls": {
                        "serverName": "doh.example",
                        "fingerprint": "randomized",
                        "trust": {"systemRoots": true}
                    }
                },
                {
                    "tag": "dot-no-inherit",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {
                        "serverName": "plain-dns.example",
                        "trust": {"systemRoots": true}
                    }
                }
            ],
            "final": "udp"
        },
        "ruleSets": [
            {
                "tag": "remote-explicit",
                "type": "remote",
                "settings": {
                    "url": "https://127.0.0.1:8443/rules.json",
                    "format": "weneedJson",
                    "tls": {
                        "fingerprint": "randomized",
                        "disablePqKeyExchange": true,
                        "keyExchangeGroups": ["X25519", "P256"],
                        "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                        "trust": {"systemRoots": true}
                    }
                }
            },
            {
                "tag": "remote-no-inherit",
                "type": "remote",
                "settings": {
                    "url": "https://127.0.0.1:8443/other.json",
                    "format": "weneedJson",
                    "tls": {"trust": {"systemRoots": true}}
                }
            }
        ],
        "outbound": [
            {
                "tag": "vless-raw-tls-inherited",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "raw.example",
                        "minVersion": "1.2",
                        "sessionTickets": true,
                        "keyExchangeGroups": ["P256", "X25519"],
                        "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-ws-tls-explicit",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "ws", "settings": {"path": "/ws"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "ws.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-httpupgrade-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "httpupgrade", "settings": {"path": "/up"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "up.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-grpc-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "grpc", "settings": {"serviceName": "Tun"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "grpc.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-xhttp-h2-dl",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h2",
                        "path": "/x",
                        "download": {
                            "security": {
                                "type": "tls",
                                "settings": {
                                    "serverName": "dl.example",
                                    "trust": {"systemRoots": true}
                                }
                            }
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "xhttp.example",
                        "fingerprint": "randomized",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-reality-inherited",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "www.microsoft.com",
                        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "disablePqKeyExchange": true
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "anytls-inherited",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "anytls.example",
                        "ech": {"enabled": false},
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"password": "pw"}
            },
            {
                "tag": "ech-skips-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "ech.example",
                        "ech": {"enabled": true},
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "tuic-skips-default",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tuic.example", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid, "password": "pw"}
            },
            {
                "tag": "hy2-skips-default",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "hy2.example", "trust": {"systemRoots": true}}
                },
                "settings": {"password": "pw"}
            },
            {
                "tag": "vless-quic-skips-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "quic.example", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid}
            }
        ],
        "route": {"final": "vless-raw-tls-inherited"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).expect("valid native config");

    // 1) DNS resolvers keep explicit randomized and ignore general.defaults.outbound.fingerprint
    let dns = plan.dns().unwrap().native().unwrap();
    let NativeDnsResolverKind::Tls { tls: dot, .. } = dns.resolver(1) else {
        panic!("expected DoT")
    };
    assert_eq!(dot.fingerprint(), Some(BrowserFingerprint::Randomized));
    let NativeDnsResolverKind::Https(doh) = dns.resolver(2) else {
        panic!("expected DoH")
    };
    assert_eq!(doh.tls.fingerprint(), Some(BrowserFingerprint::Randomized));
    let NativeDnsResolverKind::Tls {
        tls: dot_plain, ..
    } = dns.resolver(3)
    else {
        panic!("expected DoT")
    };
    assert_eq!(dot_plain.fingerprint(), None);

    // 2) Remote ruleSets keep explicit randomized + overrides and ignore defaults.outbound
    let groups = &plan.rule_sets().unwrap().remote_groups;
    let rs0 = groups[0].tls.as_ref().unwrap();
    assert_eq!(rs0.fingerprint, Some(BrowserFingerprint::Randomized));
    assert!(rs0.disable_pq_key_exchange);
    assert_eq!(
        rs0.key_exchange_groups.as_deref(),
        Some(&[TlsKeyExchangeGroup::X25519, TlsKeyExchangeGroup::P256][..])
    );
    assert_eq!(
        rs0.tls12_cipher_suites.as_deref(),
        Some(&[Tls12CipherSuite::TlsEcdheEcdsaWithAes128GcmSha256][..])
    );
    assert_eq!(groups[1].tls.as_ref().unwrap().fingerprint, None);

    // 3) Outbounds inherit randomized and preserve carrier ALPN / versions / tickets / overrides
    let StreamSecurityPlan::Tls(raw_tls) = plan.outbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    let raw_client = raw_tls.raw_client().unwrap();
    assert_eq!(raw_client.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert_eq!(raw_client.options().versions, TlsVersions::Tls12And13);
    assert!(raw_client.options().session_tickets);
    assert_eq!(
        raw_client.key_exchange_groups(),
        Some(&[TlsKeyExchangeGroup::P256, TlsKeyExchangeGroup::X25519][..])
    );
    assert_eq!(
        raw_client.tls12_cipher_suites(),
        Some(&[Tls12CipherSuite::TlsEcdheRsaWithAes128GcmSha256][..])
    );

    for (idx, expected_alpn) in [
        (1, vec!["http/1.1"]),
        (2, vec!["http/1.1"]),
        (3, vec!["h2", "http/1.1"]),
    ] {
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[idx].stream().unwrap().security() else {
            panic!()
        };
        assert_eq!(tls.fingerprint(), Some(BrowserFingerprint::Randomized));
        let alpn: Vec<&str> = tls
            .raw_client()
            .unwrap()
            .alpn()
            .iter()
            .map(AsRef::as_ref)
            .collect();
        assert_eq!(alpn, expected_alpn);
    }

    let xhttp_stream = plan.outbounds()[4].stream().unwrap();
    let StreamSecurityPlan::Tls(dl_tls) = &xhttp_stream.xhttp_download().unwrap().security else {
        panic!()
    };
    assert_eq!(dl_tls.fingerprint(), Some(BrowserFingerprint::Randomized));

    let StreamSecurityPlan::Reality(RealityPlan::Client(reality)) =
        plan.outbounds()[5].stream().unwrap().security()
    else {
        panic!()
    };
    assert_eq!(reality.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert!(reality.disable_pq_key_exchange());

    let StreamSecurityPlan::Tls(anytls_tls) = plan.outbounds()[6].stream().unwrap().security()
    else {
        panic!()
    };
    assert_eq!(
        anytls_tls.fingerprint(),
        Some(BrowserFingerprint::Randomized)
    );

    // 4): stream TLS + ECH inherits randomized default; QUIC/TUIC/Hy2 still auto-skip defaults.outbound.fingerprint
    let StreamSecurityPlan::Tls(ech_tls) = plan.outbounds()[7].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(
        ech_tls.fingerprint(),
        Some(BrowserFingerprint::Randomized),
        "outbound[7] (TCP TLS + ECH) must inherit randomized default under C 226"
    );
    let StreamSecurityPlan::Tls(quic_tls) = plan.outbounds()[10].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(quic_tls.fingerprint(), None, "outbound[10] (QUIC) must skip default");
    let OutboundProtocolPlan::Tuic(tuic) = plan.outbounds()[8].protocol() else {
        panic!("expected tuic")
    };
    assert_eq!(tuic.tls().fingerprint, None, "tuic must skip default");
    let OutboundProtocolPlan::Hysteria2(hy2) = plan.outbounds()[9].protocol() else {
        panic!("expected hysteria2")
    };
    assert_eq!(hy2.tls().fingerprint, None, "hy2 must skip default");
}

#[test]
#[allow(clippy::too_many_lines, reason = "randomized TLS fingerprint rejection and warning matrix")]
fn native_json_rejects_randomized_compat_aliases_and_quic_ech_conflicts_and_warns() {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let inbound = json!([{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"udpRelay": false}}]);
    for alias in ["hellorandomized", "hellorandomized_auto", "random"] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "a.test", "fingerprint": alias, "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&bad.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{alias}: {err}");
    }

    // QUIC / TUIC / Hy2 / DoQ explicit randomized must fail-closed
    for bad in [
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"quic"},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"uuid":uuid}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"tuic","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"uuid":uuid,"password":"pw"}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"hysteria2","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"password":"pw"}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"dns":{"resolvers":[{"tag":"q","type":"quic","server":{"address":"127.0.0.1","port":853},"tls":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}}],"final":"q"},"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}}),
    ] {
        let err = parse_native_config_json(&bad.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{err}");
    }

    #[cfg(feature = "transport-xhttp-h3")]
    {
        let bad_h3 = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "xhttp", "settings": {"httpVersion": "h3", "path": "/x"}},
                "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "randomized", "trust": {"systemRoots": true}}},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&bad_h3.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{err}");
    }

    // : explicit randomized + ECH is accepted, whereas explicit safari + ECH stays fail-closed
    let ok_ech = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "dns": {"resolvers": [{"tag": "u", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}], "final": "u"},
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "randomized", "ech": {"enabled": true}, "trust": {"systemRoots": true}}},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    let ok_ech_plan = parse_native_config_json(&ok_ech.to_string()).expect("randomized + ECH allowed under C 226");
    let StreamSecurityPlan::Tls(ok_ech_tls) = ok_ech_plan.outbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(ok_ech_tls.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert!(ok_ech_tls.raw_client().unwrap().ech().is_some());

    let bad_safari_ech = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "dns": {"resolvers": [{"tag": "u", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}], "final": "u"},
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "safari", "ech": {"enabled": true}, "trust": {"systemRoots": true}}},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    assert!(parse_native_config_json(&bad_safari_ech.to_string()).is_err());

    // Invalid override combinations and non-modern suites/groups rejected
    for (field_hint, bad_override) in [
        ("disablePqKeyExchange", json!({"serverName":"a.test","fingerprint":"randomized","disablePqKeyExchange":true,"keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","maxVersion":"1.2","keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","minVersion":"1.2","keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","keyExchangeGroups":[],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","keyExchangeGroups":["SecP384r1MLKEM1024"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_RSA_WITH_RC4_128_SHA"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_RSA_WITH_AES_128_GCM_SHA256"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"],"trust":{"systemRoots":true}})),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": bad_override},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&doc.to_string()).unwrap_err();
        assert!(err.path().contains(field_hint), "{field_hint}: {err}");
    }

    // Inherited general.defaults.outbound.fingerprint="randomized" must also reject legacy/CBC/SecP384r1MLKEM1024
    for (field_hint, bad_inherited) in [
        ("cipherSuites", json!({"serverName":"a.test","cipherSuites":["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","keyExchangeGroups":["SecP384r1MLKEM1024"],"trust":{"systemRoots":true}})),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "defaults": {"outbound": {"fingerprint": "randomized"}}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": bad_inherited},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&doc.to_string()).unwrap_err();
        assert!(err.path().contains(field_hint), "{field_hint}: {err}");
    }

    // Frozen chrome + keyExchangeGroups emits warning; minVersion="1.3" + cipherSuites emits warning
    let warned = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "a.test",
                    "fingerprint": "randomized",
                    "minVersion": "1.3",
                    "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                    "trust": {"systemRoots": true}
                }
            },
            "settings": {"uuid": uuid}
        }, {
            "tag": "frozen",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "b.test",
                    "fingerprint": "chrome",
                    "minVersion": "1.3",
                    "sessionTickets": false,
                    "keyExchangeGroups": ["X25519"],
                    "trust": {"systemRoots": true}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    let warned_plan = parse_native_config_json(&warned.to_string()).unwrap();
    assert!(
        warned_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains(".cipherSuites:"))
    );
    assert!(
        warned_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains(".fingerprint:"))
    );
}
