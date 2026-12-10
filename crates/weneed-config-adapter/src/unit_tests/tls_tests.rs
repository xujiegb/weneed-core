// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[cfg(windows)]
#[test]
fn raw_tls_material_paths_reject_explicit_remote_and_device_namespaces() {
    // Pure string parsing; none of these paths is queried or opened.
    for value in [
        r"\\raw-tls-test.invalid\share\ca.pem",
        "//raw-tls-test.invalid/share/ca.pem",
        r"\\?\UNC\raw-tls-test.invalid\share\ca.pem",
        r"\\.\pipe\raw-tls-test",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\ca.pem",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\ca.pem",
        r"C:ca.pem",
    ] {
        assert!(!supported_material_path(value));
        assert!(absolute_file(value.to_owned(), "$.certificateFile".to_owned()).is_err());
    }
    for value in [
        r"C:\raw-tls-test\ca.pem",
        "C:/raw-tls-test/ca.pem",
        r"\\?\C:\raw-tls-test\ca.pem",
    ] {
        assert!(supported_material_path(value));
    }
}

#[cfg(not(windows))]
#[test]
fn raw_tls_material_paths_preserve_unix_absolute_paths() {
    assert!(supported_material_path("/tmp/raw-tls-test/ca.pem"));
    assert!(!supported_material_path("relative/ca.pem"));
    assert!(!supported_material_path("/tmp/ca\0.pem"));
}

fn raw_client(value: Value) -> Result<TlsPlan, ConfigError> {
    parse_raw_tls_value(value, "$.tlsSettings".to_owned(), false)
}

#[test]
fn xhttp_inbound_accepts_h3_only_as_an_explicit_single_alpn() {
    let file = if cfg!(windows) { "C:/test/leaf.pem" } else { "/test/leaf.pem" };
    let parse = |alpn: &[&str]| {
        parse_xhttp_inbound_tls_value(
            serde_json::json!({
                "alpn": alpn,
                "certificates": [{"certificateFile": file, "keyFile": file}],
            }),
            "$.tlsSettings".to_owned(),
        )
    };
    assert!(matches!(parse(&[]).unwrap().alpn(), []));
    assert!(parse(&["h2", "http/1.1"]).is_ok());
    assert_eq!(parse(&["h3"]).is_ok(), cfg!(feature = "transport-xhttp-h3"));
    assert!(parse(&["h3", "h2"]).is_err());
    assert!(parse(&["h3", "h3"]).is_err());
}

#[test]
fn raw_tls_defaults_empty_alpn_and_requires_explicit_identity() {
    let plan = raw_client(serde_json::json!({"serverName":"edge.example"})).unwrap();
    assert!(matches!(plan.alpn(), []));
    assert!(matches!(plan.alpn_capabilities(), []));
    assert!(plan.raw_server().is_none());
    assert_eq!(plan.raw_client().unwrap().server_name(), "edge.example");
    assert!(plan.raw_client().unwrap().root_certificates().is_none());
    assert_eq!(
        raw_client(serde_json::json!({})).unwrap_err().path(),
        "$.tlsSettings.serverName"
    );
}

#[test]
fn raw_tls_alpn_is_bounded_without_http_capabilities() {
    let plan =
        raw_client(serde_json::json!({"serverName":"edge.example","alpn":["vless","h3"]}))
            .unwrap();
    assert_eq!(plan.alpn().len(), 2);
    assert!(matches!(plan.alpn_capabilities(), []));
    assert!(!plan.has_h3_capability());
    for alpn in [
        serde_json::json!([""]),
        serde_json::json!(["a", "a"]),
        serde_json::json!(["x".repeat(256)]),
        serde_json::json!((0..17).map(|i| i.to_string()).collect::<Vec<_>>()),
    ] {
        assert!(
            raw_client(serde_json::json!({"serverName":"edge.example","alpn":alpn})).is_err()
        );
    }
}

#[test]
fn raw_tls_rejects_wrong_role_versions_bypass_and_unknown_fields() {
    for extra in [
        serde_json::json!({"certificates":[]}),
        serde_json::json!({"minVersion":"1.2"}),
        serde_json::json!({"allowInsecure":true}),
        serde_json::json!({"enableSessionResumption":true}),
        serde_json::json!({"fingerprint":"unknown"}),
        serde_json::json!({"unknown":false}),
    ] {
        let mut value = serde_json::json!({"serverName":"edge.example"});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(raw_client(value).is_err());
    }
    assert!(
        raw_client(
            serde_json::json!({"serverName":"127.0.0.1","minVersion":"1.3","maxVersion":"1.3"})
        )
        .is_ok()
    );
}

#[test]
fn raw_tls_static_paths_and_trust_have_explicit_role_and_limits() {
    let path = std::env::temp_dir()
        .join("raw-tls-test.pem")
        .to_string_lossy()
        .into_owned();
    let client =
        raw_client(serde_json::json!({"serverName":"edge.example","rootCertificates":[path]}))
            .unwrap();
    assert_eq!(
        client
            .raw_client()
            .unwrap()
            .root_certificates()
            .unwrap()
            .len(),
        1
    );
    for roots in [
        serde_json::json!([]),
        serde_json::json!(["relative.pem"]),
        serde_json::json!(vec![path.clone(); 9]),
        Value::Null,
    ] {
        assert!(
            raw_client(
                serde_json::json!({"serverName":"edge.example","rootCertificates":roots})
            )
            .is_err()
        );
    }
    let value = serde_json::json!({"certificates":[{"certificateFile":path,"keyFile":path}]});
    let server = parse_raw_tls_value(value.clone(), "$".into(), true).unwrap();
    assert!(server.raw_client().is_none());
    assert_eq!(server.raw_server().unwrap().certificate_file(), path);
    assert!(matches!(server.raw_server().unwrap().alpn(), []));
    let mut wrong = value;
    wrong
        .as_object_mut()
        .unwrap()
        .insert("serverName".to_owned(), serde_json::json!("edge.example"));
    assert!(parse_raw_tls_value(wrong, "$".into(), true).is_err());
}

#[test]
fn defaults_to_dual_http_alpn_without_a_fingerprint() {
    let plan = parse_tls_json(r#"{"serverName":"edge.example"}"#).unwrap();
    assert_eq!(plan.server_name(), Some("edge.example"));
    assert_eq!(
        plan.alpn().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        [H2_ALPN, HTTP1_ALPN]
    );
}

#[test]
fn preserves_explicit_http1_selection_order() {
    let plan = parse_tls_json(r#"{"alpn":["http/1.1","h2"]}"#).unwrap();
    assert_eq!(
        plan.alpn().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        [HTTP1_ALPN, H2_ALPN]
    );
}

#[test]
fn rejects_verification_bypass_unknown_fingerprint_and_invalid_alpn() {
    let insecure = parse_tls_json(r#"{"allowInsecure":true}"#).unwrap_err();
    assert_eq!(insecure.path(), "$.allowInsecure");
    assert!(matches!(
        insecure.kind(),
        ConfigErrorKind::InvalidValue { .. }
    ));

    let fingerprint = parse_tls_json(r#"{"fingerprint":"unknown"}"#).unwrap_err();
    assert_eq!(fingerprint.path(), "$.fingerprint");
    assert!(matches!(
        fingerprint.kind(),
        ConfigErrorKind::UnsupportedField { .. }
    ));

    #[cfg(not(feature = "experimental-h3"))]
    {
        let invalid = parse_tls_json(r#"{"alpn":["h3"]}"#).unwrap_err();
        assert_eq!(invalid.path(), "$.alpn[0]");
        assert!(matches!(
            invalid.kind(),
            ConfigErrorKind::InvalidValue { .. }
        ));
    }
    #[cfg(feature = "experimental-h3")]
    {
        let accepted = parse_tls_json(r#"{"alpn":["h3"]}"#).unwrap();
        assert!(accepted.has_h3_capability());
    }
}

#[test]
fn browser_profiles_are_retained_in_tls_plans_and_transport_alpn_is_explicit() {
    for (alias, expected) in [
        ("chrome", BrowserFingerprint::Chrome133),
        ("firefox", BrowserFingerprint::Firefox148),
        ("safari", BrowserFingerprint::Safari26_3),
        ("HelloGolang_1_26_8", BrowserFingerprint::Golang1_26_8),
    ] {
        let xhttp = parse_tls_json(
            &serde_json::json!({"fingerprint":alias,"alpn":[HTTP1_ALPN]}).to_string(),
        )
        .unwrap();
        assert_eq!(xhttp.fingerprint(), Some(expected));
        let raw =
            raw_client(serde_json::json!({"serverName":"edge.example","fingerprint":alias}))
                .unwrap();
        assert_eq!(raw.fingerprint(), Some(expected));
        assert_eq!(raw.raw_client().unwrap().fingerprint(), Some(expected));
        assert!(matches!(raw.raw_client().unwrap().alpn(), []));
        assert!(!raw.raw_client().unwrap().fingerprint_http1_only());
        let raw_http1 = raw_client(serde_json::json!({"serverName":"edge.example","fingerprint":alias,"alpn":[HTTP1_ALPN]})).unwrap();
        assert!(raw_http1.raw_client().unwrap().fingerprint_http1_only());
        let ws = parse_ws_tls_value(
            serde_json::json!({"serverName":"edge.example","fingerprint":alias}),
            "$.tlsSettings".into(),
            false,
        )
        .unwrap();
        assert!(ws.raw_client().unwrap().fingerprint_http1_only());
        assert_eq!(ws.raw_client().unwrap().alpn()[0].as_ref(), HTTP1_ALPN);
        let grpc = parse_grpc_tls_value(
            serde_json::json!({"serverName":"edge.example","fingerprint":alias}),
            "$.tlsSettings".into(),
            false,
        )
        .unwrap();
        assert!(!grpc.raw_client().unwrap().fingerprint_http1_only());
        assert_eq!(grpc.raw_client().unwrap().alpn()[0].as_ref(), H2_ALPN);
    }
    assert_eq!(
        parse_tls_json(r#"{"fingerprint":""}"#)
            .unwrap()
            .fingerprint(),
        None
    );
    assert_ne!(
        parse_tls_json(r#"{"fingerprint":"firefox"}"#).unwrap(),
        parse_tls_json(r#"{"fingerprint":"safari"}"#).unwrap()
    );
}

#[cfg(feature = "experimental-h3")]
#[test]
fn h3_keeps_native_quic_tls_and_never_discards_a_browser_profile() {
    for alias in ["chrome", "firefox", "safari", "HelloGolang_1_26_8"] {
        let error = parse_tls_json(
            &serde_json::json!({"serverName":"edge.example","alpn":["h3"],"fingerprint":alias})
                .to_string(),
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.fingerprint");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }
    let omitted = parse_tls_json(r#"{"serverName":"edge.example","alpn":["h3"]}"#).unwrap();
    for fingerprint in ["", "RuStLs"] {
        let explicit = parse_tls_json(
            &serde_json::json!({
                "serverName":"edge.example",
                "alpn":["h3"],
                "fingerprint": fingerprint
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(explicit, omitted);
        assert!(explicit.into_h3_outbound().is_ok());
    }
}

#[test]
fn rejects_duplicate_alpn_and_embedded_trust_material() {
    let duplicate = parse_tls_json(r#"{"alpn":["h2","h2"]}"#).unwrap_err();
    assert_eq!(duplicate.path(), "$.alpn[1]");

    let certificate = parse_tls_json(r#"{"certificates":[{}]}"#).unwrap_err();
    assert_eq!(certificate.path(), "$.certificates");
    assert!(matches!(
        certificate.kind(),
        ConfigErrorKind::UnsupportedField { .. }
    ));
}

#[test]
fn capability_matrix_mirrors_alpn_positions() {
    let plan = parse_tls_json(r#"{"serverName":"edge.example"}"#).unwrap();
    assert_eq!(
        plan.alpn_capabilities(),
        [AlpnCapability::H2, AlpnCapability::Http1]
    );
    assert!(!plan.has_h3_capability());

    let reversed = parse_tls_json(r#"{"alpn":["http/1.1","h2"]}"#).unwrap();
    assert_eq!(
        reversed.alpn_capabilities(),
        [AlpnCapability::Http1, AlpnCapability::H2]
    );
}

#[cfg(not(feature = "experimental-h3"))]
#[test]
fn h3_alpn_stays_the_same_typed_rejection_without_the_feature() {
    let solo = parse_tls_json(r#"{"alpn":["h3"]}"#).unwrap_err();
    assert_eq!(solo.path(), "$.alpn[0]");
    assert!(matches!(solo.kind(), ConfigErrorKind::InvalidValue { .. }));

    let mixed = parse_tls_json(r#"{"alpn":["h2","h3"]}"#).unwrap_err();
    assert_eq!(mixed.path(), "$.alpn[1]");
    assert!(matches!(mixed.kind(), ConfigErrorKind::InvalidValue { .. }));
}

#[cfg(feature = "experimental-h3")]
#[test]
fn h3_alpn_parses_and_flows_to_the_h3_outbound_skeleton() {
    let plan = parse_tls_json(r#"{"serverName":"edge.example","alpn":["h3"]}"#).unwrap();
    assert_eq!(plan.alpn_capabilities(), [AlpnCapability::H3Experimental]);
    assert!(plan.has_h3_capability());
    let skeleton = plan.into_h3_outbound().unwrap();
    assert_eq!(skeleton.server_name(), "edge.example");
    assert_eq!(skeleton.alpn(), "h3");
    assert!(!skeleton.early_data());

    let mixed = parse_tls_json(r#"{"serverName":"edge.example","alpn":["h2","h3"]}"#).unwrap();
    assert_eq!(
        mixed.alpn_capabilities(),
        [AlpnCapability::H2, AlpnCapability::H3Experimental]
    );
    assert!(mixed.has_h3_capability());
    assert!(mixed.into_h3_outbound().is_ok());
}

#[cfg(feature = "experimental-h3")]
#[test]
fn h3_outbound_keeps_typed_rejections() {
    let without_h3 = parse_tls_json(r#"{"serverName":"edge.example","alpn":["h2"]}"#)
        .unwrap()
        .into_h3_outbound()
        .unwrap_err();
    assert_eq!(without_h3.path(), "$.alpn");
    assert!(matches!(
        without_h3.kind(),
        ConfigErrorKind::InvalidValue { .. }
    ));

    let missing_name = parse_tls_json(r#"{"alpn":["h3"]}"#)
        .unwrap()
        .into_h3_outbound()
        .unwrap_err();
    assert_eq!(missing_name.path(), "$.serverName");
    assert!(matches!(
        missing_name.kind(),
        ConfigErrorKind::MissingField { .. }
    ));
}
