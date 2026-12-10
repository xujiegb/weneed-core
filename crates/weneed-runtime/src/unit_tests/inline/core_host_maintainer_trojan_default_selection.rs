// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
struct NoDns;
impl weneed_routing_core::Resolver for NoDns {
    fn lookup(
        &self,
        _: &weneed_routing_core::DomainName,
        _: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        Ok(Vec::new())
    }
}
#[test]
fn maintainer_trojan_config_selects_its_supported_executor() {
    let json = r#"{
        "inbounds":[{"tag":"local","protocol":"socks","listen":"127.0.0.1","port":1080,"settings":{"udp":false}}],
        "outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":"127.0.0.1","port":443,"password":"review-test-only"},
          "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.test"}}}]
    }"#;
    let config = weneed_config_adapter::parse_core_config_json(json).unwrap();
    let poll = std::time::Duration::from_millis(10);
    let handshake =
        crate::SocksHandshakePolicy::new(std::time::Duration::from_secs(10), poll).unwrap();
    let session =
        crate::SocksSessionPolicy::new(handshake, std::time::Duration::from_secs(30), poll)
            .unwrap();
    let listener = crate::SocksListenerPolicy::new(
        64,
        64,
        poll,
        std::time::Duration::from_secs(8),
        session,
    )
    .unwrap();
    let policy =
        CoreHostPolicy::new(1, listener, poll, poll, std::time::Duration::from_secs(15))
            .unwrap();
    let selected = select_ws_execution(&config, CoreSocksExecutionMode::Sync, policy).unwrap();
    println!("MAINTAINER Trojan default configuration selects {selected:?}");
    let prepared = CoreInstanceBuilder::new(
        config,
        NoDns,
        weneed_routing_core::FirstAddress,
        crate::PlatformNetwork::default(),
        policy,
    )
    .prepare();
    match &prepared {
        Ok(plan) => println!(
            "MAINTAINER default Core prepare=Ok, mode={:?}",
            plan.status().socks_execution_mode()
        ),
        Err(error) => println!("MAINTAINER default Core prepare=Err({error:?})"),
    }

    let explicit = CoreInstanceBuilder::new(
        weneed_config_adapter::parse_core_config_json(json).unwrap(),
        NoDns,
        weneed_routing_core::FirstAddress,
        crate::PlatformNetwork::default(),
        policy,
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare();
    println!(
        "MAINTAINER explicit native Core prepare successful={}",
        explicit.is_ok()
    );
    if cfg!(feature = "experimental-vless-raw-async") {
        assert!(prepared.is_ok(), "default Trojan prepare must succeed");
        assert!(
            explicit.is_ok(),
            "explicit native Trojan prepare must succeed"
        );
    } else {
        assert!(matches!(
            prepared,
            Err(CorePrepareError::NativeRawSocksFeatureUnavailable)
        ));
        assert!(matches!(
            explicit,
            Err(CorePrepareError::NativeRawSocksFeatureUnavailable)
        ));
    }
    assert_eq!(
        selected,
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        "A normal Trojan config must select the only executor that implements its outbound"
    );
    let config = weneed_config_adapter::parse_core_config_json(json).unwrap();
    for incompatible in [
        CoreSocksExecutionMode::NativeH1Experimental,
        CoreSocksExecutionMode::NativeH2Experimental,
        CoreSocksExecutionMode::NativeVlessRawServerExperimental,
    ] {
        assert!(matches!(
            select_ws_execution(&config, incompatible, policy),
            Err(CorePrepareError::TrojanExecutionModeConflict)
        ));
    }
}
