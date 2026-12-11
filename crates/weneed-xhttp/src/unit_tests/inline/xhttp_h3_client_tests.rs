// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use weneed_config_adapter::{CoreConfigPlan, StreamSecurityPlan, parse_native_config_json};

use super::*;
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, VlessXhttpH1ClientEndpointPlan,
    VlessXhttpH1ClientEndpointPolicy,
};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[test]
fn pool_close_group_caps_workers_and_visits_all_owners() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let pools: Vec<_> = (0..100).map(|_| AtomicUsize::new(0)).collect();
    let worker_ids = std::sync::Mutex::new(std::collections::HashSet::new());
    let active = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let (closed, failed) = close_pool_group(&pools, usize::MAX, |calls| {
        let running = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(running, Ordering::SeqCst);
        worker_ids
            .lock()
            .unwrap()
            .insert(std::thread::current().id());
        assert_eq!(calls.fetch_add(1, Ordering::SeqCst), 0);
        active.fetch_sub(1, Ordering::SeqCst);
        true
    });
    assert_eq!((closed, failed), (100, 0));
    assert_eq!(worker_ids.lock().unwrap().len(), MAX_POOL_CLOSE_WORKERS);
    assert!(peak.load(Ordering::SeqCst) <= MAX_POOL_CLOSE_WORKERS);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(pools.iter().all(|calls| calls.load(Ordering::SeqCst) == 1));
}

#[test]
fn pool_close_group_keeps_errors_and_panics_failed_after_owned_cleanup() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let pools: Vec<_> = (0..5)
        .map(|index| (index, AtomicUsize::new(0), AtomicBool::new(true)))
        .collect();
    let (closed, failed) = close_pool_group(&pools, 3, |(index, calls, owned)| {
        let attempt = calls.fetch_add(1, Ordering::SeqCst);
        assert!(
            !(*index == 1 && attempt == 0),
            "injected worker panic before ownership transfer"
        );
        let was_owned = owned.swap(false, Ordering::SeqCst);
        !(*index == 0 && was_owned)
    });
    assert_eq!((closed, failed), (3, 2));
    assert!(
        pools
            .iter()
            .all(|(_, _, owned)| !owned.load(Ordering::SeqCst))
    );
    assert_eq!(pools[0].1.load(Ordering::SeqCst), 2);
    assert_eq!(pools[1].1.load(Ordering::SeqCst), 2);
}

#[test]
fn pool_close_group_recovers_unassigned_owners_without_reporting_success() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let pools: Vec<_> = (0..5).map(|_| AtomicBool::new(true)).collect();
    let (closed, failed) = close_pool_group(&pools, 0, |owned| {
        assert!(owned.swap(false, Ordering::SeqCst));
        true
    });
    assert_eq!((closed, failed), (0, 5));
    assert!(pools.iter().all(|owned| !owned.load(Ordering::SeqCst)));
}

#[test]
fn pool_registry_counts_an_already_taken_pool_as_closed() {
    let registry = H3PoolRegistry::new();
    let pool = H3SharedPoolInner::new(H3PacketParentPool::new(
        "127.0.0.1:9".parse().unwrap(),
        "unused.test",
        weneed_h3_transport::tls::client_config(rustls::RootCertStore::empty()).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        CancellationToken::new(),
    ));
    registry.register(&pool);
    pool.take().unwrap().shutdown().unwrap();
    assert_eq!(
        registry.close(),
        H3PoolRegistryCloseReport {
            observed: 1,
            closed: 1,
            failed: 0
        }
    );
}

fn h3_core(host: &str) -> Result<CoreConfigPlan, weneed_config_adapter::ConfigError> {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h3",
        "mode": "packet-up",
        "path": "/api"
    });
    if !host.is_empty() {
        xhttp["host"] = serde_json::json!(host);
    }
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10804},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "h3-proxy",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 8443},
                "settings": {"uuid": ID},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tls.example", "alpn": ["h3"]}
                },
                "transport": {"type": "xhttp", "settings": xhttp}
            }],
            "route": {"final": "h3-proxy"}
        })
        .to_string(),
    )
}

fn skeleton() -> H3OutboundSkeleton {
    let core = h3_core("").unwrap();
    let StreamSecurityPlan::Tls(tls) = core.outbounds()[0].stream().unwrap().security() else {
        panic!("expected TLS security");
    };
    tls.clone().into_h3_outbound().unwrap()
}

fn plan_from_outbound(host: &str) -> H3ClientEndpointPlan {
    let core = h3_core(host).unwrap();
    let outbound = &core.outbounds()[0];
    let weneed_config_adapter::OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        panic!("fixture must be vless");
    };
    let stream = outbound.stream().unwrap();
    H3ClientEndpointPlan::from_h3_outbound(&skeleton(), stream.xhttp().unwrap(), vless).unwrap()
}

fn platform() -> PlatformNetwork {
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::RealityTcp);
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

#[test]
fn h3_endpoint_keeps_https_uri_scheme() {
    let plan = plan_from_outbound("front.example");
    assert_eq!(plan.endpoint().scheme(), PacketHttpScheme::H3);
    assert_eq!(plan.endpoint().scheme().as_str(), "https");
    assert_eq!(plan.endpoint().authority(), "front.example");
    assert_eq!(plan.authority(), "front.example");
    assert_eq!(plan.server_name(), "tls.example");
}

#[test]
fn h3_authority_falls_back_to_server_name() {
    let plan = plan_from_outbound("");
    assert_eq!(plan.authority(), "tls.example");
    assert_eq!(plan.endpoint().authority(), "tls.example");
}

#[test]
fn h3_endpoint_rejects_invalid_authority() {
    assert!(h3_core("bad/host").is_err());
}

#[test]
fn h1_and_reality_h2_dispatch_reject_h3_alpn_config() {
    // 开态下同一 h3 配置不得被 H1/H2 组合层静默吞并：H1 要求 http/1.1
    // ALPN，Reality H2 要求 reality security，均为既有 typed 拒绝。
    let core = h3_core("front.example").unwrap();
    let outbound = &core.outbounds()[0];
    let h1 = VlessXhttpH1ClientEndpointPlan::from_outbound(
        outbound,
        platform(),
        VlessXhttpH1ClientEndpointPolicy::new(
            crate::H1PacketPoolPolicy::default(),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(20),
        )
        .unwrap(),
    );
    assert!(matches!(
        h1,
        Err(VlessXhttpClientEndpointBuildError::UnsupportedFeature { .. })
    ));
    let h2 = VlessXhttpClientEndpointPlan::from_outbound(
        outbound,
        platform(),
        VlessXhttpClientEndpointPolicy::new(
            crate::RealityClientDeadlinePolicy::new(
                std::time::Duration::from_secs(10),
                std::time::Duration::from_secs(3),
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(20),
            )
            .unwrap(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(20),
            std::time::Duration::from_secs(2),
        )
        .unwrap(),
    );
    assert!(matches!(
        h2,
        Err(VlessXhttpClientEndpointBuildError::UnsupportedFeature { .. })
    ));
}

#[cfg(feature = "transport-xhttp-h3")]
#[test]
fn native_h3_transport_config_fallback_writes_effective_quic_windows() {
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-xhttp",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10805},
                "settings": {"users": [{"uuid": ID}]},
                "transport": {"type": "xhttp", "settings": {"mode": "packet-up", "path": "/api"}}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let xhttp = core.inbounds()[0].stream().unwrap().xhttp().unwrap();
    assert!(xhttp.native_quic().is_none());

    let limits = weneed_config_adapter::GeneralQuicLimits {
        max_memory_bytes: 64 * 1024 * 1024,
        receive_window_bytes: 1_024_000,
        send_window_bytes: 768_000,
        stream_receive_window_bytes: 512_000,
    };
    let (transport, cost) = native_h3_transport_config(
        xhttp,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        limits,
    );
    assert_eq!(
        cost,
        crate::quic_shared::QuicMemoryBudget::connection_cost(1_024_000, 768_000)
    );
    let debug = format!("{transport:?}");
    assert!(
        debug.contains("stream_receive_window: 512000"),
        "expected capped stream_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("max_stream_receive_window: Some(512000)"),
        "expected capped max_stream_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("receive_window: 1024000"),
        "expected capped receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("max_receive_window: Some(1024000)"),
        "expected capped max_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("send_window: 768000"),
        "expected capped send_window in TransportConfig debug: {debug}"
    );

    // Without global caps, fallback H3 client uses unified 8 MiB / 20 MiB defaults.
    let (default_transport, default_cost) = native_h3_transport_config(
        xhttp,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        weneed_config_adapter::GeneralQuicLimits::default(),
    );
    assert_eq!(
        default_cost,
        crate::quic_shared::QuicMemoryBudget::connection_cost(20_971_520, 10_000_000)
    );
    let default_debug = format!("{default_transport:?}");
    assert!(default_debug.contains("stream_receive_window: 8388608"), "{default_debug}");
    assert!(
        default_debug.contains("max_stream_receive_window: Some(8388608)"),
        "{default_debug}"
    );
    assert!(default_debug.contains("receive_window: 20971520"), "{default_debug}");
    assert!(
        default_debug.contains("max_receive_window: Some(20971520)"),
        "{default_debug}"
    );
}
