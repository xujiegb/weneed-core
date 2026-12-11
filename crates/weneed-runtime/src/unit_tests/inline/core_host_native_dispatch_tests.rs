// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};

use crate::{
    AllowAllSocketPolicy, PlatformNetworkCoverage, PlatformNetworkReport,
    RealityClientDeadlinePolicy,
};

use super::*;

const VLESS: &str = r#"{
    "protocol":"vless","tag":"native",
    "server":{"address":"127.0.0.1","port":19080},
    "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
    "transport":{"type":"xhttp","settings":{
        "httpVersion":"h1",
        "host":"example.com","path":"/xhttp/","mode":"packet-up",
        "headers":{"User-Agent":"curl"},
        "placement":{"uplinkData":{"in":"body"}},
        "xmux":{"maxEntries":1,"maxRequests":100000}
    }}
}"#;

struct CountingResolver(Arc<AtomicUsize>);

impl Resolver for CountingResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        panic!("native IPv4/AsIs routing must not execute the supplied resolver")
    }
}

fn config_json(outbounds: &str, route: &str, extra: &str) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"protocol":"socks","tag":"local",
                "listen":{{"address":"127.0.0.1","port":1080}},
                "settings":{{"versions":["5"],"udpRelay":false}}}}],
            "outbound":[{outbounds}],
            "route":{route}{extra}
        }}"#
    )
}

fn config(outbounds: &str, route: &str, extra: &str) -> CoreConfigPlan {
    parse_native_config_json(&config_json(outbounds, route, extra)).unwrap()
}

fn policy() -> VlessXhttpClientEndpointPolicy {
    let second = Duration::from_secs(1);
    let poll = Duration::from_millis(10);
    VlessXhttpClientEndpointPolicy::new(
        RealityClientDeadlinePolicy::new(second, second, second, poll).unwrap(),
        second,
        poll,
        second,
    )
    .unwrap()
}

fn prepare(
    config: &CoreConfigPlan,
    calls: &Arc<AtomicUsize>,
    platform: &PlatformNetwork,
) -> Result<PreparedNativeSocksOutbound<CountingResolver, FirstAddress>, NativeSocksPrepareError>
{
    prepare_native_parts(
        config,
        CountingResolver(Arc::clone(calls)),
        FirstAddress,
        platform.clone(),
        policy(),
        Duration::from_millis(10),
    )
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn pending(address: Ipv4Addr, port: u16) -> PendingSocksConnect {
    PendingSocksConnect::new(
        SocksConnectHost::Ip(IpAddr::V4(address)),
        port,
        b"prefix".to_vec(),
    )
}

#[test]
fn native_preparation_and_rejected_routes_have_no_side_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(VLESS, r#"{"rules":[{"action":{"type":"reject"}}]}"#, "");
    let prepared = prepare_native_parts(
        &configuration,
        CountingResolver(Arc::clone(&calls)),
        FirstAddress,
        platform.clone(),
        policy(),
        Duration::from_millis(10),
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    assert_eq!(
        select_native_route(
            &prepared.routes,
            &pending(Ipv4Addr::LOCALHOST, 443),
            Instant::now() + Duration::from_secs(1),
            &cancellation,
        )
        .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    let invalid = PendingSocksConnect::new(
        SocksConnectHost::Domain(b"target.example".to_vec().into_boxed_slice()),
        443,
        Vec::new(),
    );
    assert!(
        select_native_route(
            &prepared.routes,
            &invalid,
            Instant::now() + Duration::from_secs(1),
            &cancellation
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_preparation_and_ordered_as_is_routes_have_no_side_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(
        VLESS,
        r#"{
            "rules":[
                {"when":{"all":[{"dstIp":["192.0.2.0/24"]},{"dstPort":[443]}]},"action":{"type":"reject"}},
                {"when":{"dstIp":["192.0.2.0/24"]},"action":{"type":"route","outbound":"native"}}
            ],
            "final":"native"
        }"#,
        "",
    );
    let prepared = prepare(&configuration, &calls, &platform).unwrap();
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let blocked_request = pending(Ipv4Addr::new(192, 0, 2, 7), 443);
    assert_eq!(
        select_native_route(&prepared.routes, &blocked_request, deadline, &cancellation)
            .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    assert_eq!(blocked_request.initial_payload(), b"prefix");
    for (host, port, expected) in [
        (Ipv4Addr::new(192, 0, 2, 7), 80, 0),
        (Ipv4Addr::LOCALHOST, 443, 0),
    ] {
        let request = pending(host, port);
        let (_, selected) =
            select_native_route(&prepared.routes, &request, deadline, &cancellation).unwrap();
        assert_eq!(selected, expected);
        assert_eq!(request.initial_payload(), b"prefix");
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_no_route_default_preserves_first_outbound_in_both_orders() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let prepared = prepare(&config(VLESS, r#"{"final":"native"}"#, ""), &calls, &platform).unwrap();
    assert_eq!(prepared.outbound_index, 0);
    let (_, selected) = select_native_route(
        &prepared.routes,
        &pending(Ipv4Addr::LOCALHOST, 443),
        Instant::now() + Duration::from_secs(2),
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(selected, 0);
    let reject_only = prepare(
        &config(VLESS, r#"{"rules":[{"action":{"type":"reject"}}]}"#, ""),
        &calls,
        &platform,
    )
    .unwrap();
    assert_eq!(reject_only.outbound_index, 0);
    assert_eq!(
        select_native_route(
            &reject_only.routes,
            &pending(Ipv4Addr::LOCALHOST, 443),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_reuses_tag_and_route_reference_validation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    assert!(
        parse_native_config_json(&config_json(
            &format!("{VLESS},{VLESS}"),
            r#"{"final":"native"}"#,
            "",
        ))
        .is_err()
    );
    assert!(
        parse_native_config_json(&config_json(
            VLESS,
            r#"{"rules":[{"when":{"dstPort":[443]},"action":{"type":"route","outbound":"absent"}}]}"#,
            "",
        ))
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_rejects_capability_expansion_during_pure_preparation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let vless_two = VLESS.replace("\"native\"", "\"native-two\"");
    for (outbounds, route, extra) in [
        (
            VLESS.replace("127.0.0.1", "server.example"),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            VLESS.replace("127.0.0.1", "::1"),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            VLESS.replace(
                "\"tag\":\"native\"",
                "\"tag\":\"native\",\"dial\":{\"bindAddress4\":\"::1\"}",
            ),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            VLESS.replace(
                "\"tag\":\"native\"",
                "\"tag\":\"native\",\"dial\":{\"bindAddress6\":\"127.0.0.1\"}",
            ),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            VLESS.replace(
                "\"transport\":",
                "\"security\":{\"type\":\"tls\",\"settings\":{\"serverName\":\"example.com\",\"alpn\":[\"http/1.1\"]}},\"transport\":",
            ),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            VLESS.replace("\"mode\":\"packet-up\"", "\"mode\":\"stream-up\""),
            r#"{"final":"native"}"#,
            "",
        ),
        (format!("{VLESS},{vless_two}"), r#"{"final":"native"}"#, ""),
        (
            format!(r#"{VLESS},{{"protocol":"direct","tag":"direct"}}"#),
            r#"{"final":"native"}"#,
            "",
        ),
        (
            r#"{"protocol":"direct","tag":"direct"}"#.to_owned(),
            r#"{"final":"direct"}"#,
            "",
        ),
        (
            VLESS.to_owned(),
            r#"{"final":"native"}"#,
            r#","dns":{"resolvers":[{"tag":"r","type":"udp","server":{"address":"1.1.1.1","port":53}}],"final":"r"}"#,
        ),
    ] {
        let rejected = match parse_native_config_json(&config_json(&outbounds, route, extra)) {
            Err(_) => true,
            Ok(cfg) => prepare(&cfg, &calls, &platform).is_err(),
        };
        assert!(rejected);
    }
    assert!(
        parse_native_config_json(&config_json(
            &VLESS.replace(
                "\"uuid\":\"00112233-4455-6677-8899-aabbccddeeff\"",
                "\"uuid\":\"00112233-4455-6677-8899-aabbccddeeff\",\"flow\":\"vision\"",
            ),
            r#"{"final":"native"}"#,
            "",
        ))
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_rejects_missing_platform_coverage_before_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none(),
    );
    assert!(matches!(
        prepare(&config(VLESS, r#"{"final":"native"}"#, ""), &calls, &platform),
        Err(NativeSocksPrepareError::Endpoint {
            error: VlessXhttpClientEndpointBuildError::PlatformCoverage(_),
            ..
        })
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_dispatch_guard_rejects_non_ipv4_without_resolver_or_prefix_transfer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let prepared = prepare(&config(VLESS, r#"{"final":"native"}"#, ""), &calls, &platform).unwrap();
    for host in [
        SocksConnectHost::Domain(b"target.example".to_vec().into_boxed_slice()),
        SocksConnectHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ] {
        let request = PendingSocksConnect::new(host, 443, b"prefix".to_vec());
        assert!(matches!(
            select_native_route(
                &prepared.routes,
                &request,
                Instant::now() + Duration::from_secs(2),
                &CancellationToken::new()
            ),
            Err(TcpDispatchError::InvalidDestination)
        ));
        assert_eq!(request.initial_payload(), b"prefix");
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}
