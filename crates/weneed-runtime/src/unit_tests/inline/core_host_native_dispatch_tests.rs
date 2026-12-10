// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use weneed_config_adapter::parse_core_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};

use crate::{
    AllowAllSocketPolicy, PlatformNetworkCoverage, PlatformNetworkReport,
    RealityClientDeadlinePolicy,
};

use super::*;

const VLESS: &str = r#"{
    "protocol":"vless","tag":"native",
    "settings":{"address":"127.0.0.1","port":19080,
        "id":"00112233-4455-6677-8899-aabbccddeeff","encryption":"none"},
    "streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{
        "host":"example.com","path":"/xhttp/","mode":"packet-up",
        "headers":{"User-Agent":"curl"},"uplinkDataPlacement":"body",
        "xmux":{"maxConnections":1,"hMaxRequestTimes":100000}
    }}
}"#;
const BLACKHOLE: &str = r#"{"protocol":"blackhole","tag":"blocked"}"#;

struct CountingResolver(Arc<AtomicUsize>);

impl Resolver for CountingResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        panic!("native IPv4/AsIs routing must not execute the supplied resolver")
    }
}

fn config(outbounds: &str, extra: &str) -> CoreConfigPlan {
    parse_core_config_json(&format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"local",
            "listen":"127.0.0.1","port":1080,"settings":{{}}}}],
            "outbounds":[{outbounds}]{extra}}}"#
    ))
    .unwrap()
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
        None,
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
fn native_ack_observation_preparation_and_rejected_routes_do_not_register_sessions() {
    let run = H1AckQualification::new(1, 1, 1).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(&format!("{BLACKHOLE},{VLESS}"), "");
    let prepared = prepare_native_parts(
        &configuration,
        CountingResolver(Arc::clone(&calls)),
        FirstAddress,
        platform.clone(),
        policy(),
        Duration::from_millis(10),
        Some(run.clone()),
    )
    .unwrap();
    assert!(prepared.qualification.is_some());
    assert!(run.session_handles().is_empty());
    let cancellation = CancellationToken::new();
    let (_, selected) = select_native_route(
        &prepared.routes,
        &pending(Ipv4Addr::LOCALHOST, 443),
        Instant::now() + Duration::from_secs(1),
        &cancellation,
    )
    .unwrap();
    assert_ne!(selected, prepared.outbound_index);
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
    assert!(run.session_handles().is_empty());
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_preparation_and_ordered_as_is_routes_have_no_side_effects() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let configuration = config(
        &format!("{VLESS},{BLACKHOLE}"),
        r#", "routing":{"domainStrategy":"AsIs","rules":[
            {"type":"field","ip":["192.0.2.0/24"],"port":"443","outboundTag":"blocked"},
            {"type":"field","ip":["192.0.2.0/24"],"outboundTag":"native"}
        ]}"#,
    );
    let prepared = prepare(&configuration, &calls, &platform).unwrap();
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    for (host, port, expected) in [
        (Ipv4Addr::new(192, 0, 2, 7), 443, 1),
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
    for (outbounds, native_index) in [
        (format!("{VLESS},{BLACKHOLE}"), 0),
        (format!("{BLACKHOLE},{VLESS}"), 1),
    ] {
        let prepared = prepare(&config(&outbounds, ""), &calls, &platform).unwrap();
        assert_eq!(prepared.outbound_index, native_index);
        let (_, selected) = select_native_route(
            &prepared.routes,
            &pending(Ipv4Addr::LOCALHOST, 443),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(selected, 0);
    }
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_reuses_tag_and_route_reference_validation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let duplicate = BLACKHOLE.replace("blocked", "native");
    assert!(matches!(
        prepare(
            &config(&format!("{VLESS},{duplicate}"), ""),
            &calls,
            &platform
        ),
        Err(NativeSocksPrepareError::Dispatcher(
            TcpDispatcherBuildError::DuplicateOutboundTag {
                first_index: 0,
                duplicate_index: 1
            }
        ))
    ));
    assert!(matches!(
        prepare(
            &config(
                VLESS,
                r#", "routing":{"rules":[
            {"type":"field","port":"443","outboundTag":"absent"}
        ]}"#
            ),
            &calls,
            &platform
        ),
        Err(NativeSocksPrepareError::Dispatcher(
            TcpDispatcherBuildError::UnknownRouteOutbound { rule_index: 0 }
        ))
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[test]
fn native_rejects_capability_expansion_during_pure_preparation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let platform = platform();
    let vless_two = VLESS.replace("\"native\"", "\"native-two\"");
    let blackhole_two = BLACKHOLE.replace("blocked", "blocked-two");
    for (outbounds, extra) in [
        (VLESS.replace("127.0.0.1", "server.example"), ""),
        (VLESS.replace("127.0.0.1", "::1"), ""),
        (
            VLESS.replace(
                "\"tag\":\"native\"",
                "\"tag\":\"native\",\"sendThrough\":\"::1\"",
            ),
            "",
        ),
        (
            VLESS.replace(
                "\"tag\":\"native\"",
                "\"tag\":\"native\",\"sendThrough\":\"origin\"",
            ),
            "",
        ),
        (
            VLESS.replace("\"security\":\"none\"", "\"security\":\"tls\""),
            "",
        ),
        (
            VLESS.replace("\"mode\":\"packet-up\"", "\"mode\":\"stream-up\""),
            "",
        ),
        (
            VLESS.replace(
                "\"encryption\":\"none\"",
                "\"encryption\":\"none\",\"flow\":\"xtls-rprx-vision\"",
            ),
            "",
        ),
        (format!("{VLESS},{vless_two}"), ""),
        (format!("{VLESS},{BLACKHOLE},{blackhole_two}"), ""),
        (
            format!(r#"{VLESS},{{"protocol":"freedom","tag":"direct"}}"#),
            "",
        ),
        (BLACKHOLE.to_owned(), ""),
        (VLESS.to_owned(), r#", "dns":{"servers":["1.1.1.1"]}"#),
        (
            VLESS.to_owned(),
            r#", "routing":{"domainStrategy":"IPIfNonMatch"}"#,
        ),
        (
            VLESS.to_owned(),
            r#", "routing":{"domainStrategy":"IPOnDemand"}"#,
        ),
    ] {
        assert!(prepare(&config(&outbounds, extra), &calls, &platform).is_err());
    }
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
        prepare(&config(VLESS, ""), &calls, &platform),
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
    let prepared = prepare(&config(VLESS, ""), &calls, &platform).unwrap();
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
