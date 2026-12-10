// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn current_platform_network_failure_is_not_a_stale_dns_scope() {
    for admission in [
        crate::NetworkAdmissionError::NoDefaultPath,
        crate::NetworkAdmissionError::FixedInterfaceUnavailable,
        crate::NetworkAdmissionError::FixedSourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            LookupFailure::Network
        );
    }
    for reason in [
        crate::PlatformPolicyError::InterfaceUnavailable,
        crate::PlatformPolicyError::SourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::PolicyDenied { reason }),
            LookupFailure::Network
        );
    }
    for admission in [
        crate::NetworkAdmissionError::StaleResolverScope,
        crate::NetworkAdmissionError::StaleCandidate,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            LookupFailure::NetworkScope
        );
    }
    assert_eq!(
        map_platform_failure(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::Stopped
        )),
        LookupFailure::Cancelled
    );
}

#[tokio::test(flavor = "current_thread")]
async fn stale_dns_scope_rejects_udp_tcp_and_last_io_without_socket_work() {
    let path = crate::NetworkPath::new(crate::PathId(7), Some("127.0.0.1".parse().unwrap()));
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(path.id),
        paths: vec![path.clone()],
        resolver_view: 1,
    })
    .unwrap();
    let old_scope = authority.resolver_scope();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(path.id),
            paths: vec![path],
            resolver_view: 2,
        })
        .unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority);
    let query = build_dns_query("scope.example", QueryFamily::Ipv4, 1).unwrap();
    let (_sender, cancellation) = watch::channel(false);
    let cancellation_token = CancellationToken::new();
    let target = "127.0.0.1:9".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        query_udp(
            &query,
            target,
            DirectQueryNet {
                deadline,
                cancellation: cancellation.clone(),
                platform: &platform,
                network_cancellation: &cancellation_token,
                scope: Some(old_scope),
            },
            None
        )
        .await
        .unwrap_err(),
        LookupFailure::NetworkScope
    );
    assert_eq!(
        query_tcp(
            &query,
            target,
            None,
            DirectQueryNet {
                deadline,
                cancellation,
                platform: &platform,
                network_cancellation: &cancellation_token,
                scope: Some(old_scope),
            },
        )
        .await
        .unwrap_err(),
        LookupFailure::NetworkScope
    );
    let polled = AtomicBool::new(false);
    assert_eq!(
        with_dns_path_admission(&platform, None, Some(old_scope), async {
            polled.store(true, Ordering::Release);
            Ok(())
        })
        .await,
        Err(LookupFailure::NetworkScope)
    );
    assert!(!polled.load(Ordering::Acquire));
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().sockets_bound(), 0);
    assert_eq!(platform.report().connects_started(), 0);
}
use bytes::Bytes;
use http::{Request, Response, StatusCode, Version};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, date_time_ymd,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, UdpSocket as StdUdpSocket};
use std::sync::Barrier;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::task::JoinSet;

use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;
use weneed_config_adapter::{parse_core_config_json, parse_dns_json};

const DIRECT_OUTBOUNDS: &str = r#"[{"protocol":"freedom","tag":"direct"}]"#;

#[test]
fn a9_scoped_pre_cancel_does_not_admit_or_open_dns_io() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error = parts
        .resolver
        .lookup_with_context(
            &DomainName::new("pre-cancel.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(1),
            &cancellation,
        )
        .unwrap_err();
    assert!(error.to_string().contains("cancelled"));
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert!(!parts.resolver.shared.is_cancelled());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.commands_admitted(), 0);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
fn a9_scoped_udp_cancel_keeps_owner_alive_and_discards_late_cache() {
    let answer = "127.0.0.2".parse::<IpAddr>().unwrap();
    let fixture = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: answer,
        ttl: 60,
        delay: Duration::from_millis(400),
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("cancel.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    wait_for_atomic(&fixture.requests, 1, "scoped UDP request was not received");
    let started = Instant::now();
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
    assert!(!parts.resolver.shared.is_cancelled());
    assert_eq!(
        lookup_v4(&parts, "cancel.scope.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "cancel.scope.test").unwrap(),
        vec![answer]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn a9_scoped_deadline_closes_configured_tcp_without_resetting_budget() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let parts =
        spawn_configured_network(&tcp_local_plan(fixture.address, 2_000, false)).unwrap();
    let started = Instant::now();
    let error = parts
        .resolver
        .lookup_with_context(
            &DomainName::new("deadline.scope.test").unwrap(),
            ResolveQuery::IPV4,
            started + Duration::from_millis(100),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("deadline"));
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for_tcp_queries(&fixture, 1);
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "scoped deadline left TCP query open",
    );
    assert!(!parts.resolver.shared.is_cancelled());
    assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
}

#[test]
fn a9_scoped_cancel_wins_paused_publication_without_stopping_next_lookup() {
    let answer = "127.0.0.3".parse::<IpAddr>().unwrap();
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (reached, release) = pause_next_publication(&parts);
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("publication.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert_eq!(
        lookup_v4(&parts, "publication.scope.test").unwrap(),
        vec![answer]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.lookups_succeeded(), 1);
}

#[test]
fn a9_scoped_dial_cancel_drops_unpublished_connected_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.read(&mut [0; 1]).unwrap()
    });
    let plan = prepare_json(r#"{"hosts":{"full:after-dial.scope.test":"127.0.0.1"}}"#).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let (reached, release) = pause_next_publication(&parts);
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let dialer = parts.dialer.clone();
    let dial = thread::spawn(move || {
        dialer.dial_with_context(
            &Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port()),
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();
    assert!(dial.join().unwrap().is_err());
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert_eq!(peer.join().unwrap(), 0);
    assert_eq!(
        lookup_v4(&parts, "after-dial.scope.test").unwrap(),
        vec![target.ip()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 0);
    assert_eq!(report.lookups_succeeded(), 1);
}

#[test]
fn a9_scoped_doh_body_cancel_resets_request_and_preserves_owner() {
    let fixture = DohFixture::spawn(DohBehavior::SilentResponseBody);
    let dns = format!(
        r#"{{"hosts":{{"full:after-doh.scope.test":"127.0.0.1"}},"queryStrategy":"UseIPv4","servers":[{{"address":"{}","timeoutMs":2000}}]}}"#,
        fixture.endpoint_url("/dns-query")
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_doh_network(&plan, &fixture, 151);
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("pending-doh.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    wait_for_atomic(&fixture.requests, 1, "scoped DoH request was not received");
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    wait_for_atomic(
        &fixture.stream_resets,
        1,
        "scoped DoH cancellation left its stream open",
    );
    assert_eq!(
        lookup_v4(&parts, "after-doh.scope.test").unwrap(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert!(!parts.resolver.shared.is_cancelled());
    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "DoH owner did not close its carrier",
    );
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 1);
    fixture.assert_healthy();
}

#[derive(Default)]
struct RecordingSocketPolicy {
    descriptors: Mutex<Vec<crate::PlatformSocketDescriptor>>,
}

impl crate::PlatformSocketPolicy for RecordingSocketPolicy {
    fn protect(
        &self,
        descriptor: crate::PlatformSocketDescriptor,
        socket: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        if let Ok(Some(address)) = socket.local_addr() {
            assert_eq!(address.port(), 0, "policy must run before source bind");
        }
        lock_recover(&self.descriptors).push(descriptor);
        Ok(())
    }
}

fn recording_platform(
    purposes: &[crate::PlatformNetworkPurpose],
) -> (Arc<RecordingSocketPolicy>, crate::PlatformNetwork) {
    let coverage = purposes.iter().copied().fold(
        crate::PlatformNetworkCoverage::none(),
        crate::PlatformNetworkCoverage::with,
    );
    let policy = Arc::new(RecordingSocketPolicy::default());
    let platform = crate::PlatformNetwork::new(Arc::clone(&policy), coverage);
    (policy, platform)
}

fn recorded_socket_events(
    policy: &RecordingSocketPolicy,
) -> Vec<(
    u64,
    crate::PlatformNetworkPurpose,
    crate::PlatformSocketKind,
    crate::PlatformAddressFamily,
)> {
    lock_recover(&policy.descriptors)
        .iter()
        .map(|descriptor| {
            (
                descriptor.attempt_id(),
                descriptor.purpose(),
                descriptor.kind(),
                descriptor.family(),
            )
        })
        .collect()
}

fn prepare_json(source: &str) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let plan = parse_dns_json(source).expect("test DNS JSON must parse");
    prepare_dns_plan(Some(&plan))
}

fn prepare_core_dns(
    dns: &str,
    outbounds: &str,
    routing: Option<&str>,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let routing =
        routing.map_or_else(String::new, |routing| format!(r#", "routing":{routing}"#));
    let source = format!(r#"{{"dns":{dns},"outbounds":{outbounds}{routing}}}"#);
    let plan = parse_core_config_json(&source).expect("test core JSON must parse");
    let mut prepared = prepare_dns_plan_with_remote(plan.dns())?;
    prepared.attach_remote_dispatcher(plan.outbounds(), plan.routing())?;
    Ok(prepared)
}

fn classic_plan(server: SocketAddr, timeout_ms: u64, disable_cache: bool) -> PreparedDnsPlan {
    prepare_json(&format!(
        r#"{{"servers":[{{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":{},"disableCache":{}}}]}}"#,
        server.ip(),
        server.port(),
        timeout_ms,
        disable_cache
    ))
    .unwrap()
}

fn dual_plan(server: SocketAddr, timeout_ms: u64) -> PreparedDnsPlan {
    prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","servers":[{{"address":"{}","port":{},"queryStrategy":"UseIP","timeoutMs":{}}}]}}"#,
        server.ip(),
        server.port(),
        timeout_ms,
    ))
    .unwrap()
}

#[test]
fn compiler_distinguishes_default_effective_and_missing_source() {
    assert!(!prepare_dns_plan(None).unwrap().is_effective());
    assert!(
        !prepare_dns_plan(Some(&DnsPlan::default()))
            .unwrap()
            .is_effective()
    );
    assert_eq!(
        prepare_json(r#"{"queryStrategy":"UseIPv4"}"#).unwrap_err(),
        ConfigDrivenDnsCapabilityError::MissingResolutionSource
    );
    assert!(
        prepare_json(r#"{"hosts":{"full:example.test":"192.0.2.1"}}"#)
            .unwrap()
            .is_effective()
    );
}

#[test]
fn compiler_applies_defaults_inheritance_and_explicit_overrides() {
    let prepared = prepare_json(
        r#"{
            "queryStrategy":"UseIPv4","disableCache":true,
            "serveStale":true,"serveExpiredTTL":30,
            "servers":[{"address":"192.0.2.53","disableCache":false,
                "serveStale":false,"serveExpiredTTL":0}]
        }"#,
    )
    .unwrap();
    let server = prepared.servers.first().unwrap();
    assert_eq!(
        server.address.literal(),
        Some("192.0.2.53:53".parse().unwrap())
    );
    assert_eq!(server.timeout, Duration::from_secs(4));
    assert!(server.family_mask.wants(QueryFamily::Ipv4));
    assert!(!server.family_mask.wants(QueryFamily::Ipv6));
    assert!(!server.disable_cache());
}

#[test]
fn compiler_consumes_bounded_multi_server_policy_without_reparsing_json() {
    let prepared = prepare_json(
        r#"{
            "disableFallback":true,
            "disableFallbackIfMatch":true,
            "enableParallelQuery":true,
            "servers":[
                {"address":"192.0.2.53","timeoutMs":40000,
                 "domains":["full:API.EXAMPLE.test"],
                 "expectedIPs":["192.0.2.129/24","*"],
                 "unexpectedIPs":["192.0.2.200/32","*"],
                 "skipFallback":true,"finalQuery":true},
                {"address":"198.51.100.53","timeoutMs":40000}
            ]
        }"#,
    )
    .unwrap();

    assert_eq!(prepared.servers.len(), 2);
    assert_eq!(prepared.query_timeout(), MAX_DNS_COMMAND_TIMEOUT);
    assert!(prepared.disable_fallback());
    assert!(prepared.disable_fallback_if_match());
    assert!(prepared.enable_parallel_query());
    let server = &prepared.servers[0];
    assert_eq!(server.domains[0].value.as_ref(), "api.example.test");
    assert!(server.skip_fallback());
    assert!(server.final_query());
    assert!(server.act_prior());
    assert!(server.act_unprior());
    assert_eq!(server.expected_ips.len(), 1);
    assert_eq!(server.unexpected_ips.len(), 1);
}

#[test]
fn compiler_enforces_every_r7n_policy_resource_bound() {
    let server = r#"{"address":"192.0.2.53"}"#;
    let maximum_servers = format!(
        r#"{{"servers":[{}]}}"#,
        std::iter::repeat_n(server, MAX_DNS_SERVERS)
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        prepare_json(&maximum_servers).unwrap().servers.len(),
        MAX_DNS_SERVERS
    );
    let too_many_servers = format!(
        r#"{{"servers":[{}]}}"#,
        std::iter::repeat_n(server, MAX_DNS_SERVERS + 1)
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        prepare_json(&too_many_servers).unwrap_err(),
        ConfigDrivenDnsCapabilityError::TooManyServers {
            actual: MAX_DNS_SERVERS + 1
        }
    );

    let domains = (0..=MAX_DOMAIN_RULES_PER_SERVER)
        .map(|index| format!(r#""full:d{index}.test""#))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        prepare_json(&format!(
            r#"{{"servers":[{{"address":"192.0.2.53","domains":[{domains}]}}]}}"#
        ))
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::TooManyNameserverDomainRules
    );

    let ip_rules = (0..=MAX_IP_RULES_PER_SERVER)
        .map(|index| format!(r#""10.{}.{}.1/32""#, index / 256, index % 256))
        .collect::<Vec<_>>()
        .join(",");
    for field in ["expectedIPs", "unexpectedIPs"] {
        assert_eq!(
            prepare_json(&format!(
                r#"{{"servers":[{{"address":"192.0.2.53","{field}":[{ip_rules}]}}]}}"#
            ))
            .unwrap_err(),
            ConfigDrivenDnsCapabilityError::TooManyNameserverIpRules
        );
    }

    let long_rule = format!("keyword:{}", "a".repeat(MAX_DOMAIN_RULE_BYTES + 1));
    assert_eq!(
        prepare_json(&format!(
            r#"{{"servers":[{{"address":"192.0.2.53","domains":["{long_rule}"]}}]}}"#
        ))
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDomainRuleTooLong
    );

    let servers = (0..17)
        .map(|server_index| {
            let rules = (0..MAX_DOMAIN_RULES_PER_SERVER)
                .map(|rule_index| format!(r#""full:d{server_index}-{rule_index}.test""#))
                .collect::<Vec<_>>()
                .join(",");
            format!(r#"{{"address":"192.0.2.53","domains":[{rules}]}}"#)
        })
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        prepare_json(&format!(r#"{{"servers":[{servers}]}}"#)).unwrap_err(),
        ConfigDrivenDnsCapabilityError::TooManyPolicyRules
    );
}

#[test]
fn server_attempt_deadline_never_exceeds_the_command_deadline() {
    let started = Instant::now();
    let command_deadline = started.checked_add(Duration::from_millis(50)).unwrap();
    assert_eq!(
        server_attempt_deadline_at(started, command_deadline, Duration::from_secs(1)),
        command_deadline
    );
    assert_eq!(
        server_attempt_deadline_at(started, command_deadline, Duration::from_millis(20)),
        started.checked_add(Duration::from_millis(20)).unwrap()
    );
    let endpoint_deadline = started.checked_add(Duration::from_millis(90)).unwrap();
    assert_eq!(
        endpoint_attempt_deadline(started, endpoint_deadline, 3),
        started.checked_add(Duration::from_millis(30)).unwrap()
    );
}

#[test]
fn candidate_selection_preserves_config_order_and_v9d_stop_rules() {
    let ordered = prepare_json(
        r#"{"servers":[
            {"address":"192.0.2.1","domains":["keyword:example"]},
            {"address":"192.0.2.2","domains":["full:api.example.test"]},
            {"address":"192.0.2.3"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        select_server_candidates(&ordered, "api.example.test"),
        vec![0, 1, 2]
    );

    let final_query = prepare_json(
        r#"{"servers":[
            {"address":"192.0.2.1","domains":["keyword:example"]},
            {"address":"192.0.2.2","domains":["domain:example.test"],"finalQuery":true},
            {"address":"192.0.2.3"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        select_server_candidates(&final_query, "api.example.test"),
        vec![0, 1]
    );

    let skipped = prepare_json(
        r#"{"servers":[
            {"address":"192.0.2.1","domains":["domain:example.test"],"skipFallback":true},
            {"address":"192.0.2.2","finalQuery":true},
            {"address":"192.0.2.3"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        select_server_candidates(&skipped, "unmatched.test"),
        vec![1]
    );
    assert_eq!(
        select_server_candidates(&skipped, "notexample.test"),
        vec![1],
        "domain: matching must respect a label boundary"
    );
    assert_eq!(
        select_server_candidates(&skipped, "api.example.test"),
        vec![0, 1],
        "skipFallback must not exclude a directly matched server"
    );

    let disabled = prepare_json(
        r#"{"disableFallback":true,"servers":[
            {"address":"192.0.2.1"},
            {"address":"192.0.2.2","domains":["full:matched.test"]}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        select_server_candidates(&disabled, "unmatched.test"),
        vec![0]
    );
    assert_eq!(select_server_candidates(&disabled, "matched.test"), vec![1]);

    let disable_if_match = prepare_json(
        r#"{"disableFallbackIfMatch":true,"servers":[
            {"address":"192.0.2.1"},
            {"address":"192.0.2.2","domains":["full:matched.test"]},
            {"address":"192.0.2.3"}
        ]}"#,
    )
    .unwrap();
    assert_eq!(
        select_server_candidates(&disable_if_match, "matched.test"),
        vec![1]
    );
    assert_eq!(
        select_server_candidates(&disable_if_match, "unmatched.test"),
        vec![0, 1, 2]
    );
}

#[test]
fn strict_and_soft_ip_filters_match_cidr_after_dual_family_merge() {
    assert!(ip_rule_matches(
        PreparedIpRule {
            address: "203.0.113.9".parse().unwrap(),
            prefix: 0,
        },
        "192.0.2.1".parse().unwrap(),
    ));
    let exact_v6 = PreparedIpRule {
        address: "2001:db8::1".parse().unwrap(),
        prefix: 128,
    };
    assert!(ip_rule_matches(exact_v6, "2001:db8::1".parse().unwrap()));
    assert!(!ip_rule_matches(exact_v6, "2001:db8::2".parse().unwrap()));
    assert!(!ip_rule_matches(exact_v6, "192.0.2.1".parse().unwrap()));

    let strict = prepare_json(
        r#"{"servers":[{"address":"192.0.2.53",
            "expectedIPs":["192.0.2.129/24"],
            "unexpectedIPs":["192.0.2.200/32"]}]}"#,
    )
    .unwrap();
    let strict = &strict.servers[0];
    assert_eq!(
        filter_server_addresses(
            strict,
            vec![
                "192.0.2.1".parse().unwrap(),
                "192.0.2.200".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
            ],
        )
        .unwrap()
        .0,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        filter_server_addresses(strict, vec!["198.51.100.1".parse().unwrap()]).unwrap_err(),
        LookupFailure::EmptyResponse
    );

    let soft = prepare_json(
        r#"{"servers":[{"address":"192.0.2.53",
            "expectedIPs":["192.0.2.0/24","*"],
            "unexpectedIPs":["192.0.2.2/32","*"]}]}"#,
    )
    .unwrap();
    let soft = &soft.servers[0];
    assert_eq!(
        filter_server_addresses(
            soft,
            vec![
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
            ],
        )
        .unwrap()
        .0,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        filter_server_addresses(soft, vec!["198.51.100.1".parse().unwrap()])
            .unwrap()
            .0,
        vec!["198.51.100.1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn expired_deadline_wins_without_polling_ready_io() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (_cancellation, mut cancellation) = watch::channel(false);
    let polls = Arc::new(AtomicUsize::new(0));
    let future_polls = Arc::clone(&polls);
    let ready_io = std::future::poll_fn(move |_| {
        future_polls.fetch_add(1, Ordering::AcqRel);
        std::task::Poll::Ready(())
    });
    let deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();

    let error = runtime
        .block_on(cancel_or_timeout(ready_io, deadline, &mut cancellation))
        .unwrap_err();
    assert_eq!(error, LookupFailure::DeadlineExceeded);
    assert_eq!(polls.load(Ordering::Acquire), 0);
}

#[test]
fn sticky_cancellation_precedes_an_already_expired_deadline() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (cancellation, mut receiver) = watch::channel(false);
    cancellation.send(true).unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let future_polls = Arc::clone(&polls);
    let ready_io = std::future::poll_fn(move |_| {
        future_polls.fetch_add(1, Ordering::AcqRel);
        std::task::Poll::Ready(())
    });
    let deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();

    let error = runtime
        .block_on(cancel_or_timeout(ready_io, deadline, &mut receiver))
        .unwrap_err();
    assert_eq!(error, LookupFailure::Cancelled);
    assert_eq!(polls.load(Ordering::Acquire), 0);
}

#[test]
fn compiler_rejects_nameserver_domain_scheme_and_family_conflict() {
    assert_eq!(
        prepare_json(r#"{"servers":["resolver.example"]}"#).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
    );
    assert_eq!(
        prepare_json(r#"{"servers":["https://resolver.example/dns-query"]}"#).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverRemoteDoh
    );
    assert_eq!(
        prepare_json(r#"{"servers":["tcp://192.0.2.53"]}"#).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverRemoteTcp
    );
    assert_eq!(
        prepare_json(
            r#"{"queryStrategy":"UseIPv4","servers":[{"address":"192.0.2.53","queryStrategy":"UseIPv6"}]}"#
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::EmptyFamilyIntersection
    );
}

#[test]
fn compiler_prepares_only_remote_doh_literal_ip_uris() {
    for (source, endpoint, authority, path_and_query) in [
        (
            r#"{"servers":["HTTPS://192.0.2.53"]}"#,
            "192.0.2.53:443",
            "192.0.2.53",
            "/",
        ),
        (
            r#"{"servers":["https://192.0.2.53:8443/dns%2Dquery?x=%2F"]}"#,
            "192.0.2.53:8443",
            "192.0.2.53:8443",
            "/dns%2Dquery?x=%2F",
        ),
        (
            r#"{"queryStrategy":"UseIPv6","servers":["https://[2001:db8::53]:443/dns-query"]}"#,
            "[2001:db8::53]:443",
            "[2001:db8::53]:443",
            "/dns-query",
        ),
    ] {
        let prepared = prepare_core_dns(source, DIRECT_OUTBOUNDS, None).unwrap();
        assert_eq!(
            prepared.servers[0].transport,
            PreparedDnsTransport::DohRemote
        );
        let PreparedServerAddress::DohLiteral(doh) = &prepared.servers[0].address else {
            panic!("remote DoH must retain a typed literal endpoint");
        };
        assert_eq!(
            doh.literal_socket(),
            Some(endpoint.parse::<SocketAddr>().unwrap())
        );
        assert_eq!(doh.authority(), authority);
        assert_eq!(doh.path_and_query(), path_and_query);
        assert!(prepared.has_remote_dispatcher());
    }
}

#[test]
fn compiler_validates_doh_pem_roots_and_rejects_conflicts() {
    fn root_pem(der: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = String::new();
        for chunk in der.chunks(3) {
            let value = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for (shift, index) in [(18, 0), (12, 1), (6, 2), (0, 3)] {
                let required = index < chunk.len() + 1;
                let character = if required {
                    ALPHABET[((value >> shift) & 63) as usize] as char
                } else {
                    '='
                };
                encoded.push(character);
            }
        }
        let body = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    }

    fn write_root(label: &str) -> std::path::PathBuf {
        let mut parameters = CertificateParams::new(Vec::<String>::new()).unwrap();
        parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer =
            CertifiedIssuer::self_signed(parameters, KeyPair::generate().unwrap()).unwrap();
        let unique = format!(
            "weneed-doh-{label}-{}-{}.pem",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, root_pem(issuer.der().as_ref())).unwrap();
        path
    }
    let first = write_root("first");
    let second = write_root("second");
    let source = serde_json::json!({
        "servers": [{
            "address": "https://192.0.2.53/dns-query",
            "rootCertificates": [first.to_string_lossy()]
        }]
    })
    .to_string();
    let prepared = prepare_core_dns(&source, DIRECT_OUTBOUNDS, None).unwrap();
    assert_eq!(prepared.doh_roots.as_ref().unwrap().len(), 1);

    let classic = serde_json::json!({
        "servers": [{"address": "192.0.2.53", "rootCertificates": [first.to_string_lossy()]}]
    })
    .to_string();
    assert_eq!(
        prepare_core_dns(&classic, DIRECT_OUTBOUNDS, None).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDohRootsTransport
    );
    let conflict = serde_json::json!({
        "servers": [
            {"address": "https://192.0.2.53/dns-query", "rootCertificates": [first.to_string_lossy()]},
            {"address": "https://192.0.2.54/dns-query", "rootCertificates": [second.to_string_lossy()]}
        ]
    })
    .to_string();
    assert_eq!(
        prepare_core_dns(&conflict, DIRECT_OUTBOUNDS, None).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDohRootsConflict
    );
    std::fs::write(&first, b"not a PEM certificate").unwrap();
    let invalid = serde_json::json!({
        "servers": [{"address": "https://192.0.2.53/dns-query", "rootCertificates": [first.to_string_lossy()]}]
    })
    .to_string();
    assert_eq!(
        prepare_core_dns(&invalid, DIRECT_OUTBOUNDS, None).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial
    );
    let _ = std::fs::remove_file(first);
    let _ = std::fs::remove_file(second);
}

#[test]
fn compiler_prepares_bounded_remote_doh_domain_authorities() {
    let prepared = prepare_core_dns(
        r#"{
            "queryStrategy":"UseIPv4",
            "hosts":{"full:resolver.test":"192.0.2.53"},
            "servers":["HTTPS://Resolver.Test.:443/dns%2Dquery?x=%2F"]
        }"#,
        DIRECT_OUTBOUNDS,
        None,
    )
    .unwrap();
    let PreparedServerAddress::DohDomain(endpoint) = &prepared.servers[0].address else {
        panic!("remote Domain DoH must retain its typed logical authority");
    };
    assert_eq!(
        endpoint.canonical_url(),
        "https://resolver.test:443/dns%2Dquery?x=%2F"
    );
    assert_eq!(endpoint.domain(), Some("resolver.test"));
    assert_eq!(endpoint.port(), 443);
    assert_eq!(endpoint.literal_socket(), None);
    assert!(matches!(
        &prepared.bootstraps[0],
        Some(PreparedBootstrapPlan::Static { endpoints })
            if endpoints.as_ref() == ["192.0.2.53:443".parse::<SocketAddr>().unwrap()]
    ));
    assert!(prepared.has_remote_dispatcher());
}

#[test]
fn compiler_rejects_doh_ambiguity_and_unrooted_domains_before_startup() {
    for target in [
        "https://user@192.0.2.53/dns-query",
        "https://192.0.2.53:0/dns-query",
        "https://192.0.2.53:",
        "https://192.0.2.53:abc/dns-query",
        "https://192.0.2.53:65536/dns-query",
        "https://192.0.2.53/dns-query#fragment",
        "https://[2001:db8::53",
        "https://[2001:db8::53]:",
        "https://[2001:db8::53]:abc/dns-query",
        "https://[2001:db8::53]:65536/dns-query",
        "https://[2001:db8::53]junk/dns-query",
        "https://_resolver.test/dns-query",
        "https://resolver..test/dns-query",
    ] {
        let error = prepare_core_dns(
            &format!(r#"{{"servers":["{target}"]}}"#),
            DIRECT_OUTBOUNDS,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ConfigDrivenDnsCapabilityError::NameserverDohDomain
                    | ConfigDrivenDnsCapabilityError::NameserverDohUri
            ),
            "{target}: {error:?}"
        );
    }
    assert_eq!(
        prepare_core_dns(
            r#"{"servers":["https://resolver.test/dns-query"]}"#,
            DIRECT_OUTBOUNDS,
            None,
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
    );
    assert_eq!(
        prepare_core_dns(
            r#"{
                "enableParallelQuery":true,
                "hosts":{"full:resolver.test":"192.0.2.53"},
                "servers":["https://resolver.test/dns-query"]
            }"#,
            DIRECT_OUTBOUNDS,
            None,
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDohDomainParallel
    );
    assert_eq!(
        prepare_core_dns(
            r#"{"servers":[{"address":"https://192.0.2.53/dns-query","port":443}]}"#,
            DIRECT_OUTBOUNDS,
            None,
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverDohPortField
    );
    for target in [
        "https+local://192.0.2.53/dns-query",
        "h2c://192.0.2.53/dns-query",
        "tls://192.0.2.53",
        "quic://192.0.2.53",
    ] {
        assert_eq!(
            prepare_core_dns(
                &format!(r#"{{"servers":["{target}"]}}"#),
                DIRECT_OUTBOUNDS,
                None,
            )
            .unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverScheme
        );
    }
}

#[test]
fn compiler_keeps_doh_literal_as_a_domain_server_bootstrap_root() {
    let prepared = prepare_core_dns(
        r#"{
            "queryStrategy":"UseIPv4",
            "servers":[
                {
                    "address":"https://192.0.2.53/dns-query",
                    "domains":["full:resolver.test"],
                    "finalQuery":true
                },
                {"address":"tcp://resolver.test:5353"}
            ]
        }"#,
        DIRECT_OUTBOUNDS,
        None,
    )
    .unwrap();
    let Some(PreparedBootstrapPlan::LiteralRoots { roots }) = &prepared.bootstraps[1] else {
        panic!("DoH literal root must feed the R7R Domain bootstrap planner");
    };
    assert_eq!(roots.as_ref(), &[0]);
}

#[test]
fn compiler_prepares_strict_tcp_local_literal_endpoints() {
    for (source, endpoint) in [
        (r#"{"servers":["tcp+local://192.0.2.53"]}"#, "192.0.2.53:53"),
        (
            r#"{"servers":["TCP+LOCAL://192.0.2.53:5353"]}"#,
            "192.0.2.53:5353",
        ),
        (
            r#"{"queryStrategy":"UseIPv6","servers":["tcp+local://[2001:db8::53]:5353"]}"#,
            "[2001:db8::53]:5353",
        ),
        (
            r#"{"queryStrategy":"UseIPv6","servers":["tcp+local://[2001:db8::53]"]}"#,
            "[2001:db8::53]:53",
        ),
    ] {
        let prepared = prepare_json(source).unwrap();
        assert_eq!(prepared.servers.len(), 1);
        assert_eq!(
            prepared.servers[0].address.literal(),
            Some(endpoint.parse().unwrap())
        );
        assert_eq!(
            prepared.servers[0].transport,
            PreparedDnsTransport::TcpLocal
        );
        assert!(prepared.bootstraps[0].is_none());
    }
}

#[test]
fn core_compiler_prepares_strict_remote_tcp_literal_endpoints() {
    for (dns, endpoint) in [
        (r#"{"servers":["tcp://192.0.2.53"]}"#, "192.0.2.53:53"),
        (
            r#"{"servers":["TCP://192.0.2.53:5353"]}"#,
            "192.0.2.53:5353",
        ),
        (
            r#"{"queryStrategy":"UseIPv6","servers":["tcp://[2001:db8::53]:5353"]}"#,
            "[2001:db8::53]:5353",
        ),
        (
            r#"{"queryStrategy":"UseIPv6","servers":["tcp://[2001:db8::53]"]}"#,
            "[2001:db8::53]:53",
        ),
    ] {
        let prepared = prepare_core_dns(dns, DIRECT_OUTBOUNDS, None).unwrap();
        assert_eq!(prepared.servers.len(), 1);
        assert_eq!(
            prepared.servers[0].address.literal(),
            Some(endpoint.parse().unwrap())
        );
        assert_eq!(
            prepared.servers[0].transport,
            PreparedDnsTransport::TcpRemote
        );
        assert!(prepared.bootstraps[0].is_none());
        assert!(prepared.remote_dispatcher.is_some());
    }
}

#[test]
fn core_compiler_prepares_remote_tcp_domain_authorities() {
    for (address, endpoint) in [
        ("TcP://Resolver.Test.", "192.0.2.53:53"),
        ("tcp://Resolver.Test.:5353", "192.0.2.53:5353"),
    ] {
        let dns = format!(
            r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:resolver.test":"192.0.2.53"}},"servers":["{address}"]}}"#,
        );
        let prepared = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
        assert!(matches!(
            &prepared.servers[0].address,
            PreparedServerAddress::Domain { host, port }
                if host.as_ref() == "resolver.test"
                    && *port == endpoint.parse::<SocketAddr>().unwrap().port()
        ));
        assert_eq!(
            prepared.servers[0].transport,
            PreparedDnsTransport::TcpRemote
        );
        assert!(matches!(
            &prepared.bootstraps[0],
            Some(PreparedBootstrapPlan::Static { endpoints })
                if endpoints.as_ref() == [endpoint.parse::<SocketAddr>().unwrap()]
        ));
        assert!(prepared.has_remote_dispatcher());
    }
}

#[test]
fn core_compiler_rejects_unsafe_remote_tcp_domain_and_uri_ambiguity() {
    let cases = [
        (
            r#"{"servers":["tcp://resolver.test"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency,
        ),
        (
            r#"{"servers":["tcp://resolver..test"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDomain,
        ),
        (
            r#"{"servers":["tcp://localhost"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverSpecialTarget,
        ),
        (
            r#"{"servers":["tcp://"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://:53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://[2001:db8::53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://2001:db8::53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://[192.0.2.53]"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53:0"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53:65536"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53:"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53:dns"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://user@192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53/dns"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53?x=1"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://192.0.2.53#fragment"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp://%31.2.3.4"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":[{"address":"tcp://192.0.2.53","port":5353}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpPortField,
        ),
        (
            r#"{"servers":["tcp:192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        ),
        (
            r#"{"servers":["tcp+x://192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverScheme,
        ),
    ];
    for (dns, expected) in cases {
        assert_eq!(
            prepare_core_dns(dns, DIRECT_OUTBOUNDS, None).unwrap_err(),
            expected,
            "{dns}"
        );
    }
}

#[test]
fn compiler_rejects_tcp_profiles_outside_the_bounded_uri_contract() {
    let cases = [
        (
            r#"{"servers":["tcp://192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverRemoteTcp,
        ),
        (
            r#"{"servers":["tcp+local://resolver.test"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalDomain,
        ),
        (
            r#"{"servers":["tcp+local://"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://:53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://[2001:db8::53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://2001:db8::53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://[192.0.2.53]"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53:0"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53:65536"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53:"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53:dns"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://user@192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53/dns"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53?x=1"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://192.0.2.53#fragment"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://%31.2.3.4"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local://%zz"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":[{"address":"tcp+local://192.0.2.53","port":5353}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalPortField,
        ),
        (
            r#"{"servers":["tcp+local:192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
        (
            r#"{"servers":["tcp+local:x://192.0.2.53"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
        ),
    ];
    for (source, expected) in cases {
        assert_eq!(prepare_json(source).unwrap_err(), expected, "{source}");
    }
}

#[test]
fn compiler_prepares_exact_static_nameserver_without_a_runtime_root() {
    let prepared = prepare_json(
        r#"{
            "queryStrategy":"UseIPv4",
            "servers":[{"address":"Resolver.Test.","port":5353}],
            "hosts":{"full:resolver.test":["127.0.0.2","::1","127.0.0.2"]}
        }"#,
    )
    .unwrap();
    assert!(matches!(
        &prepared.servers[0].address,
        PreparedServerAddress::Domain { host, port }
            if host.as_ref() == "resolver.test" && *port == 5353
    ));
    let Some(PreparedBootstrapPlan::Static { endpoints }) = &prepared.bootstraps[0] else {
        panic!("exact direct host must compile to immutable endpoints");
    };
    assert_eq!(
        endpoints.as_ref(),
        &["127.0.0.2:5353".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn compiler_rejects_ambiguous_or_indirect_static_nameserver_hosts() {
    let cases = [
        r#"{"servers":["resolver.test"],"hosts":{"domain:resolver.test":"127.0.0.1"}}"#,
        r#"{"servers":["resolver.test"],"hosts":{"full:resolver.test":"alias.test","full:alias.test":"127.0.0.1"}}"#,
        r#"{"servers":["resolver.test"],"hosts":{"full:resolver.test":"127.0.0.1","domain:test":"127.0.0.2"}}"#,
        r#"{"queryStrategy":"UseIPv6","servers":["resolver.test"],"hosts":{"full:resolver.test":"127.0.0.1"}}"#,
    ];
    for source in cases {
        assert_eq!(
            prepare_json(source).unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverBootstrapHosts
        );
    }
}

#[test]
fn compiler_freezes_only_the_literal_prefix_before_a_domain_dependency() {
    let prepared = prepare_json(
        r#"{"servers":[
            {"address":"192.0.2.1"},
            {"address":"resolver.test"},
            {"address":"192.0.2.3"}
        ]}"#,
    )
    .unwrap();
    let Some(PreparedBootstrapPlan::LiteralRoots { roots }) = &prepared.bootstraps[1] else {
        panic!("domain server must carry its bounded literal root prefix");
    };
    assert_eq!(roots.as_ref(), &[0]);

    assert_eq!(
        prepare_json(
            r#"{
                "hosts":{"full:static-root.test":"192.0.2.2"},
                "servers":["static-root.test","dependent.test"]
            }"#,
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
    );

    assert_eq!(
        prepare_json(r#"{"servers":[{"address":"resolver.test"},{"address":"192.0.2.1"}]}"#)
            .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
    );
    assert_eq!(
        prepare_json(
            r#"{"enableParallelQuery":true,"servers":[{"address":"192.0.2.1"},{"address":"resolver.test"}]}"#
        )
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverBootstrapParallelDependency
    );

    let parallel = prepare_json(
        r#"{"enableParallelQuery":true,"servers":[
            {"address":"192.0.2.1","domains":["full:resolver.test"],"finalQuery":true},
            {"address":"resolver.test"}
        ]}"#,
    )
    .unwrap();
    let Some(PreparedBootstrapPlan::LiteralRoots { roots }) = &parallel.bootstraps[1] else {
        panic!("final literal policy root must be executable in parallel mode");
    };
    assert_eq!(roots.as_ref(), &[0]);
}

#[test]
fn compiler_rejects_scheme_special_and_invalid_nameserver_targets() {
    for target in [
        "h2c://resolver.test/dns-query",
        "quic+local://resolver.test",
        "unknown+dns://resolver.test",
    ] {
        assert_eq!(
            prepare_json(&format!(r#"{{"servers":["{target}"]}}"#)).unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverScheme
        );
    }
    assert_eq!(
        prepare_json(r#"{"servers":["https://resolver.test/dns-query"]}"#).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverRemoteDoh
    );
    for target in ["localhost", "LOCALHOST.", "fakedns", "FakeDNS."] {
        assert_eq!(
            prepare_json(&format!(r#"{{"servers":["{target}"]}}"#)).unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverSpecialTarget
        );
    }
    for target in ["bad..test", "bücher.test", "-bad/.test"] {
        assert_eq!(
            prepare_json(&format!(r#"{{"servers":["{target}"]}}"#)).unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverInvalidDomain
        );
    }
}

#[test]
fn compiler_rejects_every_domain_dependency_before_it_can_form_a_cycle() {
    for source in [
        r#"{"servers":["self.test"]}"#,
        r#"{"servers":["a.test","b.test"]}"#,
        r#"{"servers":["a.test","b.test","c.test","192.0.2.53"]}"#,
    ] {
        assert_eq!(
            prepare_json(source).unwrap_err(),
            ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
        );
    }
}

// Keeping the complete fail-closed capability table together makes drift
// visible when the adapter grows another effective policy field.
#[allow(
    clippy::too_many_lines,
    reason = "exhaustive fail-closed capability matrix keeps all unsupported server policy fields visible together"
)]
#[test]
fn compiler_rejects_unsupported_effective_server_policy() {
    let cases = [
        (
            r#"{"clientIp":"192.0.2.1"}"#,
            ConfigDrivenDnsCapabilityError::GlobalClientIp,
        ),
        (
            r#"{"tag":"dns-in"}"#,
            ConfigDrivenDnsCapabilityError::GlobalTag,
        ),
        (
            r#"{"queryStrategy":"UseSystem","hosts":{"full:a.test":"192.0.2.1"}}"#,
            ConfigDrivenDnsCapabilityError::GlobalUseSystem,
        ),
        (
            r#"{"serveStale":true,"hosts":{"full:a.test":"192.0.2.1"}}"#,
            ConfigDrivenDnsCapabilityError::GlobalServeStale,
        ),
        (
            r#"{"serveExpiredTTL":1,"hosts":{"full:a.test":"192.0.2.1"}}"#,
            ConfigDrivenDnsCapabilityError::GlobalServeExpired,
        ),
        (
            r#"{"queryStrategy":"UseIPv4"}"#,
            ConfigDrivenDnsCapabilityError::MissingResolutionSource,
        ),
        (
            r#"{"servers":["resolver.test"]}"#,
            ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","clientIp":"192.0.2.1"}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverClientIp,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","tag":"dns-out"}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverTag,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","queryStrategy":"UseSystem"}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverUseSystem,
        ),
        (
            r#"{"queryStrategy":"UseIPv4","servers":[{"address":"192.0.2.53","queryStrategy":"UseIPv6"}]}"#,
            ConfigDrivenDnsCapabilityError::EmptyFamilyIntersection,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","timeoutMs":60001}]}"#,
            ConfigDrivenDnsCapabilityError::TimeoutOutOfRange,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","serveStale":true}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverServeStale,
        ),
        (
            r#"{"servers":[{"address":"192.0.2.53","serveExpiredTTL":1}]}"#,
            ConfigDrivenDnsCapabilityError::NameserverServeExpired,
        ),
    ];
    for (source, expected) in cases {
        assert_eq!(prepare_json(source).unwrap_err(), expected);
    }

    let too_many_hosts = (0..=MAX_HOST_MAPPINGS)
        .map(|index| format!(r#""full:h{index}.test":"192.0.2.1""#))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        prepare_json(&format!(r#"{{"hosts":{{{too_many_hosts}}}}}"#)).unwrap_err(),
        ConfigDrivenDnsCapabilityError::TooManyHostMappings
    );
    let too_many_addresses = (0..=MAX_HOST_ADDRESSES_PER_MAPPING)
        .map(|index| format!("192.0.2.{}", index % 255))
        .map(|address| format!(r#""{address}""#))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        prepare_json(&format!(
            r#"{{"hosts":{{"full:many.test":[{too_many_addresses}]}}}}"#
        ))
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::TooManyHostAddresses
    );
    assert_eq!(
        prepare_json(&format!(
            r#"{{"hosts":{{"full:{}":"192.0.2.1"}}}}"#,
            "a".repeat(MAX_HOST_RULE_BYTES + 1)
        ))
        .unwrap_err(),
        ConfigDrivenDnsCapabilityError::HostRuleTooLong
    );
}

#[test]
fn static_hosts_aggregate_and_aliases_fail_closed() {
    let prepared = prepare_json(
        r#"{"hosts":{
            "domain:example.test":["192.0.2.1","2001:db8::1"],
            "full:www.example.test":["192.0.2.2","192.0.2.1"]
        }}"#,
    )
    .unwrap();
    let HostResolution::Addresses(addresses) =
        resolve_static_hosts(&prepared.hosts, "www.example.test", FamilyMask::BOTH).unwrap()
    else {
        panic!("hosts mapping must be terminal");
    };
    assert_eq!(
        addresses,
        vec![
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap(),
            "192.0.2.2".parse::<IpAddr>().unwrap(),
        ]
    );

    let cycle =
        prepare_json(r#"{"hosts":{"full:a.test":"b.test","full:b.test":"a.test"}}"#).unwrap();
    assert_eq!(
        resolve_static_hosts(&cycle.hosts, "a.test", FamilyMask::BOTH).unwrap_err(),
        LookupFailure::HostAliasCycle
    );
    let depth = prepare_json(
        r#"{"hosts":{"full:a.test":"b.test","full:b.test":"c.test",
            "full:c.test":"d.test","full:d.test":"e.test","full:e.test":"f.test",
            "full:f.test":"g.test","full:g.test":"192.0.2.1"}}"#,
    )
    .unwrap();
    assert_eq!(
        resolve_static_hosts(&depth.hosts, "a.test", FamilyMask::BOTH).unwrap_err(),
        LookupFailure::HostAliasDepth
    );
    assert_eq!(
        prepare_json(r#"{"hosts":{"full:a.test":"https://resolver.test/dns-query"}}"#)
            .unwrap_err(),
        ConfigDrivenDnsCapabilityError::InvalidHostAlias
    );
}

#[test]
fn static_hosts_keep_alias_multiplicity_and_exact_match_normalization() {
    let duplicate_alias = prepare_json(
        r#"{"hosts":{
            "domain:example.test":"alias.test",
            "full:www.example.test":"alias.test",
            "full:alias.test":"192.0.2.8"
        }}"#,
    )
    .unwrap();
    assert_eq!(
        resolve_static_hosts(&duplicate_alias.hosts, "www.example.test", FamilyMask::BOTH,)
            .unwrap_err(),
        LookupFailure::HostAliasAmbiguous
    );

    let dotted = prepare_json(
        r#"{"hosts":{
            "full:dotted.test":"192.0.2.9",
            "full:rule-dot.test.":"192.0.2.10"
        }}"#,
    )
    .unwrap();
    assert_eq!(normalize_query_domain("dotted.test.."), "dotted.test.");
    assert!(matches!(
        resolve_static_hosts(
            &dotted.hosts,
            &normalize_query_domain("dotted.test.."),
            FamilyMask::BOTH,
        )
        .unwrap(),
        HostResolution::Upstream(domain) if domain == "dotted.test."
    ));
    assert!(matches!(
        resolve_static_hosts(
            &dotted.hosts,
            &normalize_query_domain("rule-dot.test."),
            FamilyMask::BOTH,
        )
        .unwrap(),
        HostResolution::Upstream(domain) if domain == "rule-dot.test"
    ));

    let unicode = prepare_json(r#"{"hosts":{"full:BÜCHER.test":"192.0.2.11"}}"#).unwrap();
    let HostResolution::Addresses(addresses) = resolve_static_hosts(
        &unicode.hosts,
        &normalize_query_domain("BÜCHER.test."),
        FamilyMask::BOTH,
    )
    .unwrap() else {
        panic!("Unicode static host must resolve without wire DNS");
    };
    assert_eq!(addresses, vec!["192.0.2.11".parse::<IpAddr>().unwrap()]);
}

#[test]
fn expired_cache_action_is_dropped_without_counting_an_insert() {
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(PreparedDnsPlan::inactive(), Arc::clone(&counters));
    let now = Instant::now();
    let expires = now.checked_sub(Duration::from_millis(1)).unwrap_or(now);
    let key = CacheKey {
        domain: "expired.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::Classic,
            endpoint: "127.0.0.1:53".parse().unwrap(),
        },
        policy_id: 7,
        resolver_scope: None,
    };
    owner.apply_cache_actions(
        vec![CacheAction::Insert {
            key: key.clone(),
            addresses: vec!["192.0.2.12".parse().unwrap()],
            expires,
            metadata: FrontendDnsMetadata::default(),
        }],
        &counters,
    );
    assert!(owner.cache.peek(&key, Instant::now()).is_none());
    assert_eq!(counters.snapshot().cache_inserts(), 0);
}

#[test]
fn bootstrap_commit_evicts_only_old_generations_of_its_logical_server() {
    let plan = prepare_json(
        r#"{"servers":[
            {"address":"192.0.2.53","domains":["full:resolver.test"],"finalQuery":true},
            {"address":"resolver.test"}
        ]}"#,
    )
    .unwrap();
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let key = |server| CacheKey {
        domain: "partition.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server,
        policy_id: plan.servers[1].policy_id,
        resolver_scope: None,
    };
    let old = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 1,
        endpoint,
        generation: EndpointGeneration(1),
        remote_binding: None,
    });
    let current = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 1,
        endpoint,
        generation: EndpointGeneration(2),
        remote_binding: None,
    });
    let sibling = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 0,
        endpoint,
        generation: EndpointGeneration(1),
        remote_binding: None,
    });
    let literal = key(CacheServerIdentity::Literal {
        transport: PreparedDnsTransport::Classic,
        endpoint,
    });
    let now = Instant::now();
    let expires = now.checked_add(Duration::from_mins(1)).unwrap();
    for cache_key in [&old, &current, &sibling, &literal] {
        assert!(Arc::make_mut(&mut owner.cache).insert(
            cache_key.clone(),
            vec!["192.0.2.100".parse().unwrap()],
            expires,
            now,
        ));
    }
    owner.apply_bootstrap_actions(
        vec![BootstrapCacheAction::Commit(BootstrapCacheCommit {
            server_index: 1,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(2),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: plan.servers[0].policy_id,
                transport: plan.servers[0].transport,
                endpoint: plan.servers[0].address.literal().unwrap(),
                doh: None,
            },
            remote_binding: None,
            resolver_scope: None,
        })],
        &counters,
    );
    assert!(owner.cache.peek(&old, Instant::now()).is_none());
    assert!(owner.cache.peek(&current, Instant::now()).is_some());
    assert!(owner.cache.peek(&sibling, Instant::now()).is_some());
    assert!(owner.cache.peek(&literal, Instant::now()).is_some());
    let binding = owner
        .bootstrap_cache
        .peek(1, None, None, Instant::now())
        .unwrap();
    assert_eq!(binding.generation, EndpointGeneration(2));
    assert_eq!(binding.source.index, 0);
    assert_eq!(counters.snapshot().bootstrap_cache_inserts(), 1);
}

#[test]
fn bootstrap_endpoint_set_is_stably_deduplicated_and_bounded() {
    let mut addresses = (0..MAX_BOOTSTRAP_ADDRESSES)
        .map(|index| {
            IpAddr::V4(Ipv4Addr::new(
                198,
                18,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ))
        })
        .collect::<Vec<_>>();
    addresses.push(addresses[0]);
    let endpoints = bootstrap_socket_endpoints(addresses.clone(), 5353).unwrap();
    assert_eq!(endpoints.len(), MAX_BOOTSTRAP_ADDRESSES);
    assert_eq!(endpoints[0], SocketAddr::new(addresses[0], 5353));

    addresses.push("198.18.1.1".parse().unwrap());
    assert_eq!(
        bootstrap_socket_endpoints(addresses, 5353).unwrap_err(),
        LookupFailure::BootstrapResourceLimit
    );
}

#[test]
fn server_family_strategy_does_not_filter_static_hosts() {
    let prepared = prepare_json(
        r#"{
            "queryStrategy":"UseIP",
            "servers":[{
                "address":"192.0.2.53",
                "queryStrategy":"UseIPv4",
                "timeoutMs":50
            }],
            "hosts":{"full:host-v6.test":"2001:db8::7"}
        }"#,
    )
    .unwrap();
    let parts = spawn_configured_network(&prepared).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("host-v6.test").unwrap(),
                ResolveQuery::IPV6,
            )
            .unwrap(),
        vec!["2001:db8::7".parse::<IpAddr>().unwrap()]
    );
    assert!(
        parts
            .resolver
            .lookup(
                &DomainName::new("upstream-v6.test").unwrap(),
                ResolveQuery::IPV6,
            )
            .is_err()
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.lookups_succeeded(), 1);
    assert_eq!(report.lookups_failed(), 1);
    assert_eq!(report.udp_queries(), 0);
}

fn answer_response(query: &[u8], address: IpAddr, ttl: u32) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    let (record_type, octets) = match address {
        IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
        IpAddr::V6(address) => (28_u16, address.octets().to_vec()),
    };
    response.extend_from_slice(&record_type.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&u16::try_from(octets.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&octets);
    response
}

fn answer_response_many(query: &[u8], addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&u16::try_from(addresses.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    for address in addresses {
        response.extend_from_slice(&[0xc0, 0x0c]);
        let (record_type, octets) = match address {
            IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
            IpAddr::V6(address) => (28_u16, address.octets().to_vec()),
        };
        response.extend_from_slice(&record_type.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&u16::try_from(octets.len()).unwrap().to_be_bytes());
        response.extend_from_slice(&octets);
    }
    response
}

fn append_ipv4_answer(response: &mut Vec<u8>, owner: &[u8], address: Ipv4Addr, ttl: u32) {
    response.extend_from_slice(owner);
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&address.octets());
}

fn cname_answer_response(
    query: &[u8],
    target: &str,
    cname_ttl: u32,
    terminal: Ipv4Addr,
    address_ttl: u32,
    nonterminal: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response
        .extend_from_slice(&u16::from(2_u8 + u8::from(nonterminal.is_some())).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);

    let mut target_wire = Vec::new();
    encode_name(target, &mut target_wire).unwrap();
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&5_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&cname_ttl.to_be_bytes());
    response.extend_from_slice(&u16::try_from(target_wire.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&target_wire);

    if let Some(address) = nonterminal {
        append_ipv4_answer(&mut response, &[0xc0, 0x0c], address, address_ttl);
    }
    append_ipv4_answer(&mut response, &target_wire, terminal, address_ttl);
    response
}

fn truncated_response(query: &[u8]) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8380_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response
}

// TCP port 0 does not reserve the same UDP port. Keep both allocations
// alive before starting the fixture; a collision retries fixture setup
// only, never a DNS request or its original deadline.
fn bind_udp_tcp_fixture() -> std::io::Result<(TcpListener, StdUdpSocket, SocketAddr)> {
    bind_udp_tcp_fixture_with(StdUdpSocket::bind)
}

fn bind_udp_tcp_fixture_with(
    mut bind_udp: impl FnMut(SocketAddr) -> std::io::Result<StdUdpSocket>,
) -> std::io::Result<(TcpListener, StdUdpSocket, SocketAddr)> {
    const MAX_ATTEMPTS: usize = 2048;
    let mut rejected = Vec::new();
    for attempt in 0..MAX_ATTEMPTS {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let address = tcp.local_addr()?;
        match bind_udp(address) {
            Ok(udp) => return Ok((tcp, udp, address)),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) && attempt + 1 < MAX_ATTEMPTS =>
            {
                rejected.push(tcp);
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the final setup attempt always returns its actual result")
}

#[test]
fn udp_tcp_fixture_reselects_a_colliding_udp_port_before_starting() {
    let mut occupied = None;
    let mut attempts = 0;
    let (tcp, udp, address) = bind_udp_tcp_fixture_with(|candidate| {
        attempts += 1;
        if occupied.is_none() {
            occupied = Some(StdUdpSocket::bind(candidate)?);
        }
        StdUdpSocket::bind(candidate)
    })
    .unwrap();
    assert!((2..=2048).contains(&attempts));
    assert_ne!(address, occupied.unwrap().local_addr().unwrap());
    assert_eq!(tcp.local_addr().unwrap(), address);
    assert_eq!(udp.local_addr().unwrap(), address);
}

fn spawn_udp_tc_tcp_fixture(tcp_answer: Option<(IpAddr, u32)>) -> (SocketAddr, JoinHandle<()>) {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let accept_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < accept_deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        // Winsock inherits the listener's nonblocking mode on accept.
        // The framed fixture below deliberately uses bounded blocking I/O.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        assert_eq!(query.as_slice(), &udp_query[..length]);
        let Some((answer, ttl)) = tcp_answer else {
            return;
        };
        let response = answer_response(&query, answer, ttl);
        stream
            .write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    });
    (address, fixture)
}

#[test]
fn codec_accepts_families_and_rejects_mismatch_malformed_and_cycles() {
    for (family, address) in [
        (QueryFamily::Ipv4, "192.0.2.9".parse().unwrap()),
        (QueryFamily::Ipv6, "2001:db8::9".parse().unwrap()),
    ] {
        let query = build_dns_query("Example.Test.", family, 0x1234).unwrap();
        let response = answer_response(&query.bytes, address, 60);
        let parsed = parse_dns_response(&response, &query).unwrap();
        assert_eq!(parsed.addresses, vec![address]);
        assert_eq!(parsed.ttl, Duration::from_mins(1));
        let mut wrong_id = response.clone();
        wrong_id[1] ^= 1;
        assert_eq!(
            parse_dns_response(&wrong_id, &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
        let mut wrong_question = response.clone();
        let question_type = query.bytes.len() - 4;
        wrong_question[question_type + 1] ^= 1;
        assert_eq!(
            parse_dns_response(&wrong_question, &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
        assert_eq!(
            parse_dns_response(&response[..response.len() - 1], &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
    }
    assert_eq!(
        canonical_domain("https://resolver.test/dns-query").unwrap_err(),
        LookupFailure::InvalidDomain
    );
    assert_eq!(
        canonical_domain("example.test..").unwrap_err(),
        LookupFailure::InvalidDomain
    );
    let query = build_dns_query("example.test", QueryFamily::Ipv4, 9).unwrap();
    let mut response = answer_response(&query.bytes, "192.0.2.1".parse().unwrap(), 1);
    response[12] = 0xc0;
    response[13] = 0x0c;
    assert_eq!(
        parse_dns_response(&response, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn cname_chain_uses_terminal_owner_and_minimum_ttl() {
    let query = build_dns_query("alias.test", QueryFamily::Ipv4, 0x2233).unwrap();
    let terminal = Ipv4Addr::new(192, 0, 2, 31);
    let response = cname_answer_response(&query.bytes, "terminal.test", 30, terminal, 60, None);
    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.addresses, vec![IpAddr::V4(terminal)]);
    assert_eq!(parsed.ttl, Duration::from_secs(30));

    let conflicting = cname_answer_response(
        &query.bytes,
        "terminal.test",
        30,
        terminal,
        60,
        Some(Ipv4Addr::new(192, 0, 2, 99)),
    );
    assert_eq!(
        parse_dns_response(&conflicting, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn cname_multihop_uses_chain_minimum_and_rejects_a_cycle() {
    let query = build_dns_query("first.test", QueryFamily::Ipv4, 0x2244).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query.bytes[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&3_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query.bytes[12..]);
    let mut middle = Vec::new();
    let mut terminal = Vec::new();
    encode_name("middle.test", &mut middle).unwrap();
    encode_name("terminal.test", &mut terminal).unwrap();
    for (owner, target, ttl) in [
        (&[0xc0, 0x0c][..], middle.as_slice(), 30_u32),
        (middle.as_slice(), terminal.as_slice(), 20_u32),
    ] {
        response.extend_from_slice(owner);
        response.extend_from_slice(&5_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&u16::try_from(target.len()).unwrap().to_be_bytes());
        response.extend_from_slice(target);
    }
    append_ipv4_answer(&mut response, &terminal, Ipv4Addr::new(192, 0, 2, 33), 60);
    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.ttl, Duration::from_secs(20));

    let mut cyclic = response;
    cyclic[6..8].copy_from_slice(&3_u16.to_be_bytes());
    cyclic.truncate(cyclic.len() - (terminal.len() + 14));
    cyclic.extend_from_slice(&terminal);
    cyclic.extend_from_slice(&5_u16.to_be_bytes());
    cyclic.extend_from_slice(&1_u16.to_be_bytes());
    cyclic.extend_from_slice(&10_u32.to_be_bytes());
    cyclic.extend_from_slice(&2_u16.to_be_bytes());
    cyclic.extend_from_slice(&[0xc0, 0x0c]);
    assert_eq!(
        parse_dns_response(&cyclic, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn duplicate_terminal_address_keeps_the_shortest_ttl() {
    let query = build_dns_query("duplicate.test", QueryFamily::Ipv4, 0x3344).unwrap();
    let terminal = Ipv4Addr::new(192, 0, 2, 32);
    let mut response = answer_response(&query.bytes, IpAddr::V4(terminal), 60);
    response[6..8].copy_from_slice(&2_u16.to_be_bytes());
    append_ipv4_answer(&mut response, &[0xc0, 0x0c], terminal, 5);

    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.addresses, vec![IpAddr::V4(terminal)]);
    assert_eq!(parsed.ttl, Duration::from_secs(5));
}

enum UdpBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
    },
    AnswerFamily {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    AnswerFamilyMalformedOther {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    Answers {
        addresses: Vec<IpAddr>,
        ttl: u32,
    },
    AnswersByFamily {
        ipv4: Vec<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    Sequence {
        addresses: Vec<IpAddr>,
        ttl: u32,
    },
    Malformed,
    Silent,
    DelayFirst {
        address: IpAddr,
        ttl: u32,
        delay: Duration,
    },
    DelayEvery {
        address: IpAddr,
        ttl: u32,
        delay: Duration,
    },
    WrongSourceThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    WrongIds {
        count: usize,
    },
}

struct UdpFixture {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl UdpFixture {
    fn spawn_at(bind_address: SocketAddr, behavior: UdpBehavior) -> Self {
        let socket = StdUdpSocket::bind(bind_address).unwrap();
        Self::spawn_with_socket(socket, behavior)
    }

    fn spawn(behavior: UdpBehavior) -> Self {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        Self::spawn_with_socket(socket, behavior)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear UDP fixture loop keeps every test behavior wire response auditable"
    )]
    fn spawn_with_socket(socket: StdUdpSocket, behavior: UdpBehavior) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let requests_thread = Arc::clone(&requests);
        let responses_thread = Arc::clone(&responses);
        let stop_thread = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let request_index = requests_thread.fetch_add(1, Ordering::AcqRel);
                let query = &buffer[..length];
                match &behavior {
                    UdpBehavior::Answer { address, ttl } => {
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerFamily {
                        family,
                        address,
                        ttl,
                    } => {
                        let question_type = query.len().saturating_sub(4);
                        if query
                            .get(question_type..question_type + 2)
                            .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                            && socket
                                .send_to(&answer_response(query, *address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerFamilyMalformedOther {
                        family,
                        address,
                        ttl,
                    } => {
                        let question_type = query.len().saturating_sub(4);
                        let response = if query
                            .get(question_type..question_type + 2)
                            .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                        {
                            answer_response(query, *address, *ttl)
                        } else {
                            query[..2].to_vec()
                        };
                        if socket.send_to(&response, peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerByFamily { ipv4, ipv6, ttl } => {
                        let question_type = query.len().saturating_sub(4);
                        let address = match query.get(question_type..question_type + 2) {
                            Some(bytes) if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() => {
                                Some(IpAddr::V4(*ipv4))
                            }
                            Some(bytes) if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() => {
                                Some(IpAddr::V6(*ipv6))
                            }
                            _ => None,
                        };
                        if let Some(address) = address
                            && socket
                                .send_to(&answer_response(query, address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Answers { addresses, ttl } => {
                        if socket
                            .send_to(&answer_response_many(query, addresses, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswersByFamily { ipv4, ipv6, ttl } => {
                        let question_type = query.len().saturating_sub(4);
                        let addresses = match query.get(question_type..question_type + 2) {
                            Some(bytes) if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() => {
                                ipv4.iter().copied().map(IpAddr::V4).collect::<Vec<_>>()
                            }
                            Some(bytes) if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() => {
                                ipv6.iter().copied().map(IpAddr::V6).collect::<Vec<_>>()
                            }
                            _ => Vec::new(),
                        };
                        if !addresses.is_empty()
                            && socket
                                .send_to(&answer_response_many(query, &addresses, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Sequence { addresses, ttl } => {
                        if let Some(address) =
                            addresses.get(request_index.min(addresses.len().saturating_sub(1)))
                            && socket
                                .send_to(&answer_response(query, *address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Malformed => {
                        if socket.send_to(&query[..2], peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Silent => {}
                    UdpBehavior::DelayFirst {
                        address,
                        ttl,
                        delay,
                    } => {
                        if request_index == 0 {
                            thread::sleep(*delay);
                        }
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::DelayEvery {
                        address,
                        ttl,
                        delay,
                    } => {
                        thread::sleep(*delay);
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::WrongSourceThenAnswer { address, ttl } => {
                        let response = answer_response(query, *address, *ttl);
                        let rogue = StdUdpSocket::bind("127.0.0.1:0").unwrap();
                        let _ = rogue.send_to(&response, peer);
                        if socket.send_to(&response, peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::WrongIds { count } => {
                        for offset in 0..*count {
                            let mut response =
                                answer_response(query, "192.0.2.44".parse().unwrap(), 60);
                            let id = u16::from_be_bytes([response[0], response[1]])
                                .wrapping_add(u16::try_from(offset + 1).unwrap());
                            response[..2].copy_from_slice(&id.to_be_bytes());
                            if socket.send_to(&response, peer).is_ok() {
                                responses_thread.fetch_add(1, Ordering::AcqRel);
                            }
                        }
                    }
                }
            }
        });
        Self {
            address,
            requests,
            responses,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for UdpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
        let rebound = StdUdpSocket::bind(self.address).unwrap();
        drop(rebound);
    }
}

#[derive(Clone)]
enum TcpBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
        fragmented: bool,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    AnswerFamily {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    GateFirstAnswer {
        address: IpAddr,
        ttl: u32,
        claimed: Arc<AtomicBool>,
        entered: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    },
    Silent,
    CloseWithoutResponse,
    RawFrame {
        length: u16,
        body: Vec<u8>,
    },
    ShortPrefix,
    AnswerWithTrailingFrame {
        address: IpAddr,
    },
    WrongId {
        address: IpAddr,
    },
    WrongQuestion {
        address: IpAddr,
    },
    Truncated,
}

struct TcpFixture {
    address: SocketAddr,
    accepts: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    queries: Arc<Mutex<Vec<Vec<u8>>>>,
    peer_closes: Arc<AtomicUsize>,
    forced_stops: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl TcpFixture {
    fn spawn(behavior: TcpBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Self::spawn_with_listener(listener, behavior)
    }

    fn spawn_with_udp_sentinel(behavior: TcpBehavior) -> (Self, StdUdpSocket) {
        let (listener, udp_sentinel, _) = bind_udp_tcp_fixture().unwrap();
        udp_sentinel.set_nonblocking(true).unwrap();
        (Self::spawn_with_listener(listener, behavior), udp_sentinel)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear TCP fixture loop keeps every test behavior wire response auditable"
    )]
    fn spawn_with_listener(listener: TcpListener, behavior: TcpBehavior) -> Self {
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let peer_closes = Arc::new(AtomicUsize::new(0));
        let forced_stops = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_thread = Arc::clone(&accepts);
        let responses_thread = Arc::clone(&responses);
        let queries_thread = Arc::clone(&queries);
        let peer_closes_thread = Arc::clone(&peer_closes);
        let forced_stops_thread = Arc::clone(&forced_stops);
        let stop_thread = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_thread.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("configured TCP fixture accept failed: {error}"),
                };
                accepts_thread.fetch_add(1, Ordering::AcqRel);
                let behavior = behavior.clone();
                let responses_thread = Arc::clone(&responses_thread);
                let queries_thread = Arc::clone(&queries_thread);
                let peer_closes_thread = Arc::clone(&peer_closes_thread);
                let forced_stops_thread = Arc::clone(&forced_stops_thread);
                let stop_thread = Arc::clone(&stop_thread);
                workers.push(thread::spawn(move || {
                    let mut stream = stream;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut framed_length = [0_u8; 2];
                    if stream.read_exact(&mut framed_length).is_err() {
                        return;
                    }
                    let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
                    if stream.read_exact(&mut query).is_err() {
                        return;
                    }
                    lock_recover(&queries_thread).push(query.clone());

                    let response = match &behavior {
                        TcpBehavior::Answer { address, ttl, .. } => {
                            Some(answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::AnswerByFamily { ipv4, ipv6, ttl } => {
                            let qtype = query.get(
                                query.len().saturating_sub(4)..query.len().saturating_sub(2),
                            );
                            match qtype {
                                Some(bytes)
                                    if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() =>
                                {
                                    Some(answer_response(&query, IpAddr::V4(*ipv4), *ttl))
                                }
                                Some(bytes)
                                    if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() =>
                                {
                                    Some(answer_response(&query, IpAddr::V6(*ipv6), *ttl))
                                }
                                _ => None,
                            }
                        }
                        TcpBehavior::AnswerFamily {
                            family,
                            address,
                            ttl,
                        } => {
                            let qtype = query.get(
                                query.len().saturating_sub(4)..query.len().saturating_sub(2),
                            );
                            qtype
                                .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                                .then(|| answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::GateFirstAnswer {
                            address,
                            ttl,
                            claimed,
                            entered,
                            release,
                        } => {
                            if !claimed.swap(true, Ordering::AcqRel) {
                                entered.store(true, Ordering::Release);
                                while !release.load(Ordering::Acquire)
                                    && !stop_thread.load(Ordering::Acquire)
                                {
                                    thread::sleep(Duration::from_millis(5));
                                }
                            }
                            Some(answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::Silent => {
                            stream
                                .set_read_timeout(Some(Duration::from_millis(50)))
                                .unwrap();
                            let mut byte = [0_u8; 1];
                            loop {
                                match stream.read(&mut byte) {
                                    Ok(0) => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                        break;
                                    }
                                    Ok(_) => {}
                                    Err(error)
                                        if matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        if stop_thread.load(Ordering::Acquire) {
                                            forced_stops_thread.fetch_add(1, Ordering::AcqRel);
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                        break;
                                    }
                                }
                            }
                            None
                        }
                        TcpBehavior::CloseWithoutResponse => None,
                        TcpBehavior::RawFrame { length, body } => {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                            if stream.write_all(&length.to_be_bytes()).is_err()
                                || stream.write_all(body).is_err()
                            {
                                responses_thread.fetch_sub(1, Ordering::AcqRel);
                            }
                            None
                        }
                        TcpBehavior::ShortPrefix => {
                            let _ = stream.write_all(&[0]);
                            None
                        }
                        TcpBehavior::AnswerWithTrailingFrame { address } => {
                            let response = answer_response(&query, *address, 60);
                            let prefix = u16::try_from(response.len()).unwrap().to_be_bytes();
                            if stream.write_all(&prefix).is_ok()
                                && stream.write_all(&response).is_ok()
                                && stream.write_all(&[0, 0]).is_ok()
                            {
                                responses_thread.fetch_add(1, Ordering::AcqRel);
                                // The client can close after reading the first valid frame.
                                if let Err(error) = stream.shutdown(Shutdown::Write) {
                                    assert_eq!(
                                        error.kind(),
                                        std::io::ErrorKind::NotConnected,
                                        "fixture write shutdown failed: {error}"
                                    );
                                }
                                let mut unexpected_uplink = Vec::new();
                                match stream.read_to_end(&mut unexpected_uplink) {
                                    Ok(_) if unexpected_uplink.is_empty() => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                    }
                                    Err(error)
                                        if !matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) && unexpected_uplink.is_empty() =>
                                    {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                    }
                                    _ => {}
                                }
                            }
                            None
                        }
                        TcpBehavior::WrongId { address } => {
                            let mut response = answer_response(&query, *address, 60);
                            response[1] ^= 1;
                            Some(response)
                        }
                        TcpBehavior::WrongQuestion { address } => {
                            let mut response = answer_response(&query, *address, 60);
                            let question_type = query.len() - 4;
                            response[question_type + 1] ^= 1;
                            Some(response)
                        }
                        TcpBehavior::Truncated => Some(truncated_response(&query)),
                    };
                    let Some(response) = response else {
                        return;
                    };
                    let prefix = u16::try_from(response.len()).unwrap().to_be_bytes();
                    responses_thread.fetch_add(1, Ordering::AcqRel);
                    let sent_ok = if matches!(
                        &behavior,
                        TcpBehavior::Answer {
                            fragmented: true,
                            ..
                        }
                    ) {
                        if stream.write_all(&prefix[..1]).is_err() {
                            false
                        } else {
                            thread::sleep(Duration::from_millis(5));
                            if stream.write_all(&prefix[1..]).is_err() {
                                false
                            } else {
                                let mut complete = true;
                                for chunk in response.chunks(3) {
                                    if stream.write_all(chunk).is_err() {
                                        complete = false;
                                        break;
                                    }
                                }
                                complete
                            }
                        }
                    } else {
                        stream.write_all(&prefix).is_ok()
                            && stream.write_all(&response).is_ok()
                    };
                    if !sent_ok {
                        responses_thread.fetch_sub(1, Ordering::AcqRel);
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            accepts,
            responses,
            queries,
            peer_closes,
            forced_stops,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for TcpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let joined = self.join.take().map(JoinHandle::join);
        let rebound = TcpListener::bind(self.address);
        if !thread::panicking() {
            if let Some(result) = joined {
                result.unwrap();
            }
            drop(rebound.unwrap());
        }
    }
}

fn tcp_local_plan(server: SocketAddr, timeout_ms: u64, disable_cache: bool) -> PreparedDnsPlan {
    let host = match server.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    };
    prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[{{"address":"tcp+local://{}:{}","timeoutMs":{},"disableCache":{}}}]}}"#,
        host,
        server.port(),
        timeout_ms,
        disable_cache,
    ))
    .unwrap()
}

fn remote_tcp_plan(
    server: SocketAddr,
    timeout_ms: u64,
    disable_cache: bool,
) -> PreparedDnsPlan {
    remote_tcp_plan_with_policy(
        server,
        "UseIPv4",
        timeout_ms,
        disable_cache,
        DIRECT_OUTBOUNDS,
        None,
    )
}

fn remote_tcp_plan_with_policy(
    server: SocketAddr,
    query_strategy: &str,
    timeout_ms: u64,
    disable_cache: bool,
    outbounds: &str,
    routing: Option<&str>,
) -> PreparedDnsPlan {
    let dns = format!(
        r#"{{"queryStrategy":"{query_strategy}","servers":[{{"address":"tcp://{server}","queryStrategy":"{query_strategy}","timeoutMs":{timeout_ms},"disableCache":{disable_cache}}}]}}"#,
    );
    prepare_core_dns(&dns, outbounds, routing).unwrap()
}

fn remote_domain_static_plan(
    server: SocketAddr,
    timeout_ms: u64,
    disable_cache: bool,
    outbounds: &str,
    routing: Option<&str>,
) -> PreparedDnsPlan {
    assert!(server.is_ipv4());
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:resolver.test":"{}"}},"servers":[{{"address":"tcp://Resolver.Test.:{}","queryStrategy":"UseIPv4","timeoutMs":{},"disableCache":{}}}]}}"#,
        server.ip(),
        server.port(),
        timeout_ms,
        disable_cache,
    );
    prepare_core_dns(&dns, outbounds, routing).unwrap()
}

fn remote_binding_for_test(
    strategy: RemoteFreedomStrategy,
    outbound_index: usize,
    outbound_tag: &str,
) -> RemoteRouteBinding {
    RemoteRouteBinding {
        authority: "resolver.test".into(),
        port: 5353,
        protocol: RemoteDnsProtocol::Dns,
        literal_endpoint: None,
        routed_endpoint: None,
        matched_rule: true,
        rule_tag: Some("remote-domain".into()),
        outbound_index,
        outbound_tag: outbound_tag.into(),
        strategy,
    }
}

fn wait_for_atomic(counter: &AtomicUsize, expected: usize, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while counter.load(Ordering::Acquire) < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(counter.load(Ordering::Acquire), expected, "{context}");
}

fn wait_for_atomic_value(counter: &AtomicUsize, expected: usize, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while counter.load(Ordering::Acquire) != expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(counter.load(Ordering::Acquire), expected, "{context}");
}

fn wait_for_flag(flag: &AtomicBool, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !flag.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(flag.load(Ordering::Acquire), "{context}");
}

#[derive(Clone, Copy)]
enum DohCertificateProfile {
    ValidIp,
    ValidDomain,
    WrongDnsSan,
    WrongDomainSan,
    ExpiredIp,
}

#[derive(Clone, Copy)]
enum DohAlpnProfile {
    H2,
    Http11,
    None,
}

#[derive(Clone)]
enum DohBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    HoldIpv4AnswerIpv6 {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    HttpStatus(StatusCode),
    FirstHttpStatusThenAnswer {
        status: StatusCode,
        address: IpAddr,
        ttl: u32,
    },
    ResetFirstStreamThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    FirstConnectionGoAwayThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    FirstConnectionEofThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    MissingContentType,
    WrongContentType,
    DuplicateContentType,
    ContentEncoding,
    ContentLengthMismatch,
    OversizedBody,
    OversizedBodyWithoutLength,
    Truncated,
    NotAResponse {
        address: IpAddr,
    },
    ResponseCodeWrongQuestion {
        address: IpAddr,
    },
    WrongId {
        address: IpAddr,
    },
    WrongQuestion {
        address: IpAddr,
    },
    CloseDuringTlsHandshake,
    SilentTlsHandshake,
    SilentH2Settings,
    FirstSilentH2SettingsThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    SilentResponseBody,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DohObservation {
    method: String,
    version: Version,
    authority: Option<String>,
    path_and_query: String,
    content_type: Option<String>,
    accept: Option<String>,
    accept_encoding: Option<String>,
    authorization: Option<String>,
    cookie: Option<String>,
    user_agent: Option<String>,
    content_length: Option<String>,
    body: Vec<u8>,
}

struct DohFixture {
    address: SocketAddr,
    roots: RootCertStore,
    accepts: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    sni_seen: Arc<AtomicBool>,
    sni_names: Arc<Mutex<Vec<Option<String>>>>,
    accept_waits: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    peer_closes: Arc<AtomicUsize>,
    stream_resets: Arc<AtomicUsize>,
    observations: Arc<Mutex<Vec<DohObservation>>>,
    failures: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

#[derive(Clone)]
struct DohServeState {
    active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    sni_seen: Arc<AtomicBool>,
    sni_names: Arc<Mutex<Vec<Option<String>>>>,
    accept_waits: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    peer_closes: Arc<AtomicUsize>,
    stream_resets: Arc<AtomicUsize>,
    observations: Arc<Mutex<Vec<DohObservation>>>,
    stop: Arc<AtomicBool>,
}

impl DohFixture {
    fn spawn(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile(behavior, DohCertificateProfile::ValidIp, DohAlpnProfile::H2)
    }

    fn spawn_domain(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile(
            behavior,
            DohCertificateProfile::ValidDomain,
            DohAlpnProfile::H2,
        )
    }

    fn spawn_domain_on_all_ipv4_loopback(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile_at(
            "0.0.0.0:0".parse().unwrap(),
            behavior,
            DohCertificateProfile::ValidDomain,
            DohAlpnProfile::H2,
        )
    }

    fn spawn_with_profile(
        behavior: DohBehavior,
        certificate_profile: DohCertificateProfile,
        alpn_profile: DohAlpnProfile,
    ) -> Self {
        Self::spawn_with_profile_at(
            "127.0.0.1:0".parse().unwrap(),
            behavior,
            certificate_profile,
            alpn_profile,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear DoH fixture loop keeps every test certificate, ALPN, and wire response behavior auditable"
    )]
    fn spawn_with_profile_at(
        bind_address: SocketAddr,
        behavior: DohBehavior,
        certificate_profile: DohCertificateProfile,
        alpn_profile: DohAlpnProfile,
    ) -> Self {
        let listener = TcpListener::bind(bind_address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (server_config, roots) = doh_test_tls_config(certificate_profile, alpn_profile);
        let accepts = Arc::new(AtomicUsize::new(0));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let tls_handshakes = Arc::new(AtomicUsize::new(0));
        let sni_seen = Arc::new(AtomicBool::new(false));
        let sni_names = Arc::new(Mutex::new(Vec::new()));
        let accept_waits = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let peer_closes = Arc::new(AtomicUsize::new(0));
        let stream_resets = Arc::new(AtomicUsize::new(0));
        let observations = Arc::new(Mutex::new(Vec::new()));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_thread = Arc::clone(&accepts);
        let failures_thread = Arc::clone(&failures);
        let stop_thread = Arc::clone(&stop);
        let serve_state = DohServeState {
            active_connections: Arc::clone(&active_connections),
            tls_handshakes: Arc::clone(&tls_handshakes),
            sni_seen: Arc::clone(&sni_seen),
            sni_names: Arc::clone(&sni_names),
            accept_waits: Arc::clone(&accept_waits),
            streams: Arc::clone(&streams),
            requests: Arc::clone(&requests),
            peer_closes: Arc::clone(&peer_closes),
            stream_resets: Arc::clone(&stream_resets),
            observations: Arc::clone(&observations),
            stop: Arc::clone(&stop),
        };
        let (ready, ready_receiver) = std_mpsc::sync_channel(1);
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TokioTcpListener::from_std(listener).unwrap();
                ready.send(()).unwrap();
                let mut workers = JoinSet::new();
                loop {
                    if stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    tokio::select! {
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((socket, _)) => {
                                    let connection_number =
                                        accepts_thread.fetch_add(1, Ordering::AcqRel) + 1;
                                    serve_state
                                        .active_connections
                                        .fetch_add(1, Ordering::AcqRel);
                                    workers.spawn(serve_doh_connection(
                                        socket,
                                        Arc::clone(&server_config),
                                        behavior.clone(),
                                        connection_number,
                                        serve_state.clone(),
                                    ));
                                }
                                Err(error) => {
                                    lock_recover(&failures_thread).push(format!(
                                        "DoH fixture accept failed: {error}"
                                    ));
                                    break;
                                }
                            }
                        }
                        finished = workers.join_next(), if !workers.is_empty() => {
                            if let Some(Err(error)) = finished
                                && !error.is_cancelled()
                            {
                                lock_recover(&failures_thread).push(format!(
                                    "DoH fixture worker failed: {error}"
                                ));
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
                workers.abort_all();
                while let Some(result) = workers.join_next().await {
                    if let Err(error) = result
                        && !error.is_cancelled()
                    {
                        lock_recover(&failures_thread).push(format!(
                            "DoH fixture worker failed during shutdown: {error}"
                        ));
                    }
                }
            });
        });
        ready_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("DoH fixture runtime did not start within its bound");
        Self {
            address,
            roots,
            accepts,
            active_connections,
            tls_handshakes,
            sni_seen,
            sni_names,
            accept_waits,
            streams,
            requests,
            peer_closes,
            stream_resets,
            observations,
            failures,
            stop,
            join: Some(join),
        }
    }

    fn endpoint_url(&self, suffix: &str) -> String {
        format!("https://{}{suffix}", self.address)
    }

    fn domain_endpoint_url(&self, suffix: &str) -> String {
        format!("https://resolver.test:{}{suffix}", self.address.port())
    }

    fn pool(&self, trust_identity: u64) -> ConfiguredDohPool {
        ConfiguredDohPool::test_roots(self.roots.clone(), trust_identity).unwrap()
    }

    fn pool_with_network(
        &self,
        trust_identity: u64,
        platform: crate::PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> ConfiguredDohPool {
        ConfiguredDohPool::test_roots_with_network(
            self.roots.clone(),
            trust_identity,
            platform,
            network_cancellation,
        )
        .unwrap()
    }

    fn assert_healthy(&self) {
        assert!(
            lock_recover(&self.failures).is_empty(),
            "DoH fixture failures: {:?}",
            lock_recover(&self.failures)
        );
    }
}

struct ActiveDohConnection(Arc<AtomicUsize>);

impl Drop for ActiveDohConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for DohFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take()
            && !thread::panicking()
        {
            join.join().unwrap();
            self.assert_healthy();
        }
    }
}

fn doh_test_tls_config(
    certificate_profile: DohCertificateProfile,
    alpn_profile: DohAlpnProfile,
) -> (Arc<ServerConfig>, RootCertStore) {
    let mut ca_parameters = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_parameters, ca_key).unwrap();

    let names = match certificate_profile {
        DohCertificateProfile::ValidIp | DohCertificateProfile::ExpiredIp => {
            vec!["127.0.0.1".to_owned()]
        }
        DohCertificateProfile::ValidDomain | DohCertificateProfile::WrongDnsSan => {
            vec!["resolver.test".to_owned()]
        }
        DohCertificateProfile::WrongDomainSan => vec!["wrong.test".to_owned()],
    };
    let mut leaf_parameters = CertificateParams::new(names).unwrap();
    leaf_parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    if matches!(certificate_profile, DohCertificateProfile::ExpiredIp) {
        leaf_parameters.not_before = date_time_ymd(2010, 1, 1);
        leaf_parameters.not_after = date_time_ymd(2011, 1, 1);
    }
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_parameters.signed_by(&leaf_key, &ca).unwrap();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut server_config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![leaf.der().clone()], private_key)
    .unwrap();
    server_config.alpn_protocols = match alpn_profile {
        DohAlpnProfile::H2 => vec![b"h2".to_vec()],
        DohAlpnProfile::Http11 => vec![b"http/1.1".to_vec()],
        DohAlpnProfile::None => Vec::new(),
    };
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    (Arc::new(server_config), roots)
}

async fn establish_doh_h2(
    socket: TokioTcpStream,
    server_config: Arc<ServerConfig>,
    behavior: &DohBehavior,
    connection_number: usize,
    state: &DohServeState,
) -> Option<h2::server::Connection<RustlsAsyncStream<ServerConnection>, Bytes>> {
    if matches!(behavior, DohBehavior::CloseDuringTlsHandshake) {
        state.peer_closes.fetch_add(1, Ordering::AcqRel);
        return None;
    }
    if matches!(behavior, DohBehavior::SilentTlsHandshake) {
        drain_until_closed(socket, &state.peer_closes, &state.stop).await;
        return None;
    }
    let connection = ServerConnection::new(server_config).unwrap();
    let mut tls = RustlsAsyncStream::from_server(socket, connection);
    if tls.complete_server_handshake().await.is_err() {
        return None;
    }
    state.tls_handshakes.fetch_add(1, Ordering::AcqRel);
    let requested_server_name = tls.requested_server_name().map(str::to_owned);
    lock_recover(&state.sni_names).push(requested_server_name.clone());
    if requested_server_name.is_some() {
        state.sni_seen.store(true, Ordering::Release);
    }
    if matches!(behavior, DohBehavior::SilentH2Settings)
        || matches!(
            behavior,
            DohBehavior::FirstSilentH2SettingsThenAnswer { .. }
                if connection_number == 1
        )
    {
        drain_until_closed(tls, &state.peer_closes, &state.stop).await;
        return None;
    }
    if tls.negotiated_server_alpn() != Some(b"h2".as_slice()) {
        drain_until_closed(tls, &state.peer_closes, &state.stop).await;
        return None;
    }
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(16 * 1_024);
    let Ok(connection) = builder.handshake::<_, Bytes>(tls).await else {
        state.peer_closes.fetch_add(1, Ordering::AcqRel);
        return None;
    };
    Some(connection)
}

async fn serve_doh_connection(
    socket: TokioTcpStream,
    server_config: Arc<ServerConfig>,
    behavior: DohBehavior,
    connection_number: usize,
    state: DohServeState,
) {
    let _active_connection = ActiveDohConnection(Arc::clone(&state.active_connections));
    let behavior = match behavior {
        DohBehavior::FirstConnectionGoAwayThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionEofThenAnswer { address, ttl }
            if connection_number > 1 =>
        {
            DohBehavior::Answer { address, ttl }
        }
        behavior => behavior,
    };
    let Some(mut connection) =
        establish_doh_h2(socket, server_config, &behavior, connection_number, &state).await
    else {
        return;
    };
    let mut stream_workers = JoinSet::new();
    loop {
        state.accept_waits.fetch_add(1, Ordering::AcqRel);
        tokio::select! {
            accepted = connection.accept() => {
                let Some(Ok((request, respond))) = accepted else {
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                };
                state.streams.fetch_add(1, Ordering::AcqRel);
                if connection_number == 1
                    && matches!(behavior, DohBehavior::FirstConnectionEofThenAnswer { .. })
                {
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                }
                if connection_number == 1
                    && matches!(behavior, DohBehavior::FirstConnectionGoAwayThenAnswer { .. })
                {
                    let mut request_body = request.into_body();
                    loop {
                        let chunk = tokio::select! {
                            data = request_body.data() => data,
                            _ = std::future::poll_fn(|context| {
                                connection.poll_closed(context)
                            }) => None,
                            () = wait_for_stop(&state.stop) => None,
                        };
                        let Some(Ok(chunk)) = chunk else {
                            break;
                        };
                        if request_body
                            .flow_control()
                            .release_capacity(chunk.len())
                            .is_err()
                        {
                            break;
                        }
                    }
                    state.requests.fetch_add(1, Ordering::AcqRel);
                    connection.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                    drop(respond);
                    tokio::select! {
                        _ = std::future::poll_fn(|context| connection.poll_closed(context)) => {}
                        () = wait_for_stop(&state.stop) => {}
                    }
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                }
                spawn_doh_stream_worker(
                    &mut stream_workers,
                    request,
                    respond,
                    &behavior,
                    &state,
                );
            }
            finished = stream_workers.join_next(), if !stream_workers.is_empty() => {
                if let Some(Err(error)) = finished
                    && !error.is_cancelled()
                {
                    panic!("DoH fixture stream worker failed: {error}");
                }
            }
            () = wait_for_stop(&state.stop) => {
                stream_workers.abort_all();
                while stream_workers.join_next().await.is_some() {}
                return;
            }
        }
    }
}

fn spawn_doh_stream_worker(
    workers: &mut JoinSet<()>,
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    behavior: &DohBehavior,
    state: &DohServeState,
) {
    let behavior = behavior.clone();
    let requests = Arc::clone(&state.requests);
    let stream_resets = Arc::clone(&state.stream_resets);
    let observations = Arc::clone(&state.observations);
    let stop = Arc::clone(&state.stop);
    workers.spawn(async move {
        let pending_stream =
            serve_doh_request(request, respond, &behavior, &requests, &observations).await;
        let Some(mut pending_stream) = pending_stream else {
            return;
        };
        tokio::select! {
            reset = std::future::poll_fn(|context| {
                pending_stream.poll_reset(context)
            }) => {
                if reset.is_ok() {
                    stream_resets.fetch_add(1, Ordering::AcqRel);
                }
            }
            () = wait_for_stop(&stop) => {}
        }
    });
}

async fn drain_until_closed<T>(mut stream: T, peer_closes: &AtomicUsize, stop: &AtomicBool)
where
    T: tokio::io::AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    loop {
        tokio::select! {
            read = stream.read(&mut byte) => {
                if !matches!(read, Ok(1)) {
                    peer_closes.fetch_add(1, Ordering::AcqRel);
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(10)) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }
            }
        }
    }
}

struct DohFixtureResponse {
    status: StatusCode,
    content_type: Option<&'static str>,
    duplicate_content_type: bool,
    content_encoding: Option<&'static str>,
    declared_length: Option<usize>,
    omit_content_length: bool,
    body: Vec<u8>,
}

impl DohFixtureResponse {
    fn dns_message() -> Self {
        Self {
            status: StatusCode::OK,
            content_type: Some("application/dns-message"),
            duplicate_content_type: false,
            content_encoding: None,
            declared_length: None,
            omit_content_length: false,
            body: Vec::new(),
        }
    }
}

fn build_doh_fixture_response(
    behavior: &DohBehavior,
    request_number: usize,
    request_body: &[u8],
) -> Option<DohFixtureResponse> {
    let mut response = DohFixtureResponse::dns_message();
    response.body =
        doh_fixture_response_body(behavior, request_number, request_body, &mut response)?;
    Some(response)
}

fn doh_fixture_response_body(
    behavior: &DohBehavior,
    request_number: usize,
    request_body: &[u8],
    response: &mut DohFixtureResponse,
) -> Option<Vec<u8>> {
    Some(match behavior {
        DohBehavior::Answer { address, ttl } => answer_response(request_body, *address, *ttl),
        DohBehavior::AnswerByFamily { ipv4, ipv6, ttl }
        | DohBehavior::HoldIpv4AnswerIpv6 { ipv4, ipv6, ttl } => {
            answer_by_family_response(request_body, *ipv4, *ipv6, *ttl)
        }
        DohBehavior::HttpStatus(value) => {
            response.status = *value;
            answer_response(request_body, "192.0.2.250".parse().unwrap(), 60)
        }
        DohBehavior::FirstHttpStatusThenAnswer {
            status,
            address,
            ttl,
        } => {
            if request_number == 1 {
                response.status = *status;
            }
            answer_response(request_body, *address, *ttl)
        }
        DohBehavior::ResetFirstStreamThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionGoAwayThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionEofThenAnswer { address, ttl }
        | DohBehavior::FirstSilentH2SettingsThenAnswer { address, ttl } => {
            answer_response(request_body, *address, *ttl)
        }
        DohBehavior::MissingContentType => {
            response.content_type = None;
            answer_response(request_body, "192.0.2.247".parse().unwrap(), 60)
        }
        DohBehavior::WrongContentType => {
            response.content_type = Some("application/octet-stream");
            answer_response(request_body, "192.0.2.248".parse().unwrap(), 60)
        }
        DohBehavior::DuplicateContentType => {
            response.duplicate_content_type = true;
            answer_response(request_body, "192.0.2.249".parse().unwrap(), 60)
        }
        DohBehavior::ContentEncoding => {
            response.content_encoding = Some("gzip");
            answer_response(request_body, "192.0.2.251".parse().unwrap(), 60)
        }
        DohBehavior::ContentLengthMismatch => {
            let body = answer_response(request_body, "192.0.2.252".parse().unwrap(), 60);
            response.declared_length = body.len().checked_add(1);
            body
        }
        DohBehavior::OversizedBody => vec![0_u8; usize::from(u16::MAX) + 1],
        DohBehavior::OversizedBodyWithoutLength => {
            response.omit_content_length = true;
            vec![0_u8; usize::from(u16::MAX) + 1]
        }
        DohBehavior::Truncated => truncated_response(request_body),
        DohBehavior::NotAResponse { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[2] &= !0x80;
            body
        }
        DohBehavior::ResponseCodeWrongQuestion { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[3] |= 2;
            let question_type = request_body.len() - 4;
            body[question_type + 1] ^= 1;
            body
        }
        DohBehavior::WrongId { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[1] ^= 1;
            body
        }
        DohBehavior::WrongQuestion { address } => {
            let mut body = answer_response(request_body, *address, 60);
            let question_type = request_body.len() - 4;
            body[question_type + 1] ^= 1;
            body
        }
        DohBehavior::SilentResponseBody => Vec::new(),
        DohBehavior::CloseDuringTlsHandshake
        | DohBehavior::SilentTlsHandshake
        | DohBehavior::SilentH2Settings => return None,
    })
}

async fn serve_doh_request(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    behavior: &DohBehavior,
    requests: &AtomicUsize,
    observations: &Mutex<Vec<DohObservation>>,
) -> Option<h2::SendStream<Bytes>> {
    let (parts, mut body) = request.into_parts();
    let mut request_body = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            return None;
        };
        let chunk_length = chunk.len();
        request_body.extend_from_slice(&chunk);
        if body.flow_control().release_capacity(chunk_length).is_err() {
            return None;
        }
    }
    let request_number = requests.fetch_add(1, Ordering::AcqRel) + 1;
    lock_recover(observations).push(DohObservation {
        method: parts.method.as_str().to_owned(),
        version: parts.version,
        authority: parts.uri.authority().map(ToString::to_string),
        path_and_query: parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), ToString::to_string),
        content_type: header_text(&parts.headers, http::header::CONTENT_TYPE),
        accept: header_text(&parts.headers, http::header::ACCEPT),
        accept_encoding: header_text(&parts.headers, http::header::ACCEPT_ENCODING),
        authorization: header_text(&parts.headers, http::header::AUTHORIZATION),
        cookie: header_text(&parts.headers, http::header::COOKIE),
        user_agent: header_text(&parts.headers, http::header::USER_AGENT),
        content_length: header_text(&parts.headers, http::header::CONTENT_LENGTH),
        body: request_body.clone(),
    });
    if matches!(
        behavior,
        DohBehavior::ResetFirstStreamThenAnswer { .. } if request_number == 1
    ) {
        respond.send_reset(h2::Reason::CANCEL);
        return None;
    }

    let response = build_doh_fixture_response(behavior, request_number, &request_body)?;
    let mut response_builder = Response::builder().status(response.status);
    if !response.omit_content_length {
        response_builder = response_builder.header(
            http::header::CONTENT_LENGTH,
            response.declared_length.unwrap_or(response.body.len()),
        );
    }
    if let Some(content_type) = response.content_type {
        response_builder = response_builder.header(http::header::CONTENT_TYPE, content_type);
    }
    if let Some(content_encoding) = response.content_encoding {
        response_builder =
            response_builder.header(http::header::CONTENT_ENCODING, content_encoding);
    }
    let mut headers = response_builder.body(()).unwrap();
    if response.duplicate_content_type {
        headers.headers_mut().append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/dns-message"),
        );
    }
    let Ok(mut stream) = respond.send_response(headers, false) else {
        return None;
    };
    if matches!(behavior, DohBehavior::SilentResponseBody)
        || matches!(
            behavior,
            DohBehavior::HoldIpv4AnswerIpv6 { .. }
                if doh_question_type(&request_body) == Some(QueryFamily::Ipv4.qtype())
        )
    {
        return Some(stream);
    }
    send_fixture_body(&mut stream, &response.body).await;
    None
}

async fn send_fixture_body(stream: &mut h2::SendStream<Bytes>, body: &[u8]) {
    if body.is_empty() {
        let _ = stream.send_data(Bytes::new(), true);
        return;
    }
    let mut offset = 0;
    while offset < body.len() {
        let wanted = (body.len() - offset).min(16 * 1_024);
        let capacity = if stream.capacity() == 0 {
            stream.reserve_capacity(wanted);
            loop {
                match std::future::poll_fn(|context| stream.poll_capacity(context)).await {
                    Some(Ok(0)) => {}
                    Some(Ok(capacity)) => break capacity.min(wanted),
                    Some(Err(_)) | None => return,
                }
            }
        } else {
            stream.capacity().min(wanted)
        };
        let end = offset + capacity == body.len();
        let data = Bytes::copy_from_slice(&body[offset..offset + capacity]);
        if stream.send_data(data, end).is_err() {
            return;
        }
        offset += capacity;
    }
}

async fn wait_for_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn header_text(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

fn doh_question_type(query: &[u8]) -> Option<u16> {
    let offset = query.len().checked_sub(4)?;
    query
        .get(offset..offset + 2)?
        .try_into()
        .ok()
        .map(u16::from_be_bytes)
}

fn assert_doh_answer(body: &[u8], query: &DnsQuery, expected: IpAddr) {
    assert_eq!(
        parse_dns_response_bounded(body, query, MAX_DOH_RESPONSE_BYTES)
            .unwrap()
            .addresses,
        vec![expected]
    );
}

fn answer_by_family_response(
    query: &[u8],
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    ttl: u32,
) -> Vec<u8> {
    let address = match doh_question_type(query) {
        Some(value) if value == QueryFamily::Ipv6.qtype() => IpAddr::V6(ipv6),
        _ => IpAddr::V4(ipv4),
    };
    answer_response(query, address, ttl)
}

fn remote_doh_plan(
    fixture: &DohFixture,
    suffix: &str,
    timeout_ms: u64,
    disable_cache: bool,
    outbounds: &str,
    routing: Option<&str>,
) -> PreparedDnsPlan {
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[{{"address":"{}","queryStrategy":"UseIPv4","timeoutMs":{timeout_ms},"disableCache":{disable_cache}}}]}}"#,
        fixture.endpoint_url(suffix)
    );
    prepare_core_dns(&dns, outbounds, routing).unwrap()
}

fn remote_domain_doh_static_plan(
    fixture: &DohFixture,
    suffix: &str,
    bootstrap_addresses_json: &str,
    timeout_ms: u64,
    disable_cache: bool,
    outbounds: &str,
    routing: Option<&str>,
) -> PreparedDnsPlan {
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:resolver.test":{bootstrap_addresses_json}}},"servers":[{{"address":"{}","queryStrategy":"UseIPv4","timeoutMs":{timeout_ms},"disableCache":{disable_cache}}}]}}"#,
        fixture.domain_endpoint_url(suffix)
    );
    prepare_core_dns(&dns, outbounds, routing).unwrap()
}

fn remote_domain_doh_root_plan(
    fixture: &DohFixture,
    root: SocketAddr,
    suffix: &str,
    timeout_ms: u64,
) -> PreparedDnsPlan {
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "disableFallbackIfMatch":true,
            "servers":[
                {{
                    "address":"{}",
                    "port":{},
                    "domains":["full:resolver.test"],
                    "skipFallback":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":{timeout_ms}
                }},
                {{
                    "address":"{}",
                    "domains":["domain:domain-doh.test"],
                    "finalQuery":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":{timeout_ms}
                }}
            ]
        }}"#,
        root.ip(),
        root.port(),
        fixture.domain_endpoint_url(suffix),
    );
    prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap()
}

fn remote_domain_doh_tcp_root_plan(
    fixture: &DohFixture,
    root_address: &str,
    timeout_ms: u64,
) -> PreparedDnsPlan {
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "disableFallbackIfMatch":true,
            "servers":[
                {{
                    "address":"{root_address}",
                    "domains":["full:resolver.test"],
                    "skipFallback":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":{timeout_ms}
                }},
                {{
                    "address":"{}",
                    "domains":["domain:domain-doh.test"],
                    "finalQuery":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":{timeout_ms}
                }}
            ]
        }}"#,
        fixture.domain_endpoint_url("/dns-query"),
    );
    prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap()
}

fn spawn_doh_network(
    plan: &PreparedDnsPlan,
    fixture: &DohFixture,
    trust_identity: u64,
) -> ConfiguredNetworkParts {
    spawn_configured_network_with_doh_pool(plan, Some(fixture.pool(trust_identity))).unwrap()
}

fn wait_for_tcp_queries(fixture: &TcpFixture, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while lock_recover(&fixture.queries).len() < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        lock_recover(&fixture.queries).len(),
        expected,
        "configured TCP fixture did not receive every framed query"
    );
}

fn lookup_v4(
    parts: &ConfiguredNetworkParts,
    domain: &str,
) -> Result<Vec<IpAddr>, ResolveError> {
    parts
        .resolver
        .lookup(&DomainName::new(domain).unwrap(), ResolveQuery::IPV4)
}

fn pause_next_publication(
    parts: &ConfiguredNetworkParts,
) -> (std_mpsc::Receiver<()>, std_mpsc::SyncSender<()>) {
    let (reached, reached_receiver) = std_mpsc::sync_channel(1);
    let (release, release_receiver) = std_mpsc::sync_channel(1);
    *lock_recover(&parts.resolver.shared.publication_test_hook) =
        Some(Arc::new(PublicationTestHook {
            reached,
            release: Mutex::new(release_receiver),
        }));
    (reached_receiver, release)
}

fn domain_server_plan(
    root: SocketAddr,
    upstream_port: u16,
    upstream_timeout_ms: u64,
) -> PreparedDnsPlan {
    prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500,"domains":["full:resolver.test"],
                  "skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":{}}}
            ]
        }}"#,
        root.ip(),
        root.port(),
        upstream_port,
        upstream_timeout_ms,
    ))
    .unwrap()
}

fn assert_observed_dns_question(observation: &DohObservation, domain: &str, qtype: u16) {
    assert_eq!(observation.method, "POST");
    assert_eq!(observation.version, Version::HTTP_2);
    assert_eq!(
        observation.content_type.as_deref(),
        Some("application/dns-message")
    );
    assert_eq!(
        observation.accept.as_deref(),
        Some("application/dns-message")
    );
    assert_eq!(observation.accept_encoding, None);
    assert_eq!(observation.authorization, None);
    assert_eq!(observation.cookie, None);
    assert_eq!(observation.user_agent.as_deref(), Some("curl/8.12.1"));
    assert_eq!(
        observation.content_length.as_deref(),
        Some(observation.body.len().to_string().as_str())
    );
    assert_eq!(&observation.body[..2], &[0, 0]);
    assert_eq!(&observation.body[2..4], &0x0100_u16.to_be_bytes());
    assert_eq!(&observation.body[4..6], &1_u16.to_be_bytes());
    let mut cursor = 12;
    assert_eq!(parse_name(&observation.body, &mut cursor).unwrap(), domain);
    assert_eq!(take_u16(&observation.body, &mut cursor).unwrap(), qtype);
    assert_eq!(take_u16(&observation.body, &mut cursor).unwrap(), 1);
    assert_eq!(cursor, observation.body.len());
}

#[test]
fn remote_doh_posts_exact_zero_id_messages_reuses_h2_and_preserves_dns_cache() {
    let answer = "192.0.2.90".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let suffix = "/dns%2Dquery?x=%2F";
    let plan = remote_doh_plan(&fixture, suffix, 3_000, false, DIRECT_OUTBOUNDS, None);
    let parts = spawn_doh_network(&plan, &fixture, 1);

    assert_eq!(
        lookup_v4(&parts, "one.doh.test").unwrap_or_else(|error| {
            panic!(
                "first DoH lookup failed: {error}; accepts={} accept_waits={} streams={} requests={} peer_closes={} failures={:?}",
                fixture.accepts.load(Ordering::Acquire),
                fixture.accept_waits.load(Ordering::Acquire),
                fixture.streams.load(Ordering::Acquire),
                fixture.requests.load(Ordering::Acquire),
                fixture.peer_closes.load(Ordering::Acquire),
                lock_recover(&fixture.failures),
            )
        }),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "one.doh.test").unwrap_or_else(|error| {
            panic!(
                "cached DoH lookup failed: {error}; accepts={} requests={} peer_closes={}",
                fixture.accepts.load(Ordering::Acquire),
                fixture.requests.load(Ordering::Acquire),
                fixture.peer_closes.load(Ordering::Acquire),
            )
        }),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "two.doh.test").unwrap_or_else(|error| {
            panic!(
                "reused DoH lookup failed: {error}; accepts={} accept_waits={} streams={} requests={} peer_closes={}",
                fixture.accepts.load(Ordering::Acquire),
                fixture.accept_waits.load(Ordering::Acquire),
                fixture.streams.load(Ordering::Acquire),
                fixture.requests.load(Ordering::Acquire),
                fixture.peer_closes.load(Ordering::Acquire),
            )
        }),
        vec![answer]
    );
    wait_for_atomic(
        &fixture.requests,
        2,
        "DoH fixture did not receive both uncached requests",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert!(
        !fixture.sni_seen.load(Ordering::Acquire),
        "literal-IP DoH must not serialize an IP address as DNS SNI"
    );
    let observations = lock_recover(&fixture.observations);
    assert_eq!(observations.len(), 2);
    for (observation, domain) in observations.iter().zip(["one.doh.test", "two.doh.test"]) {
        assert_eq!(
            observation.authority.as_deref(),
            Some(fixture.address.to_string().as_str())
        );
        assert_eq!(observation.path_and_query, suffix);
        assert_observed_dns_question(observation, domain, 1);
    }
    drop(observations);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "owner finish did not close the idle DoH H2 connection",
    );
    fixture.assert_healthy();
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.cache_inserts(), 2);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn remote_doh_tcp_uses_the_instance_platform_boundary() {
    let answer = "192.0.2.244".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_doh_plan(&fixture, "/dns-query", 3_000, false, DIRECT_OUTBOUNDS, None);
    let (policy, platform) = recording_platform(&[crate::PlatformNetworkPurpose::DohTcp]);
    let pool = fixture.pool_with_network(201, platform.clone(), CancellationToken::new());
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool)).unwrap();

    assert_eq!(
        lookup_v4(&parts, "platform-doh.test").unwrap(),
        vec![answer]
    );
    let report = parts.owner.finish().unwrap();
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "owner finish did not close the platform-created DoH connection",
    );

    assert_eq!(
        recorded_socket_events(&policy),
        vec![(
            1,
            crate::PlatformNetworkPurpose::DohTcp,
            crate::PlatformSocketKind::Tcp,
            crate::PlatformAddressFamily::Ipv4,
        )]
    );
    let platform_report = platform.report();
    assert_eq!(platform_report.sockets_created(), 1);
    assert_eq!(platform_report.policy_calls(), 1);
    assert_eq!(platform_report.sockets_protected(), 1);
    assert_eq!(platform_report.sockets_bound(), 1);
    assert_eq!(platform_report.connects_started(), 1);
    assert_eq!(platform_report.connects_completed(), 1);
    assert_eq!(platform_report.failures(), 0);
    assert_eq!(report.configured_tcp_connects(), 1);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_routes_once_uses_dns_sni_and_fails_over_only_before_body() {
    let answer = "192.0.2.190".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let routing = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"direct"},
        {"type":"field","network":"tcp","ip":["127.0.0.1/32"],"outboundTag":"blocked"}
    ]}"#;
    let suffix = "/dns%2Dquery?x=%2F";
    let plan = remote_domain_doh_static_plan(
        &fixture,
        suffix,
        r#"["127.0.0.2","127.0.0.1"]"#,
        3_000,
        false,
        outbounds,
        Some(routing),
    );
    let pool = fixture.pool(101);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(lookup_v4(&parts, "domain-doh.test").unwrap(), vec![answer]);
    wait_for_atomic(
        &fixture.requests,
        1,
        "Domain DoH fixture did not receive the request",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(pool.test_slot_count(), 1);
    assert_eq!(
        lock_recover(&fixture.sni_names).as_slice(),
        &[Some("resolver.test".to_owned())]
    );
    let observations = lock_recover(&fixture.observations);
    assert_eq!(observations.len(), 1);
    assert_eq!(
        observations[0].authority.as_deref(),
        Some(format!("resolver.test:{}", fixture.address.port()).as_str())
    );
    assert_eq!(observations[0].path_and_query, suffix);
    assert_observed_dns_question(&observations[0], "domain-doh.test", 1);
    drop(observations);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "Domain DoH owner finish did not close its exact H2 connection",
    );
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.endpoint_failovers(), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_zero_ttl_bootstrap_retires_each_exact_generation() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 0,
    });
    let answer = "192.0.2.191".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let pool = fixture.pool(102);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    for (round, domain) in ["one.domain-doh.test", "two.domain-doh.test"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![answer]);
        wait_for_atomic_value(
            &fixture.peer_closes,
            round + 1,
            "zero-TTL Domain DoH generation was not closed before publication",
        );
        assert_eq!(pool.test_slot_count(), 0);
    }
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(
        lock_recover(&fixture.sni_names).as_slice(),
        &[
            Some("resolver.test".to_owned()),
            Some("resolver.test".to_owned()),
        ]
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.endpoint_rebinds(), 0);
    assert_eq!(report.configured_tcp_connects(), 2);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_reuses_a_positive_bootstrap_cache_hit() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.196".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let pool = fixture.pool(109);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    for domain in [
        "first-cache-hit.domain-doh.test",
        "second-cache-hit.domain-doh.test",
    ] {
        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![answer]);
    }
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_disable_cache_requeries_with_bounded_pool() {
    let answer = "192.0.2.200".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_static_plan(
        &fixture,
        "/dns-query",
        r#""127.0.0.1""#,
        2_000,
        true,
        DIRECT_OUTBOUNDS,
        None,
    );
    let pool = fixture.pool(113);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "disable-cache.domain-doh.test").unwrap(),
            vec![answer]
        );
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.peer_closes.load(Ordering::Acquire), 0);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.peer_closes,
        1,
        "Domain DoH disableCache owner finish did not close its reused connection",
    );
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    fixture.assert_healthy();
}

#[test]
fn literal_doh_root_bootstraps_remote_domain_doh_without_system_resolution() {
    let root = DohFixture::spawn(DohBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.197".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "disableFallbackIfMatch":true,
            "servers":[
                {{
                    "address":"{}",
                    "domains":["full:resolver.test"],
                    "skipFallback":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":2000
                }},
                {{
                    "address":"{}",
                    "domains":["domain:domain-doh.test"],
                    "finalQuery":true,
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":2000
                }}
            ]
        }}"#,
        root.endpoint_url("/dns-query"),
        fixture.domain_endpoint_url("/dns-query"),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let mut roots = root.roots.clone();
    roots.roots.extend(fixture.roots.roots.iter().cloned());
    let pool = ConfiguredDohPool::test_roots(roots, 110).unwrap();
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(
        lookup_v4(&parts, "rooted.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert!(!root.sni_seen.load(Ordering::Acquire));
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(
        lock_recover(&fixture.sni_names).as_slice(),
        &[Some("resolver.test".to_owned())]
    );
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.configured_tcp_connects(), 2);
    root.assert_healthy();
    fixture.assert_healthy();
}

#[test]
fn tcp_local_and_remote_tcp_literal_roots_bootstrap_remote_domain_doh() {
    for (trust_identity, scheme) in [(117, "tcp+local"), (118, "tcp")] {
        let root = TcpFixture::spawn(TcpBehavior::Answer {
            address: "127.0.0.1".parse().unwrap(),
            ttl: 60,
            fragmented: true,
        });
        let answer = "192.0.2.202".parse().unwrap();
        let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
            address: answer,
            ttl: 60,
        });
        let root_address = format!("{scheme}://{}", root.address);
        let plan = remote_domain_doh_tcp_root_plan(&fixture, &root_address, 2_000);
        let pool = fixture.pool(trust_identity);
        let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

        assert_eq!(
            lookup_v4(&parts, "tcp-root.domain-doh.test").unwrap(),
            vec![answer],
            "{scheme}"
        );
        wait_for_tcp_queries(&root, 1);
        assert_eq!(root.accepts.load(Ordering::Acquire), 1, "{scheme}");
        assert_eq!(fixture.requests.load(Ordering::Acquire), 1, "{scheme}");
        assert_eq!(pool.test_slot_count(), 1, "{scheme}");

        let report = parts.owner.finish().unwrap();
        assert_eq!(pool.test_slot_count(), 0, "{scheme}");
        assert_eq!(report.bootstrap_cache_inserts(), 1, "{scheme}");
        fixture.assert_healthy();
    }
}

#[test]
fn remote_domain_doh_dual_family_shares_one_exact_connection_identity() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 198);
    let ipv6 = "2001:db8::198".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::AnswerByFamily {
        ipv4,
        ipv6,
        ttl: 60,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIP",
            "hosts":{{"full:resolver.test":"127.0.0.1"}},
            "servers":[{{
                "address":"{}",
                "queryStrategy":"UseIP",
                "timeoutMs":2000
            }}]
        }}"#,
        fixture.domain_endpoint_url("/dns-query"),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let pool = fixture.pool(111);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("dual.domain-doh.test").unwrap(),
                ResolveQuery::BOTH,
            )
            .unwrap(),
        vec![IpAddr::V4(ipv4), IpAddr::V6(ipv6)]
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.streams.load(Ordering::Acquire), 2);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_bootstrap_ttl_caps_answer_and_retires_same_ip_generation() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 1,
    });
    let answer = "192.0.2.192".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 3_000);
    let pool = fixture.pool(103);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(
        lookup_v4(&parts, "ttl-cap.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(pool.test_slot_count(), 1);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);

    thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        lookup_v4(&parts, "ttl-cap.domain-doh.test").unwrap(),
        vec![answer]
    );
    wait_for_atomic_value(
        &fixture.peer_closes,
        1,
        "same-IP refresh did not retire the exact previous generation",
    );
    assert_eq!(pool.test_slot_count(), 1);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(root.requests.load(Ordering::Acquire), 2);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.peer_closes,
        2,
        "owner finish did not retire the replacement generation",
    );
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
    assert_eq!(report.endpoint_rebinds(), 0);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_successful_ip_rebind_closes_old_and_keeps_replacement() {
    let root = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 1,
    });
    let answer = "192.0.2.194".parse().unwrap();
    let fixture = DohFixture::spawn_domain_on_all_ipv4_loopback(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 3_000);
    let pool = fixture.pool(112);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(
        lookup_v4(&parts, "before-rebind.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(pool.test_slot_count(), 1);
    thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        lookup_v4(&parts, "after-rebind.domain-doh.test").unwrap(),
        vec![answer]
    );
    wait_for_atomic_value(
        &fixture.peer_closes,
        1,
        "successful Domain DoH rebind did not close the previous generation",
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    wait_for_atomic_value(
        &fixture.active_connections,
        1,
        "successful Domain DoH rebind did not finish joining the old connection",
    );
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.peer_closes,
        2,
        "owner finish did not close the successful rebind replacement",
    );
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.endpoint_rebinds(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
    fixture.assert_healthy();
}

#[test]
fn failed_remote_domain_doh_rebind_retires_old_and_tentative_generations() {
    let root = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 1,
    });
    let answer = "192.0.2.195".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 500);
    let pool = fixture.pool(108);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    assert_eq!(
        lookup_v4(&parts, "first.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(pool.test_slot_count(), 1);
    thread::sleep(Duration::from_millis(1_100));
    assert!(lookup_v4(&parts, "failed.domain-doh.test").is_err());
    wait_for_atomic_value(
        &fixture.peer_closes,
        1,
        "failed rebind did not close the previously published generation",
    );
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(root.requests.load(Ordering::Acquire), 2);

    let report = parts.owner.finish().unwrap();
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    fixture.assert_healthy();
}

#[test]
fn cancelling_fresh_remote_domain_doh_retires_socket_and_unpublished_generation() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let fixture = DohFixture::spawn_domain(DohBehavior::SilentResponseBody);
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let pool = fixture.pool(104);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel.domain-doh.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    wait_for_atomic(
        &fixture.requests,
        1,
        "fresh Domain DoH request body was not observed before cancellation",
    );

    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "fresh Domain DoH cancellation left its physical socket active",
    );
    assert_eq!(pool.test_slot_count(), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
    fixture.assert_healthy();
}

#[test]
fn cancel_at_remote_domain_doh_publication_retires_the_completed_tentative_generation() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.196".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let pool = fixture.pool(109);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("publication.domain-doh.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(3))
        .expect("Domain DoH lookup did not reach its publication gate");

    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(lookup.join().unwrap().is_err());
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "cancelled Domain DoH publication left the completed generation active",
    );
    assert_eq!(pool.test_slot_count(), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
    fixture.assert_healthy();
}

#[test]
fn abandoned_remote_domain_doh_publication_retires_exactly_then_owner_continues() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.198".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 500);
    let pool = fixture.pool(110);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("abandoned.domain-doh.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(3))
        .expect("Domain DoH lookup did not reach its publication gate");
    assert_eq!(pool.test_slot_count(), 1);

    let error = lookup.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("deadline"), "{error}");
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    publication_release.send(()).unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "abandoned Domain DoH publication retained its tentative connection",
    );
    assert_eq!(pool.test_slot_count(), 0);

    assert_eq!(
        lookup_v4(&parts, "after-abandon.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert!(report.timeouts() >= 1);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_never_replays_or_falls_back_after_body_commit() {
    let fixture =
        DohFixture::spawn_domain(DohBehavior::HttpStatus(StatusCode::SERVICE_UNAVAILABLE));
    let fallback = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.250".parse().unwrap(),
        ttl: 60,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "hosts":{{"full:resolver.test":["127.0.0.1","127.0.0.2"]}},
            "servers":[
                {{
                    "address":"{}",
                    "domains":["full:post-body.domain-doh.test"],
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":2000
                }},
                {{
                    "address":"{}",
                    "port":{},
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":2000
                }}
            ]
        }}"#,
        fixture.domain_endpoint_url("/dns-query"),
        fallback.address.ip(),
        fallback.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let pool = fixture.pool(105);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    let error = lookup_v4(&parts, "post-body.domain-doh.test").unwrap_err();
    assert!(
        error.to_string().contains("cannot safely replay"),
        "{error}"
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fallback.requests.load(Ordering::Acquire), 0);

    let report = parts.owner.finish().unwrap();
    assert_eq!(report.endpoint_failovers(), 0);
    assert_eq!(report.policy_fallbacks(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(pool.test_slot_count(), 0);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_post_body_failure_retires_tentative_generation_then_recovers() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.199".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::FirstHttpStatusThenAnswer {
        status: StatusCode::SERVICE_UNAVAILABLE,
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let pool = fixture.pool(111);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    let error = lookup_v4(&parts, "first-post-body.domain-doh.test").unwrap_err();
    assert!(
        error.to_string().contains("cannot safely replay"),
        "{error}"
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "post-body failure retained its tentative Domain DoH connection",
    );
    assert_eq!(pool.test_slot_count(), 0);

    assert_eq!(
        lookup_v4(&parts, "after-post-body.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_body_deadline_never_falls_back_to_another_nameserver() {
    let fixture = DohFixture::spawn_domain(DohBehavior::SilentResponseBody);
    let fallback = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.251".parse().unwrap(),
        ttl: 60,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "hosts":{{"full:resolver.test":"127.0.0.1"}},
            "servers":[
                {{
                    "address":"{}",
                    "domains":["full:body-deadline.domain-doh.test"],
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":750
                }},
                {{
                    "address":"{}",
                    "port":{},
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":2000
                }}
            ]
        }}"#,
        fixture.domain_endpoint_url("/dns-query"),
        fallback.address.ip(),
        fallback.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let pool = fixture.pool(108);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    let error = lookup_v4(&parts, "body-deadline.domain-doh.test").unwrap_err();
    assert!(
        error.to_string().contains("cannot safely replay"),
        "{error}"
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fallback.requests.load(Ordering::Acquire), 0);

    let report = parts.owner.finish().unwrap();
    assert_eq!(report.endpoint_failovers(), 0);
    assert_eq!(report.policy_fallbacks(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(pool.test_slot_count(), 0);
    fixture.assert_healthy();
}

#[test]
fn remote_domain_doh_rejects_wrong_or_ip_only_san_before_any_http_request() {
    for (trust_identity, certificate_profile, domain) in [
        (
            106,
            DohCertificateProfile::WrongDomainSan,
            "wrong-san.domain-doh.test",
        ),
        (
            114,
            DohCertificateProfile::ValidIp,
            "ip-only-san.domain-doh.test",
        ),
    ] {
        let fixture = DohFixture::spawn_with_profile(
            DohBehavior::Answer {
                address: "192.0.2.193".parse().unwrap(),
                ttl: 60,
            },
            certificate_profile,
            DohAlpnProfile::H2,
        );
        let plan = remote_domain_doh_static_plan(
            &fixture,
            "/dns-query",
            r#""127.0.0.1""#,
            2_000,
            false,
            DIRECT_OUTBOUNDS,
            None,
        );
        let pool = fixture.pool(trust_identity);
        let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

        assert!(lookup_v4(&parts, domain).is_err());
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
        assert_eq!(pool.test_slot_count(), 0);
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.configured_tcp_queries(), 1);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        fixture.assert_healthy();
    }
}

#[test]
fn remote_domain_doh_rejects_non_h2_alpn_before_any_http_request() {
    for (trust_identity, alpn_profile) in
        [(115, DohAlpnProfile::Http11), (116, DohAlpnProfile::None)]
    {
        let fixture = DohFixture::spawn_with_profile(
            DohBehavior::Answer {
                address: "192.0.2.201".parse().unwrap(),
                ttl: 60,
            },
            DohCertificateProfile::ValidDomain,
            alpn_profile,
        );
        let plan = remote_domain_doh_static_plan(
            &fixture,
            "/dns-query",
            r#""127.0.0.1""#,
            2_000,
            false,
            DIRECT_OUTBOUNDS,
            None,
        );
        let pool = fixture.pool(trust_identity);
        let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

        assert!(lookup_v4(&parts, "alpn.domain-doh.test").is_err());
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
        assert_eq!(pool.test_slot_count(), 0);
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.configured_tcp_failures(), 1);
        fixture.assert_healthy();
    }
}

#[test]
fn remote_domain_doh_blocked_logical_route_has_zero_bootstrap_or_connect_side_effects() {
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: "192.0.2.194".parse().unwrap(),
        ttl: 60,
    });
    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let routing = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"blocked"}
    ]}"#;
    let plan = remote_domain_doh_static_plan(
        &fixture,
        "/dns-query",
        r#""127.0.0.1""#,
        2_000,
        false,
        outbounds,
        Some(routing),
    );
    let pool = fixture.pool(107);
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();

    let error = lookup_v4(&parts, "blocked.domain-doh.test").unwrap_err();
    assert!(error.to_string().contains("blocked"), "{error}");
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert_eq!(pool.test_slot_count(), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.bootstrap_lookups(), 0);
    assert_eq!(report.configured_tcp_connects(), 0);
    fixture.assert_healthy();
}

#[test]
fn remote_doh_dual_family_multiplexes_one_generation_with_exact_questions() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 99);
    let ipv6 = "2001:db8::99".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::AnswerByFamily {
        ipv4,
        ipv6,
        ttl: 60,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIP",
            "servers":[{{"address":"{}","queryStrategy":"UseIP","timeoutMs":3000}}]
        }}"#,
        fixture.endpoint_url("/dns-query?dual=1")
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_doh_network(&plan, &fixture, 40);

    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("dual.doh.test").unwrap(),
                ResolveQuery::BOTH,
            )
            .unwrap(),
        vec![IpAddr::V4(ipv4), IpAddr::V6(ipv6)]
    );
    wait_for_atomic(
        &fixture.requests,
        2,
        "dual-family DoH did not publish both request bodies",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.streams.load(Ordering::Acquire), 2);
    assert!(!fixture.sni_seen.load(Ordering::Acquire));
    let observations = lock_recover(&fixture.observations);
    let mut qtypes = observations
        .iter()
        .map(|observation| {
            assert_eq!(observation.path_and_query, "/dns-query?dual=1");
            assert_observed_dns_question(
                observation,
                "dual.doh.test",
                doh_question_type(&observation.body).unwrap(),
            );
            doh_question_type(&observation.body).unwrap()
        })
        .collect::<Vec<_>>();
    qtypes.sort_unstable();
    assert_eq!(
        qtypes,
        vec![QueryFamily::Ipv4.qtype(), QueryFamily::Ipv6.qtype()]
    );
    drop(observations);

    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "dual-family DoH owner left its shared generation active",
    );
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.cache_inserts(), 2);
}

#[test]
fn remote_doh_zero_ttl_and_disable_cache_requery_without_reconnecting() {
    for (index, ttl, disable_cache, domain) in [
        (41_u64, 0_u32, false, "zero-ttl.doh.test"),
        (42, 60, true, "disabled-cache.doh.test"),
    ] {
        let answer = "192.0.2.100".parse().unwrap();
        let fixture = DohFixture::spawn(DohBehavior::Answer {
            address: answer,
            ttl,
        });
        let plan = remote_doh_plan(
            &fixture,
            "/dns-query",
            3_000,
            disable_cache,
            DIRECT_OUTBOUNDS,
            None,
        );
        let parts = spawn_doh_network(&plan, &fixture, index);

        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![answer]);
        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![answer]);
        wait_for_atomic(
            &fixture.requests,
            2,
            "uncacheable DoH answer did not reach the wire twice",
        );
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        let report = parts.owner.finish().unwrap();
        wait_for_atomic_value(
            &fixture.active_connections,
            0,
            "uncacheable DoH owner left its reusable connection active",
        );
        assert_eq!(report.configured_tcp_queries(), 2);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.cache_inserts(), 0);
        assert_eq!(report.cache_hits(), 0);
    }
}

#[test]
fn dropped_doh_establishment_releases_exact_slot_and_aborts_driver() {
    let answer = "192.0.2.96".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::FirstSilentH2SettingsThenAnswer {
        address: answer,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let pool = DohConnectionPool::<u64>::test_roots(fixture.roots.clone(), 40).unwrap();
    let query = build_dns_query("reservation.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(async {
        let first_pool = pool.clone();
        let first_endpoint = endpoint.clone();
        let first_query = query.bytes.clone();
        let routed_endpoint = fixture.address;
        let first = tokio::spawn(async move {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(first_pool.query(
                7,
                &first_endpoint,
                routed_endpoint,
                &first_query,
                Instant::now() + Duration::from_secs(5),
                cancellation,
            ))
            .await
        });
        let accept_deadline = Instant::now() + Duration::from_secs(4);
        while fixture.accepts.load(Ordering::Acquire) < 1 && Instant::now() < accept_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            fixture.accepts.load(Ordering::Acquire) != 0 || !first.is_finished(),
            "first dropped-establishment query completed before connect: {:?}",
            first.await
        );
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let (_cancellation_sender, cancellation) = watch::channel(false);
        let result = Box::pin(pool.query(
            7,
            &endpoint,
            fixture.address,
            &query.bytes,
            Instant::now() + Duration::from_secs(2),
            cancellation,
        ))
        .await;
        pool.shutdown().await;
        result
    });

    let result = result.unwrap();
    let parsed =
        parse_dns_response_bounded(&result.body, &query, MAX_DOH_RESPONSE_BYTES).unwrap();
    assert_eq!(parsed.addresses, vec![answer]);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "dropped DoH establishment left an active socket or H2 server task",
    );
    assert!(
        fixture.peer_closes.load(Ordering::Acquire) >= 1,
        "the dropped DoH generation must close at the peer"
    );
}

#[test]
fn passive_doh_retirement_survives_replacement_failure_as_generation_evidence() {
    let answer = "192.0.2.102".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let routed_endpoint = fixture.address;
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let query = build_dns_query("passive-retire.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 44).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let first = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                routed_endpoint,
                &query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap();
    let generation = first.connection_generation;
    assert_eq!(first.new_connections, 1);
    assert_eq!(
        pool.test_invalidate_ready_sender(&1),
        Some(generation),
        "test precondition did not invalidate the exact ready generation"
    );
    drop(fixture);

    let failure = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                routed_endpoint,
                &query.bytes,
                Instant::now() + Duration::from_millis(500),
                cancellation,
            ))
            .await
        })
        .unwrap_err();
    runtime.block_on(pool.shutdown());
    assert!(
        matches!(
            failure.failure,
            DohFailure::Tcp | DohFailure::DeadlineExceeded
        ),
        "replacement failure must retain its concrete connect/deadline cause"
    );
    assert_eq!(
        failure.retirements,
        Some(crate::configured_doh::DohRetirementHistory {
            first: generation,
            last: generation,
        })
    );
    assert_eq!(failure.new_connections, 0);
}

#[test]
fn dual_family_doh_rejects_crossed_or_retired_connection_generations() {
    let v4 = "192.0.2.98".parse().unwrap();
    let v6 = "2001:db8::98".parse().unwrap();
    let crossed = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(7)),
        FamilyResult::success(vec![v6], None, None, Some(8)),
    );
    assert_eq!(
        crossed.result.unwrap_err(),
        LookupFailure::DohGenerationMismatch
    );
    assert!(crossed.cache_actions.is_empty());

    let retired = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(9)),
        FamilyResult {
            requested: true,
            result: Err(LookupFailure::DohRetiredGenerations { first: 9, last: 11 }),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        },
    );
    assert_eq!(
        retired.result.unwrap_err(),
        LookupFailure::DohRetiredGenerations { first: 9, last: 11 }
    );
    assert!(retired.cache_actions.is_empty());

    let displaced = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(12)),
        FamilyResult {
            requested: true,
            result: Err(LookupFailure::DohRetiredGenerations { first: 9, last: 11 }),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        },
    );
    assert_eq!(
        displaced.result.unwrap_err(),
        LookupFailure::DohRetiredGenerations { first: 9, last: 11 }
    );
    assert!(displaced.cache_actions.is_empty());

    let coherent = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(10)),
        FamilyResult::success(vec![v6], None, None, Some(10)),
    );
    assert_eq!(coherent.result.unwrap(), vec![v4, v6]);
}

#[test]
fn domain_doh_prebody_retirement_preserves_replay_evidence() {
    let v4 = "192.0.2.98".parse().unwrap();
    let v6 = "2001:db8::98".parse().unwrap();
    let crossed_domain = enforce_domain_doh_replay_boundary(
        EndpointFailover::DohPreBodyOnly,
        combine_family_results(
            FamilyResult::success(vec![v4], None, None, Some(7)),
            FamilyResult::success(vec![v6], None, None, Some(8)),
        ),
    );
    assert_eq!(
        crossed_domain.result.unwrap_err(),
        LookupFailure::DohReplayUnsafe
    );
    assert!(crossed_domain.cache_actions.is_empty());

    let domain_retirement = map_domain_doh_failure(
        LookupFailure::Network,
        DohEndpointRetry::AlternateEndpointPreBody,
        Some(DohRetirementHistory {
            first: 13,
            last: 13,
        }),
    );
    assert_eq!(
        domain_retirement,
        LookupFailure::DohDomainPreBodyRetirement {
            first: 13,
            last: 13,
        }
    );
    let domain_retired_sibling = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(13)),
        FamilyResult::failure(domain_retirement),
    );
    assert_eq!(
        domain_retired_sibling.result.unwrap_err(),
        LookupFailure::DohReplayUnsafe
    );
    assert!(domain_retired_sibling.cache_actions.is_empty());

    let pre_body_only = combine_family_results(
        FamilyResult::failure(domain_retirement),
        FamilyResult::not_requested(),
    );
    assert_eq!(
        pre_body_only.result.unwrap_err(),
        LookupFailure::DohAlternateEndpoint
    );
    let dual_pre_body = combine_family_results(
        FamilyResult::failure(domain_retirement),
        FamilyResult::failure(LookupFailure::DohAlternateEndpoint),
    );
    assert_eq!(
        dual_pre_body.result.unwrap_err(),
        LookupFailure::DohAlternateEndpoint
    );
    let cached_sibling = combine_family_results(
        FamilyResult::success(vec![v4], None, None, None),
        FamilyResult::failure(domain_retirement),
    );
    assert_eq!(cached_sibling.result.unwrap(), vec![v4]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "linear pool-key matrix keeps every URL, binding, generation, trust, and policy partition visible"
)]
fn doh_pool_identity_partitions_url_binding_generation_trust_and_policy() {
    let endpoint =
        prepare_doh_endpoint("https://192.0.2.108:8443/dns-query?profile=one", 0).unwrap();
    let alternate_endpoint =
        prepare_doh_endpoint("https://192.0.2.108:8443/dns-query?profile=two", 0).unwrap();
    let binding = RemoteRouteBinding {
        authority: "192.0.2.108".into(),
        port: 8443,
        protocol: RemoteDnsProtocol::Https,
        literal_endpoint: endpoint.literal_socket(),
        routed_endpoint: endpoint.literal_socket(),
        matched_rule: false,
        rule_tag: None,
        outbound_index: 0,
        outbound_tag: "direct".into(),
        strategy: RemoteFreedomStrategy::AsIs,
    };
    let mut alternate_binding = binding.clone();
    alternate_binding.outbound_index = 1;
    alternate_binding.outbound_tag = "alternate".into();
    let identity =
        |endpoint: PreparedDohEndpoint, remote_binding, endpoint_generation, trust| {
            let selected_endpoint = endpoint.literal_socket().unwrap();
            DohExecutionIdentity {
                server_index: 0,
                endpoint,
                selected_endpoint,
                routed_endpoint: selected_endpoint,
                remote_binding,
                endpoint_generation,
                source: DohEndpointSourceIdentity::Literal,
                trust,
            }
        };
    let base = identity(
        endpoint.clone(),
        binding.clone(),
        EndpointGeneration::IMMUTABLE,
        DohTrustIdentity::Test(1),
    );
    let mut keys = HashSet::new();
    keys.insert(DohConnectionKey {
        execution: base.clone(),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            alternate_endpoint,
            binding.clone(),
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint.clone(),
            alternate_binding,
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint.clone(),
            binding.clone(),
            EndpointGeneration(7),
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint,
            binding,
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(2),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: base.clone(),
        policy_id: 2,
        resolver_scope: None,
    });
    let mut selected = base.clone();
    selected.selected_endpoint = "192.0.2.109:8443".parse().unwrap();
    keys.insert(DohConnectionKey {
        execution: selected,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut routed = base.clone();
    routed.routed_endpoint = "127.0.0.2:8443".parse().unwrap();
    keys.insert(DohConnectionKey {
        execution: routed,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut server = base.clone();
    server.server_index = 1;
    keys.insert(DohConnectionKey {
        execution: server,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut source = base;
    source.source = DohEndpointSourceIdentity::StaticHosts;
    keys.insert(DohConnectionKey {
        execution: source,
        policy_id: 1,
        resolver_scope: None,
    });
    assert_eq!(keys.len(), 10);
}

#[test]
fn remote_doh_blackhole_route_is_a_zero_connect_sentinel() {
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: "192.0.2.91".parse().unwrap(),
        ttl: 60,
    });
    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let routing = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","ip":["127.0.0.1/32"],"outboundTag":"blocked"}
    ]}"#;
    let plan = remote_doh_plan(&fixture, "/dns-query", 500, false, outbounds, Some(routing));
    let parts = spawn_doh_network(&plan, &fixture, 2);
    let error = lookup_v4(&parts, "blocked.doh.test").unwrap_err();
    assert!(error.to_string().contains("blocked"), "{error}");
    let report = parts.owner.finish().unwrap();

    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.remote_tcp_blocked(), 1);
    assert_eq!(report.configured_tcp_queries(), 0);
    assert_eq!(report.configured_tcp_connects(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_doh_unknown_route_tag_is_a_zero_connect_sentinel() {
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: "192.0.2.106".parse().unwrap(),
        ttl: 60,
    });
    let routing = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","ip":["127.0.0.1/32"],"outboundTag":"missing"}
    ]}"#;
    let plan = remote_doh_plan(
        &fixture,
        "/dns-query",
        500,
        false,
        DIRECT_OUTBOUNDS,
        Some(routing),
    );
    let parts = spawn_doh_network(&plan, &fixture, 49);

    assert!(lookup_v4(&parts, "unknown-route.doh.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(fixture.tls_handshakes.load(Ordering::Acquire), 0);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.configured_tcp_queries(), 0);
    assert_eq!(report.configured_tcp_connects(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_doh_rejects_proxy_outbound_before_runtime_start() {
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: "192.0.2.107".parse().unwrap(),
        ttl: 60,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        fixture.endpoint_url("/dns-query")
    );
    let outbounds = r#"[{
        "protocol":"vless","tag":"proxy",
        "settings":{
            "address":"proxy.example","port":443,
            "id":"00000000-0000-0000-0000-000000000001",
            "encryption":"none"
        }
    }]"#;
    assert_eq!(
        prepare_core_dns(&dns, outbounds, None).unwrap_err(),
        ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDispatcher
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(fixture.tls_handshakes.load(Ordering::Acquire), 0);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
}

#[test]
fn tun_doh_requires_an_explicit_freedom_route_with_vless_application_outbounds() {
    let dns = r#"{"queryStrategy":"UseIPv4","servers":[{"address":"https://203.0.113.80:52487/dns-query","queryStrategy":"UseIPv4"}]}"#;
    let outbounds = r#"[
        {"protocol":"blackhole","tag":"block"},
        {"protocol":"freedom","tag":"direct"},
        {"protocol":"vless","tag":"raw","settings":{"address":"203.0.113.80","port":52481,"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}}
    ]"#;
    let direct_routing = r#"{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["203.0.113.80/32"],"network":"tcp","port":"52487","outboundTag":"direct"}]}"#;
    let config = parse_core_config_json(&format!(
        r#"{{"dns":{dns},"outbounds":{outbounds},"routing":{direct_routing}}}"#
    ))
    .unwrap();
    let mut generic = prepare_dns_plan_with_remote(config.dns()).unwrap();
    assert_eq!(
        generic.attach_remote_dispatcher(config.outbounds(), config.routing()),
        Err(ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDispatcher)
    );
    let mut tun = generic.clone();
    tun.attach_tun_remote_dispatcher(config.outbounds(), config.routing())
        .unwrap();
    let context =
        RemoteDnsDispatchContext::for_doh_endpoint("203.0.113.80:52487".parse().unwrap());
    assert_eq!(
        tun.remote_dispatcher
            .as_ref()
            .unwrap()
            .dispatch(&context)
            .unwrap(),
        "203.0.113.80:52487".parse::<SocketAddr>().unwrap()
    );

    let blocked_routing = r#"{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["203.0.113.80/32"],"network":"tcp","port":"52487","outboundTag":"raw"}]}"#;
    let config = parse_core_config_json(&format!(
        r#"{{"dns":{dns},"outbounds":{outbounds},"routing":{blocked_routing}}}"#
    ))
    .unwrap();
    let mut tun = prepare_dns_plan_with_remote(config.dns()).unwrap();
    tun.attach_tun_remote_dispatcher(config.outbounds(), config.routing())
        .unwrap();
    assert_eq!(
        tun.remote_dispatcher.as_ref().unwrap().dispatch(&context),
        Err(LookupFailure::RemoteBlocked)
    );
}

#[test]
fn remote_doh_literal_root_bootstraps_a_domain_nameserver_and_caches_root() {
    let root = DohFixture::spawn(DohBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "198.51.100.92".parse().unwrap();
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","queryStrategy":"UseIPv4","timeoutMs":3000,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4",
                  "timeoutMs":3000,"disableCache":true}}
            ]
        }}"#,
        root.endpoint_url("/dns-query"),
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_doh_network(&plan, &root, 3);

    for domain in ["bootstrap-one.test", "bootstrap-two.test"] {
        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![answer]);
    }
    wait_for_atomic(
        &root.requests,
        1,
        "DoH bootstrap root did not receive its single cached lookup",
    );
    wait_for_tcp_queries(&target, 2);
    let root_observations = lock_recover(&root.observations);
    assert_eq!(root_observations.len(), 1);
    assert_observed_dns_question(&root_observations[0], "resolver.test", 1);
    drop(root_observations);
    let report = parts.owner.finish().unwrap();
    wait_for_atomic(
        &root.peer_closes,
        1,
        "bootstrap owner finish did not close its DoH root connection",
    );

    assert_eq!(root.accepts.load(Ordering::Acquire), 1);
    assert_eq!(target.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
}

#[test]
fn remote_doh_rejects_untrusted_wrong_san_expired_and_missing_h2_alpn() {
    for (index, certificate, alpn, use_fixture_roots) in [
        (
            10_u64,
            DohCertificateProfile::ValidIp,
            DohAlpnProfile::H2,
            false,
        ),
        (
            11,
            DohCertificateProfile::WrongDnsSan,
            DohAlpnProfile::H2,
            true,
        ),
        (
            12,
            DohCertificateProfile::ExpiredIp,
            DohAlpnProfile::H2,
            true,
        ),
        (
            13,
            DohCertificateProfile::ValidIp,
            DohAlpnProfile::None,
            true,
        ),
        (
            14,
            DohCertificateProfile::ValidIp,
            DohAlpnProfile::Http11,
            true,
        ),
    ] {
        let fixture = DohFixture::spawn_with_profile(
            DohBehavior::Answer {
                address: "192.0.2.93".parse().unwrap(),
                ttl: 60,
            },
            certificate,
            alpn,
        );
        let plan = remote_doh_plan(&fixture, "/dns-query", 500, false, DIRECT_OUTBOUNDS, None);
        let pool = if use_fixture_roots {
            fixture.pool(index)
        } else {
            ConfiguredDohPool::test_roots(RootCertStore::empty(), index).unwrap()
        };
        let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool)).unwrap();
        assert!(lookup_v4(&parts, "tls-negative.doh.test").is_err());
        let report = parts.owner.finish().unwrap();

        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert_eq!(report.cache_inserts(), 0);
    }
}

#[test]
fn remote_doh_tls_handshake_eof_fails_closed_and_releases_the_socket() {
    let fixture = DohFixture::spawn(DohBehavior::CloseDuringTlsHandshake);
    let plan = remote_doh_plan(&fixture, "/dns-query", 500, false, DIRECT_OUTBOUNDS, None);
    let parts = spawn_doh_network(&plan, &fixture, 15);

    assert!(lookup_v4(&parts, "tls-eof.doh.test").is_err());
    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "TLS EOF left the exact DoH socket active",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.tls_handshakes.load(Ordering::Acquire), 0);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_doh_rejects_http_and_dns_response_ambiguities_without_cache() {
    let cases = [
        DohBehavior::HttpStatus(StatusCode::FOUND),
        DohBehavior::MissingContentType,
        DohBehavior::WrongContentType,
        DohBehavior::DuplicateContentType,
        DohBehavior::ContentEncoding,
        DohBehavior::ContentLengthMismatch,
        DohBehavior::OversizedBody,
        DohBehavior::OversizedBodyWithoutLength,
        DohBehavior::Truncated,
        DohBehavior::NotAResponse {
            address: "192.0.2.246".parse().unwrap(),
        },
        DohBehavior::ResponseCodeWrongQuestion {
            address: "192.0.2.97".parse().unwrap(),
        },
        DohBehavior::WrongId {
            address: "192.0.2.94".parse().unwrap(),
        },
        DohBehavior::WrongQuestion {
            address: "192.0.2.95".parse().unwrap(),
        },
    ];
    for (index, behavior) in cases.into_iter().enumerate() {
        let fixture = DohFixture::spawn(behavior);
        let plan =
            remote_doh_plan(&fixture, "/dns-query", 3_000, false, DIRECT_OUTBOUNDS, None);
        let parts = spawn_doh_network(&plan, &fixture, 20 + index as u64);
        assert!(
            lookup_v4(&parts, "negative-response.doh.test").is_err(),
            "negative DoH response case {index} was accepted"
        );
        let report = parts.owner.finish().unwrap();

        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert_eq!(report.cache_inserts(), 0);
    }
}

#[test]
fn remote_doh_counts_a_failed_first_stream_before_reused_success() {
    let answer = "192.0.2.103".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::FirstHttpStatusThenAnswer {
        status: StatusCode::SERVICE_UNAVAILABLE,
        address: answer,
        ttl: 60,
    });
    let plan = remote_doh_plan(&fixture, "/dns-query", 3_000, true, DIRECT_OUTBOUNDS, None);
    let parts = spawn_doh_network(&plan, &fixture, 45);

    assert!(lookup_v4(&parts, "first-error.doh.test").is_err());
    assert_eq!(
        lookup_v4(&parts, "second-success.doh.test").unwrap(),
        vec![answer]
    );
    wait_for_atomic(
        &fixture.requests,
        2,
        "DoH failure/success sequence did not use two streams",
    );
    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "DoH failure/success sequence left the reused connection active",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.streams.load(Ordering::Acquire), 2);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn peer_reset_fails_only_one_doh_stream_and_preserves_the_generation() {
    let answer = "192.0.2.104".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::ResetFirstStreamThenAnswer {
        address: answer,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let first_query = build_dns_query("peer-reset.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let second_query = build_dns_query("after-reset.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 46).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let first = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                fixture.address,
                &first_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap_err();
    let second = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                fixture.address,
                &second_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap();
    runtime.block_on(pool.shutdown());

    assert_eq!(first.failure, DohFailure::H2StreamReset);
    assert_eq!(first.new_connections, 1);
    assert_eq!(first.retirements, None);
    assert_eq!(second.new_connections, 0);
    assert_eq!(
        parse_dns_response_bounded(&second.body, &second_query, MAX_DOH_RESPONSE_BYTES)
            .unwrap()
            .addresses,
        vec![answer]
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "peer-reset DoH generation remained active after shutdown",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
}

#[test]
fn peer_goaway_and_eof_retire_only_the_exact_doh_generation() {
    let answer = "192.0.2.105".parse().unwrap();
    for (index, behavior, expected_failure) in [
        (
            47_u64,
            DohBehavior::FirstConnectionGoAwayThenAnswer {
                address: answer,
                ttl: 60,
            },
            DohFailure::H2GoAway,
        ),
        (
            48,
            DohBehavior::FirstConnectionEofThenAnswer {
                address: answer,
                ttl: 60,
            },
            DohFailure::H2PeerEof,
        ),
    ] {
        let fixture = DohFixture::spawn(behavior);
        let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
        let first_query =
            build_dns_query("retired-generation.doh.test", QueryFamily::Ipv4, 0).unwrap();
        let second_query =
            build_dns_query("replacement-generation.doh.test", QueryFamily::Ipv4, 0).unwrap();
        let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), index).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let first = runtime
            .block_on(async {
                let (_cancellation_sender, cancellation) = watch::channel(false);
                Box::pin(pool.query(
                    1,
                    &endpoint,
                    fixture.address,
                    &first_query.bytes,
                    Instant::now() + Duration::from_secs(3),
                    cancellation,
                ))
                .await
            })
            .unwrap_err();
        let second = runtime
            .block_on(async {
                let (_cancellation_sender, cancellation) = watch::channel(false);
                Box::pin(pool.query(
                    1,
                    &endpoint,
                    fixture.address,
                    &second_query.bytes,
                    Instant::now() + Duration::from_secs(3),
                    cancellation,
                ))
                .await
            })
            .unwrap();
        runtime.block_on(pool.shutdown());

        assert_eq!(first.failure, expected_failure);
        assert_eq!(first.new_connections, 1);
        let retirements = first
            .retirements
            .expect("connection-fatal peer event must retain generation evidence");
        assert_eq!(retirements.first, retirements.last);
        assert_eq!(second.new_connections, 1);
        assert_eq!(
            parse_dns_response_bounded(&second.body, &second_query, MAX_DOH_RESPONSE_BYTES)
                .unwrap()
                .addresses,
            vec![answer]
        );
        wait_for_atomic_value(
            &fixture.active_connections,
            0,
            "retired DoH generation remained active after replacement shutdown",
        );
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
        assert_eq!(
            fixture.requests.load(Ordering::Acquire),
            usize::from(expected_failure == DohFailure::H2GoAway) + 1
        );
    }
}

#[test]
fn owner_cancel_closes_pending_doh_tls_settings_or_body_and_joins_driver() {
    for (index, behavior, stage) in [
        (30_u64, DohBehavior::SilentTlsHandshake, "tls"),
        (31, DohBehavior::SilentH2Settings, "settings"),
        (32, DohBehavior::SilentResponseBody, "body"),
    ] {
        let fixture = DohFixture::spawn(behavior);
        let plan =
            remote_doh_plan(&fixture, "/dns-query", 2_000, false, DIRECT_OUTBOUNDS, None);
        let parts = spawn_doh_network(&plan, &fixture, index);
        let resolver = parts.resolver.clone();
        let lookup = thread::spawn(move || {
            resolver.lookup(
                &DomainName::new("cancel.doh.test").unwrap(),
                ResolveQuery::IPV4,
            )
        });
        match stage {
            "tls" => wait_for_atomic(
                &fixture.accepts,
                1,
                "pending DoH TLS fixture did not accept the connection",
            ),
            "settings" => wait_for_atomic(
                &fixture.tls_handshakes,
                1,
                "pending DoH SETTINGS fixture did not complete TLS",
            ),
            "body" => wait_for_atomic(
                &fixture.requests,
                1,
                "pending DoH fixture did not receive the request body",
            ),
            _ => unreachable!(),
        }

        let started = Instant::now();
        parts.owner.cancel();
        assert!(lookup.join().unwrap().is_err());
        assert!(
            started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
            "pending DoH {stage} lookup exceeded the cancellation publication bound"
        );
        let report = parts.owner.finish().unwrap();
        let active_context =
            format!("DoH {stage} cancellation left the exact connection active");
        wait_for_atomic_value(&fixture.active_connections, 0, &active_context);
        assert!(
            fixture.peer_closes.load(Ordering::Acquire) >= 1,
            "DoH {stage} cancellation did not close the peer socket"
        );
        fixture.assert_healthy();
        assert_eq!(report.cache_inserts(), 0);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert!(report.cancelled() >= 1);
    }
}

#[test]
fn cancelling_one_doh_stream_preserves_its_sibling_and_shared_connection() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 101);
    let ipv6 = "2001:db8::101".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::HoldIpv4AnswerIpv6 {
        ipv4,
        ipv6,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 43_u64).unwrap();
    let ipv4_query = build_dns_query("cancel-one.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let ipv6_query = build_dns_query("sibling.doh.test", QueryFamily::Ipv6, 0).unwrap();
    let follow_up_query =
        build_dns_query("after-cancel.doh.test", QueryFamily::Ipv6, 0).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cancelled, sibling, follow_up) = runtime.block_on(async {
        let (cancel_sender, cancellation) = watch::channel(false);
        let first_pool = pool.clone();
        let first_endpoint = endpoint.clone();
        let first_query = ipv4_query.clone();
        let routed_endpoint = fixture.address;
        let pending = tokio::spawn(async move {
            Box::pin(first_pool.query(
                1,
                &first_endpoint,
                routed_endpoint,
                &first_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        });
        let request_deadline = Instant::now() + Duration::from_secs(2);
        while fixture.requests.load(Ordering::Acquire) < 1 && Instant::now() < request_deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fixture.requests.load(Ordering::Acquire),
            1,
            "pending IPv4 stream did not reach the DoH fixture"
        );

        let (_sibling_sender, sibling_cancellation) = watch::channel(false);
        let sibling = Box::pin(pool.query(
            1,
            &endpoint,
            fixture.address,
            &ipv6_query.bytes,
            Instant::now() + Duration::from_secs(3),
            sibling_cancellation,
        ))
        .await
        .unwrap();
        cancel_sender.send_replace(true);
        let cancelled = pending.await.unwrap().unwrap_err();

        let (_follow_up_sender, follow_up_cancellation) = watch::channel(false);
        let follow_up = Box::pin(pool.query(
            1,
            &endpoint,
            fixture.address,
            &follow_up_query.bytes,
            Instant::now() + Duration::from_secs(3),
            follow_up_cancellation,
        ))
        .await
        .unwrap();
        pool.shutdown().await;
        (cancelled, sibling, follow_up)
    });

    assert_eq!(cancelled.failure, DohFailure::Cancelled);
    assert_eq!(cancelled.new_connections, 1);
    assert_eq!(cancelled.retirements, None);
    assert_doh_answer(&sibling.body, &ipv6_query, IpAddr::V6(ipv6));
    assert_doh_answer(&follow_up.body, &follow_up_query, IpAddr::V6(ipv6));
    assert_eq!(
        sibling.connection_generation,
        follow_up.connection_generation
    );
    assert_eq!(sibling.new_connections, 0);
    assert_eq!(follow_up.new_connections, 0);
    wait_for_atomic(
        &fixture.stream_resets,
        1,
        "cancelled DoH stream did not reach the peer as an exact reset",
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "single-stream cancellation left the shared DoH connection active after shutdown",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
    fixture.assert_healthy();
}

#[test]
fn configured_tcp_is_primary_frames_exactly_and_caches_without_udp() {
    let (fixture, udp_sentinel) = TcpFixture::spawn_with_udp_sentinel(TcpBehavior::Answer {
        address: "192.0.2.81".parse().unwrap(),
        ttl: 60,
        fragmented: true,
    });
    let parts = spawn_configured_network(&tcp_local_plan(fixture.address, 500, false)).unwrap();

    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "framed.test").unwrap(),
            vec!["192.0.2.81".parse::<IpAddr>().unwrap()]
        );
    }
    wait_for_tcp_queries(&fixture, 1);
    let queries = lock_recover(&fixture.queries);
    let query = &queries[0];
    assert_eq!(&query[2..4], &0x0100_u16.to_be_bytes());
    assert_eq!(&query[4..6], &1_u16.to_be_bytes());
    let mut cursor = 12;
    assert_eq!(parse_name(query, &mut cursor).unwrap(), "framed.test");
    assert_eq!(take_u16(query, &mut cursor).unwrap(), 1);
    assert_eq!(take_u16(query, &mut cursor).unwrap(), 1);
    assert_eq!(cursor, query.len());
    drop(queries);
    let mut datagram = [0_u8; 1];
    assert_eq!(
        udp_sentinel.recv_from(&mut datagram).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.responses.load(Ordering::Acquire), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn configured_local_and_remote_tcp_use_the_same_instance_platform_boundary() {
    for (label, remote, answer) in [
        ("local", false, "192.0.2.242".parse().unwrap()),
        ("remote", true, "192.0.2.243".parse().unwrap()),
    ] {
        let fixture = TcpFixture::spawn(TcpBehavior::Answer {
            address: answer,
            ttl: 60,
            fragmented: false,
        });
        let plan = if remote {
            remote_tcp_plan(fixture.address, 500, false)
        } else {
            tcp_local_plan(fixture.address, 500, false)
        };
        let (policy, platform) = recording_platform(&[crate::PlatformNetworkPurpose::DnsTcp]);
        let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();

        assert_eq!(
            lookup_v4(&parts, &format!("platform-{label}.test")).unwrap(),
            vec![answer]
        );
        wait_for_tcp_queries(&fixture, 1);
        let report = parts.owner.finish().unwrap();

        assert_eq!(
            recorded_socket_events(&policy),
            vec![(
                1,
                crate::PlatformNetworkPurpose::DnsTcp,
                crate::PlatformSocketKind::Tcp,
                crate::PlatformAddressFamily::Ipv4,
            )],
            "{label}"
        );
        let platform_report = platform.report();
        assert_eq!(platform_report.sockets_created(), 1, "{label}");
        assert_eq!(platform_report.policy_calls(), 1, "{label}");
        assert_eq!(platform_report.sockets_protected(), 1, "{label}");
        assert_eq!(platform_report.sockets_bound(), 1, "{label}");
        assert_eq!(platform_report.connects_started(), 1, "{label}");
        assert_eq!(platform_report.connects_completed(), 1, "{label}");
        assert_eq!(platform_report.failures(), 0, "{label}");
        assert_eq!(report.configured_tcp_connects(), 1, "{label}");
        assert_eq!(
            report.remote_tcp_dispatches(),
            usize::from(remote),
            "{label}"
        );
    }
}

#[test]
fn configured_tcp_dual_family_uses_two_connections_and_distinct_ids() {
    let fixture = TcpFixture::spawn(TcpBehavior::AnswerByFamily {
        ipv4: Ipv4Addr::new(192, 0, 2, 82),
        ipv6: "2001:db8::82".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","servers":[{{"address":"tcp+local://{}:{}","queryStrategy":"UseIP","timeoutMs":500}}]}}"#,
        fixture.address.ip(),
        fixture.address.port()
    ))
    .unwrap();
    assert_eq!(plan.servers[0].address.literal(), Some(fixture.address));
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("dual-tcp.test").unwrap(),
                ResolveQuery::BOTH
            )
            .unwrap(),
        vec![
            "192.0.2.82".parse::<IpAddr>().unwrap(),
            "2001:db8::82".parse::<IpAddr>().unwrap()
        ]
    );
    wait_for_tcp_queries(&fixture, 2);
    let queries = lock_recover(&fixture.queries);
    let mut qtypes = queries
        .iter()
        .map(|query| u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]))
        .collect::<Vec<_>>();
    qtypes.sort_unstable();
    assert_eq!(qtypes, vec![1, 28]);
    assert_ne!(&queries[0][..2], &queries[1][..2]);
    drop(queries);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(fixture.responses.load(Ordering::Acquire), 2);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.tcp_fallbacks(), 0);
}

#[test]
fn configured_tcp_dual_family_returns_partial_success_without_retrying_udp() {
    let address = "192.0.2.87".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address,
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","servers":[{{"address":"tcp+local://{}:{}","queryStrategy":"UseIP","timeoutMs":500}}]}}"#,
        fixture.address.ip(),
        fixture.address.port()
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("partial-tcp.test").unwrap(),
                ResolveQuery::BOTH
            )
            .unwrap(),
        vec![address]
    );
    wait_for_tcp_queries(&fixture, 2);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(fixture.responses.load(Ordering::Acquire), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.lookups_succeeded(), 1);
}

#[test]
fn configured_tcp_ipv6_literal_endpoint_executes_aaaa() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        return;
    };
    let address = listener.local_addr().unwrap();
    let Ok(probe_client) = TcpStream::connect(address) else {
        return;
    };
    let (probe_server, _) = listener.accept().unwrap();
    drop(probe_client);
    drop(probe_server);
    let fixture = TcpFixture::spawn_with_listener(
        listener,
        TcpBehavior::Answer {
            address: "2001:db8::83".parse().unwrap(),
            ttl: 60,
            fragmented: false,
        },
    );
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv6","servers":[{{"address":"tcp+local://[::1]:{}","queryStrategy":"UseIPv6","timeoutMs":500}}]}}"#,
        fixture.address.port()
    ))
    .unwrap();
    assert_eq!(plan.servers[0].address.literal(), Some(fixture.address));
    let parts = spawn_configured_network(&plan).unwrap();
    let result = parts.resolver.lookup(
        &DomainName::new("ipv6-tcp.test").unwrap(),
        ResolveQuery::IPV6,
    );
    let addresses = result.unwrap_or_else(|error| {
        panic!(
            "{error}; accepts={} queries={} responses={}",
            fixture.accepts.load(Ordering::Acquire),
            lock_recover(&fixture.queries).len(),
            fixture.responses.load(Ordering::Acquire)
        )
    });
    assert_eq!(addresses, vec!["2001:db8::83".parse::<IpAddr>().unwrap()]);
    wait_for_tcp_queries(&fixture, 1);
    let query = &lock_recover(&fixture.queries)[0];
    assert_eq!(
        &query[query.len() - 4..query.len() - 2],
        &28_u16.to_be_bytes()
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
}

#[test]
fn configured_tcp_disable_cache_reconnects_for_each_lookup() {
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: "192.0.2.84".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let parts = spawn_configured_network(&tcp_local_plan(fixture.address, 500, true)).unwrap();
    for _ in 0..2 {
        assert!(lookup_v4(&parts, "no-tcp-cache.test").is_ok());
    }
    wait_for_tcp_queries(&fixture, 2);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.cache_hits(), 0);
}

#[test]
fn configured_tcp_rejects_malformed_frames_without_cache_or_udp_retry() {
    let malformed_address = "192.0.2.85".parse().unwrap();
    let cases = vec![
        ("short-prefix", TcpBehavior::ShortPrefix, "network", 0),
        (
            "short-body",
            TcpBehavior::RawFrame {
                length: 12,
                body: vec![0; 3],
            },
            "network",
            1,
        ),
        (
            "zero-length",
            TcpBehavior::RawFrame {
                length: 0,
                body: Vec::new(),
            },
            "malformed",
            1,
        ),
        (
            "eleven-bytes",
            TcpBehavior::RawFrame {
                length: 11,
                body: vec![0; 11],
            },
            "malformed",
            1,
        ),
        (
            "oversized",
            TcpBehavior::RawFrame {
                length: u16::try_from(MAX_DNS_MESSAGE_BYTES + 1).unwrap(),
                body: Vec::new(),
            },
            "malformed",
            1,
        ),
        (
            "wrong-id",
            TcpBehavior::WrongId {
                address: malformed_address,
            },
            "malformed",
            1,
        ),
        (
            "wrong-question",
            TcpBehavior::WrongQuestion {
                address: malformed_address,
            },
            "malformed",
            1,
        ),
        ("truncated", TcpBehavior::Truncated, "malformed", 1),
    ];
    for (name, behavior, expected_error, expected_responses) in cases {
        let fixture = TcpFixture::spawn(behavior);
        let parts =
            spawn_configured_network(&tcp_local_plan(fixture.address, 500, false)).unwrap();
        let error = lookup_v4(&parts, &format!("{name}.test")).unwrap_err();
        assert!(
            error.to_string().contains(expected_error),
            "{name}: {error}"
        );
        wait_for_tcp_queries(&fixture, 1);
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1, "{name}");
        assert_eq!(
            fixture.responses.load(Ordering::Acquire),
            expected_responses,
            "{name}"
        );
        assert_eq!(report.configured_tcp_queries(), 1, "{name}");
        assert_eq!(report.configured_tcp_connects(), 1, "{name}");
        assert_eq!(report.configured_tcp_failures(), 1, "{name}");
        assert_eq!(report.udp_queries(), 0, "{name}");
        assert_eq!(report.tcp_fallbacks(), 0, "{name}");
        assert_eq!(report.cache_inserts(), 0, "{name}");
    }
}

#[test]
fn configured_tcp_reads_only_first_valid_frame_and_closes_connection() {
    let address = "192.0.2.88".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::AnswerWithTrailingFrame { address });
    let parts = spawn_configured_network(&tcp_local_plan(fixture.address, 500, false)).unwrap();
    assert_eq!(
        lookup_v4(&parts, "trailing-frame.test").unwrap(),
        vec![address]
    );
    wait_for_tcp_queries(&fixture, 1);
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "configured TCP client did not close after the first valid frame",
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.responses.load(Ordering::Acquire), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn configured_tcp_failure_uses_policy_fallback_not_tcp_retry() {
    let failed = TcpFixture::spawn(TcpBehavior::CloseWithoutResponse);
    let accepted = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.86".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp+local://{}:{}","timeoutMs":500}},
            {{"address":"{}","port":{},"timeoutMs":500}}
        ]}}"#,
        failed.address.ip(),
        failed.address.port(),
        accepted.address.ip(),
        accepted.address.port()
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "configured-tcp-fallback.test").unwrap(),
        vec!["198.51.100.86".parse::<IpAddr>().unwrap()]
    );
    wait_for_tcp_queries(&failed, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn configured_tcp_deadline_closes_peer_without_late_publication() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let parts = spawn_configured_network(&tcp_local_plan(fixture.address, 100, false)).unwrap();
    let started = Instant::now();
    let error = lookup_v4(&parts, "tcp-deadline.test").unwrap_err();
    assert!(error.to_string().contains("deadline"));
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for_tcp_queries(&fixture, 1);
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "deadline did not close the configured TCP peer",
    );
    assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.timeouts(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
fn configured_tcp_repeated_start_cancel_finish_closes_each_owned_peer() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let plan = tcp_local_plan(fixture.address, 2_000, false);
    for round in 1..=2 {
        let parts = spawn_configured_network(&plan).unwrap();
        let resolver = parts.resolver.clone();
        let lookup = thread::spawn(move || {
            resolver.lookup(
                &DomainName::new("tcp-cancel.test").unwrap(),
                ResolveQuery::IPV4,
            )
        });
        wait_for_tcp_queries(&fixture, round);
        let started = Instant::now();
        parts.owner.cancel();
        assert!(lookup.join().unwrap().is_err());
        assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
        wait_for_atomic(
            &fixture.peer_closes,
            round,
            "cancellation did not close the configured TCP peer",
        );
        assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.configured_tcp_queries(), 1);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert!(report.cancelled() >= 1);
        assert_eq!(report.cache_inserts(), 0);
        assert_eq!(report.udp_queries(), 0);
    }
}

#[test]
fn remote_dispatch_context_is_exact_and_fail_closed() {
    let endpoint = "192.0.2.200:5353".parse().unwrap();
    let context = RemoteDnsDispatchContext::for_endpoint(endpoint);
    assert_eq!(context.protocol, RemoteDnsProtocol::Dns);
    assert!(context.skip_dns_resolve);
    assert_eq!(context.target.network(), Network::Tcp);
    assert_eq!(context.target.host(), &Host::Ip(endpoint.ip()));
    assert_eq!(context.target.port(), endpoint.port());

    let dispatcher = PreparedRemoteDispatcher::from_plans(
        parse_core_config_json(&format!(r#"{{"outbounds":{DIRECT_OUTBOUNDS}}}"#))
            .unwrap()
            .outbounds(),
        None,
    )
    .unwrap();
    assert_eq!(dispatcher.dispatch(&context).unwrap(), endpoint);

    let mut invalid = context;
    invalid.skip_dns_resolve = false;
    assert_eq!(
        dispatcher.dispatch(&invalid).unwrap_err(),
        LookupFailure::RemoteDispatchInvariant
    );
}

#[test]
fn remote_doh_binding_routes_literal_ip_once_with_https_metadata() {
    let endpoint = "192.0.2.200:8443".parse().unwrap();
    let context = RemoteDnsDispatchContext::for_doh_endpoint(endpoint);
    assert_eq!(context.protocol, RemoteDnsProtocol::Https);
    assert!(context.skip_dns_resolve);
    assert_eq!(context.target.host(), &Host::Ip(endpoint.ip()));

    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let poison_domain_route = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","domain":["full:192.0.2.200"],"outboundTag":"blocked"}
    ]}"#;
    let core = parse_core_config_json(&format!(
        r#"{{"outbounds":{outbounds},"routing":{poison_domain_route}}}"#
    ))
    .unwrap();
    let dispatcher =
        PreparedRemoteDispatcher::from_plans(core.outbounds(), core.routing()).unwrap();
    let binding = dispatcher.bind_doh_endpoint(&context).unwrap();
    assert_eq!(binding.protocol, RemoteDnsProtocol::Https);
    assert_eq!(binding.literal_endpoint, Some(endpoint));
    assert_eq!(binding.routed_endpoint, Some(endpoint));
    assert!(!binding.matched_rule);
    assert_eq!(
        dispatcher.doh_routed_endpoint(&binding, endpoint).unwrap(),
        endpoint
    );

    let ip_block = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","ip":["192.0.2.200/32"],"outboundTag":"blocked"}
    ]}"#;
    let core = parse_core_config_json(&format!(
        r#"{{"outbounds":{outbounds},"routing":{ip_block}}}"#
    ))
    .unwrap();
    let dispatcher =
        PreparedRemoteDispatcher::from_plans(core.outbounds(), core.routing()).unwrap();
    assert_eq!(
        dispatcher.bind_doh_endpoint(&context).unwrap_err(),
        LookupFailure::RemoteBlocked
    );
}

#[test]
fn remote_doh_literal_binding_never_applies_domain_family_filtering() {
    for (endpoint, strategy) in [
        (
            "192.0.2.201:8443".parse().unwrap(),
            RemoteFreedomStrategy::UseIpv6,
        ),
        (
            "[2001:db8::201]:8443".parse().unwrap(),
            RemoteFreedomStrategy::ForceIpv4,
        ),
    ] {
        let strategy_name = match strategy {
            RemoteFreedomStrategy::UseIpv6 => "UseIPv6",
            RemoteFreedomStrategy::ForceIpv4 => "ForceIPv4",
            _ => unreachable!(),
        };
        let core = parse_core_config_json(&format!(
            r#"{{"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{{"domainStrategy":"{strategy_name}"}}}}]}}"#
        ))
        .unwrap();
        let dispatcher =
            PreparedRemoteDispatcher::from_plans(core.outbounds(), core.routing()).unwrap();
        let context = RemoteDnsDispatchContext::for_doh_endpoint(endpoint);
        let binding = dispatcher.bind_doh_endpoint(&context).unwrap();
        assert_eq!(
            binding.order_endpoints(&[endpoint]).unwrap().as_ref(),
            [endpoint]
        );
        assert_eq!(
            dispatcher.doh_routed_endpoint(&binding, endpoint).unwrap(),
            endpoint
        );
    }
}

#[test]
fn remote_doh_literal_ignores_opposite_freedom_family_strategy() {
    let answer = "192.0.2.224".parse().unwrap();
    for strategy in ["UseIPv6", "ForceIPv6"] {
        let fixture = DohFixture::spawn(DohBehavior::Answer {
            address: answer,
            ttl: 60,
        });
        let outbounds = format!(
            r#"[{{"protocol":"freedom","tag":"direct","settings":{{"domainStrategy":"{strategy}"}}}}]"#
        );
        let plan = remote_doh_plan(&fixture, "/dns-query", 500, false, &outbounds, None);
        let parts = spawn_doh_network(&plan, &fixture, 61);

        assert_eq!(
            lookup_v4(&parts, "doh-literal-family.test").unwrap(),
            vec![answer],
            "{strategy}"
        );
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1, "{strategy}");
        assert_eq!(report.remote_tcp_dispatches(), 1, "{strategy}");
        assert_eq!(report.remote_tcp_dispatch_failures(), 0, "{strategy}");
        assert_eq!(report.configured_tcp_connects(), 1, "{strategy}");
        assert_eq!(report.configured_tcp_failures(), 0, "{strategy}");
    }
}

#[test]
fn remote_doh_dns_parse_obeys_the_existing_absolute_deadline() {
    let query = build_dns_query("doh-parse-deadline.test", QueryFamily::Ipv4, 0).unwrap();
    let answer = "192.0.2.225".parse().unwrap();
    let body = answer_response(&query.bytes, answer, 60);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(1);

    let mut before_deadline = [started, started].into_iter();
    let parsed = parse_doh_response_with_deadline(&body, &query, deadline, || {
        before_deadline.next().unwrap()
    })
    .unwrap();
    assert_eq!(parsed.addresses, vec![answer]);

    let mut crosses_deadline = [started, deadline].into_iter();
    let error = parse_doh_response_with_deadline(&body, &query, deadline, || {
        crosses_deadline.next().unwrap()
    })
    .unwrap_err();
    assert_eq!(error, LookupFailure::DeadlineExceeded);
    assert_eq!(
        map_domain_doh_failure(error, DohEndpointRetry::Never, None),
        LookupFailure::DohReplayUnsafe
    );
    assert_eq!(
        map_domain_doh_failure(
            LookupFailure::DeadlineExceeded,
            DohEndpointRetry::AlternateEndpointPreBody,
            None,
        ),
        LookupFailure::DohAlternateEndpoint
    );
}

#[test]
fn remote_domain_static_route_is_frozen_before_physical_ip() {
    let answer = "192.0.2.210".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: true,
    });
    let outbounds =
        r#"[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct"}]"#;
    let routing = r#"{"domainStrategy":"IPOnDemand","rules":[
        {"type":"field","network":"tcp","ip":["127.0.0.1/32"],"outboundTag":"blocked"},
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"direct"}
    ]}"#;
    let plan = remote_domain_static_plan(fixture.address, 500, false, outbounds, Some(routing));
    let parts = spawn_configured_network(&plan).unwrap();

    assert_eq!(
        lookup_v4(&parts, "remote-domain-route.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "remote-domain-route.test").unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&fixture, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 2);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.remote_tcp_blocked(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 0);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
fn remote_domain_blackhole_precedes_bootstrap_and_target_socket() {
    let root = TcpFixture::spawn(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: "192.0.2.211".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp+local://{}:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        target.address.port(),
    );
    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let routing = r#"{"domainStrategy":"IPIfNonMatch","rules":[
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"blocked"}
    ]}"#;
    let plan = prepare_core_dns(&dns, outbounds, Some(routing)).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let error = lookup_v4(&parts, "blocked-before-bootstrap.test").unwrap_err();
    assert!(error.to_string().contains("blocked"), "{error}");

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.accepts.load(Ordering::Acquire), 0);
    assert_eq!(target.accepts.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.remote_tcp_blocked(), 1);
    assert_eq!(report.bootstrap_lookups(), 0);
    assert_eq!(report.bootstrap_root_attempts(), 0);
    assert_eq!(report.configured_tcp_queries(), 0);
    assert_eq!(report.configured_tcp_connects(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_domain_unknown_route_tag_is_zero_connect() {
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: "192.0.2.212".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let routing = r#"{"domainStrategy":"AsIs","rules":[
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"missing"}
    ]}"#;
    let plan =
        remote_domain_static_plan(fixture.address, 500, false, DIRECT_OUTBOUNDS, Some(routing));
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "unknown-route.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.configured_tcp_queries(), 0);
    assert_eq!(report.configured_tcp_connects(), 0);
}

#[test]
fn remote_domain_authority_strategy_filters_and_orders_explicit_ips() {
    let v4a = "192.0.2.1:5353".parse().unwrap();
    let v4b = "192.0.2.2:5353".parse().unwrap();
    let v6a = "[2001:db8::1]:5353".parse().unwrap();
    let v6b = "[2001:db8::2]:5353".parse().unwrap();
    let mixed = [v6a, v4a, v6b, v4b];
    let ordered = |strategy| {
        remote_binding_for_test(strategy, 0, "direct")
            .order_endpoints(&mixed)
            .unwrap()
    };

    assert_eq!(ordered(RemoteFreedomStrategy::AsIs).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::UseIp).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::ForceIp).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::UseIpv4).as_ref(), [v4a, v4b]);
    assert_eq!(
        ordered(RemoteFreedomStrategy::ForceIpv6).as_ref(),
        [v6a, v6b]
    );
    assert_eq!(
        ordered(RemoteFreedomStrategy::UseIpv4ThenIpv6).as_ref(),
        [v4a, v4b, v6a, v6b]
    );
    assert_eq!(
        ordered(RemoteFreedomStrategy::ForceIpv6ThenIpv4).as_ref(),
        [v6a, v6b, v4a, v4b]
    );
    assert_eq!(
        remote_binding_for_test(RemoteFreedomStrategy::UseIpv6, 0, "direct")
            .order_endpoints(&[v4a])
            .unwrap_err(),
        LookupFailure::RemoteAuthorityNoAddress
    );

    let https_ordered = |strategy| {
        let mut binding = remote_binding_for_test(strategy, 0, "direct");
        binding.protocol = RemoteDnsProtocol::Https;
        binding.order_endpoints(&mixed).unwrap()
    };
    assert_eq!(
        https_ordered(RemoteFreedomStrategy::UseIpv6ThenIpv4).as_ref(),
        [v6a, v6b, v4a, v4b]
    );
    let mut https_v6 = remote_binding_for_test(RemoteFreedomStrategy::UseIpv6, 0, "direct");
    https_v6.protocol = RemoteDnsProtocol::Https;
    assert_eq!(
        https_v6.order_endpoints(&[v4a]).unwrap_err(),
        LookupFailure::RemoteAuthorityNoAddress
    );
}

#[test]
fn remote_domain_selected_freedom_family_is_enforced_before_connect() {
    let answer = "192.0.2.222".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIP","hosts":{{"full:resolver.test":["::1","127.0.0.1"]}},
            "servers":[{{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500}}]}}"#,
        fixture.address.port(),
    );
    let outbounds = r#"[
        {"protocol":"blackhole","tag":"default-blocked"},
        {"protocol":"freedom","tag":"v4-only","settings":{"domainStrategy":"ForceIPv4"}}
    ]"#;
    let routing = r#"{"domainStrategy":"IPOnDemand","rules":[
        {"type":"field","network":"tcp","domain":["full:resolver.test"],"outboundTag":"v4-only"}
    ]}"#;
    let plan = prepare_core_dns(&dns, outbounds, Some(routing)).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();

    assert_eq!(
        lookup_v4(&parts, "remote-domain-v4-policy.test").unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&fixture, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.endpoint_failovers(), 0);
}

#[test]
fn remote_domain_binding_partitions_answer_and_bootstrap_caches() {
    let direct = remote_binding_for_test(RemoteFreedomStrategy::AsIs, 0, "direct");
    let alternate = remote_binding_for_test(RemoteFreedomStrategy::ForceIpv4, 1, "alt");
    let endpoint = "127.0.0.1:5353".parse().unwrap();
    let key = |binding| CacheKey {
        domain: "cache-partition.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Domain {
            transport: PreparedDnsTransport::TcpRemote,
            server_index: 0,
            endpoint,
            generation: EndpointGeneration(7),
            remote_binding: Some(binding),
        },
        policy_id: 9,
        resolver_scope: None,
    };
    assert!(key(direct.clone()) != key(alternate.clone()));

    let now = Instant::now();
    let expires = now + Duration::from_mins(1);
    let mut cache = BootstrapCache::new(1);
    let (inserted, rebound, previous) = cache.commit(
        BootstrapCacheCommit {
            server_index: 0,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(7),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: 9,
                transport: PreparedDnsTransport::Classic,
                endpoint: "127.0.0.1:53".parse().unwrap(),
                doh: None,
            },
            remote_binding: Some(direct.clone()),
            resolver_scope: None,
        },
        now,
    );
    assert!(inserted);
    assert!(!rebound);
    assert_eq!(previous, None);
    assert!(cache.peek(0, Some(&direct), None, now).is_some());
    assert!(cache.peek(0, Some(&alternate), None, now).is_none());
    assert!(cache.peek(0, None, None, now).is_none());
}

#[test]
fn remote_domain_cancel_pending_read_closes_peer_without_late_cache() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let plan = remote_domain_static_plan(fixture.address, 2_000, false, DIRECT_OUTBOUNDS, None);
    for round in 1..=2 {
        let parts = spawn_configured_network(&plan).unwrap();
        let resolver = parts.resolver.clone();
        let lookup = thread::spawn(move || {
            resolver.lookup(
                &DomainName::new(format!("remote-domain-cancel-{round}.test")).unwrap(),
                ResolveQuery::IPV4,
            )
        });
        wait_for_tcp_queries(&fixture, round);
        let started = Instant::now();
        parts.owner.cancel();
        assert!(lookup.join().unwrap().is_err());
        assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
        wait_for_atomic(
            &fixture.peer_closes,
            round,
            "remote Domain cancellation did not close the exact peer",
        );
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
        assert_eq!(report.remote_tcp_dispatches(), 1);
        assert_eq!(report.configured_tcp_queries(), 1);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert_eq!(report.cache_inserts(), 0);
        assert!(report.cancelled() >= 1);
    }
}

#[test]
fn remote_domain_absolute_deadline_closes_peer_without_late_cache() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let plan = remote_domain_static_plan(fixture.address, 100, false, DIRECT_OUTBOUNDS, None);
    let parts = spawn_configured_network(&plan).unwrap();

    let started = Instant::now();
    let error = lookup_v4(&parts, "remote-domain-deadline.test").unwrap_err();
    assert!(error.to_string().contains("deadline"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for_tcp_queries(&fixture, 1);
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "remote Domain deadline did not close the exact peer",
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.bootstrap_lookups(), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.timeouts(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_domain_uses_classic_literal_bootstrap_root() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let target_answer = "192.0.2.213".parse().unwrap();
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: target_answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "classic-root-domain.test").unwrap(),
        vec![target_answer]
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(target.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.bootstrap_lookups(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_failures(), 0);
}

#[test]
fn remote_domain_uses_tcp_local_literal_bootstrap_root() {
    let root = TcpFixture::spawn(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: true,
    });
    let target_answer = "192.0.2.214".parse().unwrap();
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: target_answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp+local://{}:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "local-root-domain.test").unwrap(),
        vec![target_answer]
    );
    wait_for_tcp_queries(&root, 1);
    wait_for_tcp_queries(&target, 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.accepts.load(Ordering::Acquire), 1);
    assert_eq!(target.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
}

#[test]
fn remote_domain_uses_remote_literal_root_and_reuses_only_its_binding_cache() {
    let root = TcpFixture::spawn(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let target_answer = "192.0.2.215".parse().unwrap();
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: target_answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp://{}:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "disableCache":true}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    for domain in ["remote-root-domain-one.test", "remote-root-domain-two.test"] {
        assert_eq!(lookup_v4(&parts, domain).unwrap(), vec![target_answer]);
    }
    wait_for_tcp_queries(&root, 1);
    wait_for_tcp_queries(&target, 2);

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.accepts.load(Ordering::Acquire), 1);
    assert_eq!(target.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 3);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.configured_tcp_queries(), 3);
    assert_eq!(report.configured_tcp_connects(), 3);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_domain_static_multiple_ips_fail_over_in_stable_order() {
    let answer = "192.0.2.216".parse().unwrap();
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: false,
    });
    assert_eq!(target.address.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:resolver.test":["127.0.0.2","127.0.0.1"]}},
            "servers":[{{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":500}}]}}"#,
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "remote-domain-failover.test").unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&target, 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(target.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.endpoint_failovers(), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 0);
}

#[test]
fn remote_domain_cancel_pending_bootstrap_never_connects_target() {
    let root = TcpFixture::spawn(TcpBehavior::Silent);
    let target = TcpFixture::spawn(TcpBehavior::Answer {
        address: "192.0.2.217".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp+local://{}:{}","queryStrategy":"UseIPv4","timeoutMs":2000,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{}","queryStrategy":"UseIPv4","timeoutMs":2000}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        target.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("pending-bootstrap-domain.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    wait_for_tcp_queries(&root, 1);
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    wait_for_atomic(
        &root.peer_closes,
        1,
        "cancelled remote Domain bootstrap did not close its literal root",
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(target.accepts.load(Ordering::Acquire), 0);
    assert_eq!(root.forced_stops.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn owner_domain_dial_uses_remote_domain_authority_without_queue_reentry() {
    let dns = TcpFixture::spawn(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let plan = remote_domain_static_plan(dns.address, 500, false, DIRECT_OUTBOUNDS, None);
    let parts = spawn_configured_network(&plan).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("owner-remote-domain-dial.test").unwrap()),
        target_port,
    );
    let dialer = parts.dialer.clone();
    let (sender, receiver) = std_mpsc::sync_channel(1);
    let dial = thread::spawn(move || sender.send(dialer.dial(&target)).unwrap());
    let mut client = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("remote Domain authority caused owner queue self-wait")
        .unwrap();
    dial.join().unwrap();
    let (mut peer, _) = target_listener.accept().unwrap();
    client.write_all(b"r7r").unwrap();
    let mut bytes = [0_u8; 3];
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"r7r");
    wait_for_tcp_queries(&dns, 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(report.commands_admitted(), 1);
    assert_eq!(report.queue_saturation(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert_eq!(report.dials_succeeded(), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
}

#[test]
fn remote_domain_disable_cache_repeats_route_and_wire_query() {
    let answer = "192.0.2.218".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: false,
    });
    let plan = remote_domain_static_plan(fixture.address, 500, true, DIRECT_OUTBOUNDS, None);
    let parts = spawn_configured_network(&plan).unwrap();
    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "remote-domain-no-cache.test").unwrap(),
            vec![answer]
        );
    }
    wait_for_tcp_queries(&fixture, 2);

    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 2);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.cache_hits(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_domain_dual_family_accepts_partial_application_success() {
    let answer = "192.0.2.219".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: answer,
        ttl: 60,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIP","hosts":{{"full:resolver.test":"127.0.0.1"}},
            "servers":[{{"address":"tcp://resolver.test:{}","queryStrategy":"UseIP","timeoutMs":500}}]}}"#,
        fixture.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("remote-domain-partial.test").unwrap(),
                ResolveQuery::BOTH,
            )
            .unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&fixture, 2);
    let queries = lock_recover(&fixture.queries);
    let mut qtypes = queries
        .iter()
        .map(|query| u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]))
        .collect::<Vec<_>>();
    qtypes.sort_unstable();
    assert_eq!(qtypes, vec![1, 28]);
    drop(queries);

    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn remote_domain_zero_ttl_rebind_uses_a_new_endpoint_generation() {
    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = first_listener.local_addr().unwrap().port();
    let second_listener =
        TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), target_port)).unwrap();
    let first_answer = "192.0.2.220".parse().unwrap();
    let second_answer = "192.0.2.221".parse().unwrap();
    let first = TcpFixture::spawn_with_listener(
        first_listener,
        TcpBehavior::Answer {
            address: first_answer,
            ttl: 60,
            fragmented: false,
        },
    );
    let second = TcpFixture::spawn_with_listener(
        second_listener,
        TcpBehavior::Answer {
            address: second_answer,
            ttl: 60,
            fragmented: false,
        },
    );
    let root = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: vec![first.address.ip(), second.address.ip()],
        ttl: 0,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"tcp://resolver.test:{target_port}","queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "remote-domain-rebind.test").unwrap(),
        vec![first_answer]
    );
    assert_eq!(
        lookup_v4(&parts, "remote-domain-rebind.test").unwrap(),
        vec![second_answer]
    );
    wait_for_tcp_queries(&first, 1);
    wait_for_tcp_queries(&second, 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(first.accepts.load(Ordering::Acquire), 1);
    assert_eq!(second.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 2);
    assert_eq!(report.bootstrap_cache_hits(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.endpoint_rebinds(), 1);
    assert_eq!(report.cache_hits(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_tcp_dispatches_through_default_port_and_ip_routes() {
    for (index, route_kind) in ["default", "port", "ip"].into_iter().enumerate() {
        let answer = IpAddr::V4(Ipv4Addr::new(
            192,
            0,
            2,
            201_u8 + u8::try_from(index).unwrap(),
        ));
        let (fixture, udp_sentinel) = TcpFixture::spawn_with_udp_sentinel(TcpBehavior::Answer {
            address: answer,
            ttl: 60,
            fragmented: index == 0,
        });
        let other_port = if fixture.address.port() == u16::MAX {
            fixture.address.port() - 1
        } else {
            fixture.address.port() + 1
        };
        let (outbounds, routing) = match route_kind {
            "default" => (
                r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#,
                format!(
                    r#"{{"domainStrategy":"IPOnDemand","rules":[{{"type":"field","network":"tcp","port":"{other_port}","outboundTag":"blocked"}}]}}"#,
                ),
            ),
            "port" => (
                r#"[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct"}]"#,
                format!(
                    r#"{{"domainStrategy":"IPOnDemand","rules":[{{"type":"field","network":"tcp","port":"{}","outboundTag":"direct"}}]}}"#,
                    fixture.address.port()
                ),
            ),
            "ip" => (
                r#"[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"direct"}]"#,
                r#"{"domainStrategy":"IPOnDemand","rules":[{"type":"field","network":"tcp","ip":["127.0.0.1/32"],"outboundTag":"direct"}]}"#.to_owned(),
            ),
            _ => unreachable!(),
        };
        let plan = remote_tcp_plan_with_policy(
            fixture.address,
            "UseIPv4",
            500,
            false,
            outbounds,
            Some(&routing),
        );
        let parts = spawn_configured_network(&plan).unwrap();
        let domain = format!("remote-{route_kind}.test");
        assert_eq!(lookup_v4(&parts, &domain).unwrap(), vec![answer]);
        if route_kind == "default" {
            assert_eq!(lookup_v4(&parts, &domain).unwrap(), vec![answer]);
        }
        wait_for_tcp_queries(&fixture, 1);
        let query = &lock_recover(&fixture.queries)[0];
        assert_eq!(&query[2..4], &0x0100_u16.to_be_bytes());
        assert_eq!(&query[4..6], &1_u16.to_be_bytes());
        let mut cursor = 12;
        assert_eq!(parse_name(query, &mut cursor).unwrap(), domain);
        assert_eq!(take_u16(query, &mut cursor).unwrap(), 1);
        assert_eq!(take_u16(query, &mut cursor).unwrap(), 1);
        assert_eq!(cursor, query.len());
        let mut datagram = [0_u8; 1];
        assert_eq!(
            udp_sentinel.recv_from(&mut datagram).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1, "{route_kind}");
        assert_eq!(report.remote_tcp_dispatches(), 1, "{route_kind}");
        assert_eq!(report.remote_tcp_dispatch_failures(), 0, "{route_kind}");
        assert_eq!(report.remote_tcp_blocked(), 0, "{route_kind}");
        assert_eq!(report.configured_tcp_queries(), 1, "{route_kind}");
        assert_eq!(report.configured_tcp_connects(), 1, "{route_kind}");
        assert_eq!(report.configured_tcp_failures(), 0, "{route_kind}");
        assert_eq!(report.udp_queries(), 0, "{route_kind}");
        assert_eq!(report.tcp_fallbacks(), 0, "{route_kind}");
        assert_eq!(report.cache_inserts(), 1, "{route_kind}");
        assert_eq!(
            report.cache_hits(),
            usize::from(route_kind == "default"),
            "{route_kind}"
        );
    }
}

#[test]
fn remote_tcp_blackhole_is_a_zero_connect_sentinel() {
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: "192.0.2.204".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let outbounds =
        r#"[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}]"#;
    let routing = format!(
        r#"{{"domainStrategy":"IPOnDemand","rules":[{{"type":"field","network":"tcp","port":"{}","ip":["127.0.0.1/32"],"outboundTag":"blocked"}}]}}"#,
        fixture.address.port()
    );
    let plan = remote_tcp_plan_with_policy(
        fixture.address,
        "UseIPv4",
        500,
        false,
        outbounds,
        Some(&routing),
    );
    let parts = spawn_configured_network(&plan).unwrap();
    let error = lookup_v4(&parts, "remote-blocked.test").unwrap_err();
    assert!(error.to_string().contains("blocked"), "{error}");
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 0);
    assert_eq!(fixture.responses.load(Ordering::Acquire), 0);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 1);
    assert_eq!(report.remote_tcp_blocked(), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 0);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn remote_tcp_dual_family_uses_two_dispatches_connections_and_ids() {
    let fixture = TcpFixture::spawn(TcpBehavior::AnswerByFamily {
        ipv4: Ipv4Addr::new(192, 0, 2, 205),
        ipv6: "2001:db8::205".parse().unwrap(),
        ttl: 60,
    });
    let plan = remote_tcp_plan_with_policy(
        fixture.address,
        "UseIP",
        500,
        false,
        DIRECT_OUTBOUNDS,
        None,
    );
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("remote-dual.test").unwrap(),
                ResolveQuery::BOTH,
            )
            .unwrap(),
        vec![
            "192.0.2.205".parse::<IpAddr>().unwrap(),
            "2001:db8::205".parse::<IpAddr>().unwrap(),
        ]
    );
    wait_for_tcp_queries(&fixture, 2);
    let queries = lock_recover(&fixture.queries);
    let mut qtypes = queries
        .iter()
        .map(|query| u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]))
        .collect::<Vec<_>>();
    qtypes.sort_unstable();
    assert_eq!(qtypes, vec![1, 28]);
    assert_ne!(&queries[0][..2], &queries[1][..2]);
    drop(queries);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 2);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
#[ignore = "requires functional IPv6 loopback; run explicitly as host capability evidence"]
fn remote_tcp_ipv6_literal_dispatches_aaaa() {
    let listener = TcpListener::bind("[::1]:0")
        .expect("explicit IPv6 evidence run requires a loopback listener");
    let address = listener.local_addr().unwrap();
    let probe_client = TcpStream::connect(address)
        .expect("explicit IPv6 evidence run requires a loopback connection");
    let (probe_server, _) = listener.accept().unwrap();
    drop(probe_client);
    drop(probe_server);
    let fixture = TcpFixture::spawn_with_listener(
        listener,
        TcpBehavior::Answer {
            address: "2001:db8::208".parse().unwrap(),
            ttl: 60,
            fragmented: false,
        },
    );
    let plan = remote_tcp_plan_with_policy(
        fixture.address,
        "UseIPv6",
        500,
        false,
        DIRECT_OUTBOUNDS,
        None,
    );
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("remote-ipv6.test").unwrap(),
                ResolveQuery::IPV6,
            )
            .unwrap(),
        vec!["2001:db8::208".parse::<IpAddr>().unwrap()]
    );
    wait_for_tcp_queries(&fixture, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
}

#[test]
fn owner_domain_dial_uses_remote_tcp_without_queue_reentry() {
    let dns = TcpFixture::spawn(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    target_listener
        .set_nonblocking(false)
        .expect("target listener must remain blocking");
    let target_port = target_listener.local_addr().unwrap().port();
    let plan = remote_tcp_plan(dns.address, 500, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("owner-remote-dial.test").unwrap()),
        target_port,
    );

    let dialer = parts.dialer.clone();
    let (result_sender, result_receiver) = std_mpsc::sync_channel(1);
    let dial = thread::spawn(move || {
        result_sender.send(dialer.dial(&target)).unwrap();
    });
    let mut client = result_receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("owner-internal remote DNS dial self-waited")
        .unwrap();
    dial.join().unwrap();
    let (mut peer, _) = target_listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    client.write_all(b"owned").unwrap();
    let mut bytes = [0_u8; 5];
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"owned");

    wait_for_tcp_queries(&dns, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(dns.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.commands_admitted(), 1);
    assert_eq!(report.queue_saturation(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert_eq!(report.dials_succeeded(), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
}

#[test]
fn owner_domain_dial_cancels_pending_remote_tcp_without_target_connect() {
    let dns = TcpFixture::spawn(TcpBehavior::Silent);
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    target_listener.set_nonblocking(true).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("owner-remote-cancel.test").unwrap()),
        target_listener.local_addr().unwrap().port(),
    );
    let plan = remote_tcp_plan(dns.address, 2_000, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let dialer = parts.dialer.clone();
    let dial = thread::spawn(move || dialer.dial(&target));

    wait_for_tcp_queries(&dns, 1);
    let started = Instant::now();
    parts.owner.cancel();
    let error = dial.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("cancelled"), "{error}");
    assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
    wait_for_atomic(
        &dns.peer_closes,
        1,
        "owner-internal cancelled DNS dial did not close its peer",
    );
    assert_eq!(
        target_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(report.commands_admitted(), 1);
    assert_eq!(report.queue_saturation(), 0);
    assert_eq!(report.lookups_failed(), 0);
    assert_eq!(report.dials_failed(), 1);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert!(report.cancelled() >= 1);
}

#[test]
fn remote_tcp_deadline_cannot_publish_late_cache() {
    let claimed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let answer = "192.0.2.206".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::GateFirstAnswer {
        address: answer,
        ttl: 60,
        claimed: Arc::clone(&claimed),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let parts =
        spawn_configured_network(&remote_tcp_plan(fixture.address, 100, false)).unwrap();
    let resolver = parts.resolver.clone();
    let first = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("remote-late-cache.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    wait_for_flag(&entered, "remote TCP first response gate was not entered");
    let error = first.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("deadline"), "{error}");
    release.store(true, Ordering::Release);

    assert_eq!(
        lookup_v4(&parts, "remote-late-cache.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "remote-late-cache.test").unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&fixture, 2);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 2);
    assert_eq!(report.configured_tcp_queries(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    assert_eq!(report.configured_tcp_failures(), 1);
    assert_eq!(report.timeouts(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn remote_tcp_repeated_start_cancel_finish_closes_each_owned_peer() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let plan = remote_tcp_plan(fixture.address, 2_000, false);
    for round in 1..=2 {
        let parts = spawn_configured_network(&plan).unwrap();
        let resolver = parts.resolver.clone();
        let lookup = thread::spawn(move || {
            resolver.lookup(
                &DomainName::new("remote-cancel.test").unwrap(),
                ResolveQuery::IPV4,
            )
        });
        wait_for_tcp_queries(&fixture, round);
        let started = Instant::now();
        parts.owner.cancel();
        assert!(lookup.join().unwrap().is_err());
        assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
        wait_for_atomic(
            &fixture.peer_closes,
            round,
            "remote TCP cancellation did not close the owned peer",
        );
        assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.remote_tcp_dispatches(), 1);
        assert_eq!(report.configured_tcp_queries(), 1);
        assert_eq!(report.configured_tcp_connects(), 1);
        assert_eq!(report.configured_tcp_failures(), 1);
        assert!(report.cancelled() >= 1);
        assert_eq!(report.cache_inserts(), 0);
        assert_eq!(report.udp_queries(), 0);
    }
}

#[test]
fn tcp_local_ignores_remote_dispatcher_policy_and_preserves_r7p_path() {
    let answer = "192.0.2.207".parse().unwrap();
    let fixture = TcpFixture::spawn(TcpBehavior::Answer {
        address: answer,
        ttl: 60,
        fragmented: false,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[{{"address":"tcp+local://{}:{}","timeoutMs":500}}]}}"#,
        fixture.address.ip(),
        fixture.address.port()
    );
    let plan =
        prepare_core_dns(&dns, r#"[{"protocol":"blackhole","tag":"blocked"}]"#, None).unwrap();
    assert!(plan.remote_dispatcher.is_none());
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "r7p-local-path.test").unwrap(),
        vec![answer]
    );
    wait_for_tcp_queries(&fixture, 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(report.remote_tcp_dispatches(), 0);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.remote_tcp_blocked(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
}

#[test]
fn tcp_local_literal_root_bootstraps_domain_nameserver_without_udp() {
    let (root, root_udp_sentinel) = TcpFixture::spawn_with_udp_sentinel(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.119".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp+local://{}:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4","timeoutMs":500}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port()
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "tcp-bootstrap-final.test").unwrap(),
        vec!["192.0.2.119".parse::<IpAddr>().unwrap()]
    );
    wait_for_tcp_queries(&root, 1);
    let mut datagram = [0_u8; 1];
    assert_eq!(
        root_udp_sentinel
            .recv_from(&mut datagram)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.accepts.load(Ordering::Acquire), 1);
    assert_eq!(root.responses.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.bootstrap_lookups(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_policy_fallbacks(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_failures(), 0);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn remote_tcp_literal_root_bootstraps_domain_nameserver_through_dispatcher() {
    let (root, root_udp_sentinel) = TcpFixture::spawn_with_udp_sentinel(TcpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        fragmented: false,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.121".parse().unwrap(),
        ttl: 60,
    });
    let dns = format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"tcp://{}:{}","queryStrategy":"UseIPv4","timeoutMs":500,
              "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
            {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4","timeoutMs":500,
              "disableCache":true}}
        ]}}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port()
    );
    let plan = prepare_core_dns(&dns, DIRECT_OUTBOUNDS, None).unwrap();
    assert!(plan.has_remote_dispatcher());
    let parts = spawn_configured_network(&plan).unwrap();
    for domain in ["remote-bootstrap-one.test", "remote-bootstrap-two.test"] {
        assert_eq!(
            lookup_v4(&parts, domain).unwrap(),
            vec!["192.0.2.121".parse::<IpAddr>().unwrap()]
        );
    }
    wait_for_tcp_queries(&root, 1);
    let mut datagram = [0_u8; 1];
    assert_eq!(
        root_udp_sentinel
            .recv_from(&mut datagram)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.accepts.load(Ordering::Acquire), 1);
    assert_eq!(root.responses.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.remote_tcp_dispatches(), 1);
    assert_eq!(report.remote_tcp_dispatch_failures(), 0);
    assert_eq!(report.remote_tcp_blocked(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
    assert_eq!(report.configured_tcp_connects(), 1);
    assert_eq!(report.configured_tcp_failures(), 0);
    assert_eq!(report.udp_queries(), 2);
    assert_eq!(report.tcp_fallbacks(), 0);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.bootstrap_failures(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn cache_identity_partitions_all_three_dns_transports() {
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let key = |transport| CacheKey {
        domain: "transport-cache.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport,
            endpoint,
        },
        policy_id: 7,
        resolver_scope: None,
    };
    let now = Instant::now();
    let expires = now + Duration::from_mins(1);
    let transports = [
        PreparedDnsTransport::Classic,
        PreparedDnsTransport::TcpLocal,
        PreparedDnsTransport::TcpRemote,
    ];
    for source in transports {
        let mut cache = AnswerCache::default();
        assert!(cache.insert(
            key(source),
            vec!["192.0.2.120".parse().unwrap()],
            expires,
            now
        ));
        for candidate in transports {
            assert_eq!(
                cache.peek(&key(candidate), now).is_some(),
                candidate == source,
                "source={source:?} candidate={candidate:?}"
            );
        }
    }
}

#[test]
fn application_cache_touch_never_extends_the_wire_ttl() {
    let key = CacheKey {
        domain: "answer-no-touch.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::TcpLocal,
            endpoint: "127.0.0.1:53".parse().unwrap(),
        },
        policy_id: 9,
        resolver_scope: None,
    };
    let now = Instant::now();
    let expires = now + Duration::from_secs(1);
    let mut cache = AnswerCache::default();
    assert!(cache.insert(
        key.clone(),
        vec!["192.0.2.121".parse().unwrap()],
        expires,
        now
    ));
    cache.touch(&key, now + Duration::from_millis(400));
    assert!(
        cache
            .peek(&key, now + Duration::from_millis(1_100))
            .is_none()
    );
}

#[test]
fn exact_static_nameserver_uses_no_bootstrap_wire_or_cache() {
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.80".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "hosts":{{"full:resolver.test":"{}"}},
            "servers":[{{"address":"resolver.test","port":{},
                "queryStrategy":"UseIPv4","timeoutMs":500}}]
        }}"#,
        upstream.address.ip(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "static-upstream.test").unwrap(),
            vec!["192.0.2.80".parse::<IpAddr>().unwrap()]
        );
    }
    let report = parts.owner.finish().unwrap();
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 0);
    assert_eq!(report.bootstrap_cache_hits(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.endpoint_rebinds(), 0);
}

#[test]
fn literal_root_bootstrap_and_application_cache_commit_together() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.81".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        500,
    ))
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "dynamic-upstream.test").unwrap(),
            vec!["192.0.2.81".parse::<IpAddr>().unwrap()]
        );
    }
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.commands_admitted(), 2);
    assert_eq!(report.bootstrap_lookups(), 2);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn domain_nameserver_bootstrap_uses_udp_tc_tcp_fallback() {
    let (root_address, root_fixture) =
        spawn_udp_tc_tcp_fixture(Some(("127.0.0.1".parse().unwrap(), 60)));
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.117".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root_address,
        upstream.address.port(),
        500,
    ))
    .unwrap();
    assert_eq!(
        lookup_v4(&parts, "bootstrap-tcp.test").unwrap(),
        vec!["192.0.2.117".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    root_fixture.join().unwrap();
    let rebound_udp = StdUdpSocket::bind(root_address).unwrap();
    let rebound_tcp = TcpListener::bind(root_address).unwrap();
    drop((rebound_udp, rebound_tcp));
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 1);
    assert_eq!(report.bootstrap_policy_fallbacks(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn failed_bootstrap_tcp_retry_falls_back_to_the_next_literal_root() {
    let (failed_root_address, failed_root_fixture) = spawn_udp_tc_tcp_fixture(None);
    let answering_root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.118".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4","disableFallbackIfMatch":true,
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500,"domains":["full:resolver.test"],
                  "skipFallback":true}},
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500,"domains":["full:resolver.test"],
                  "skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500}}
            ]
        }}"#,
        failed_root_address.ip(),
        failed_root_address.port(),
        answering_root.address.ip(),
        answering_root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "bootstrap-tcp-root-fallback.test").unwrap(),
        vec!["192.0.2.118".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    failed_root_fixture.join().unwrap();
    let rebound_udp = StdUdpSocket::bind(failed_root_address).unwrap();
    let rebound_tcp = TcpListener::bind(failed_root_address).unwrap();
    drop((rebound_udp, rebound_tcp));
    assert_eq!(answering_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 2);
    assert_eq!(report.bootstrap_policy_fallbacks(), 1);
    assert_eq!(report.policy_fallbacks(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn bootstrap_ttl_caps_application_cache_and_refreshes_generation() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 1,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.82".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        500,
    ))
    .unwrap();
    assert!(lookup_v4(&parts, "ttl-generation.test").is_ok());
    thread::sleep(Duration::from_millis(1_100));
    assert!(lookup_v4(&parts, "ttl-generation.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
    assert_eq!(report.cache_inserts(), 2);
    assert_eq!(report.endpoint_rebinds(), 0);
}

#[test]
fn bootstrap_cache_hit_does_not_extend_the_original_ttl() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 2,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.113".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":1500,"domains":["full:resolver.test"],
                  "skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":1500}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();

    assert!(lookup_v4(&parts, "no-touch-first.test").is_ok());
    thread::sleep(Duration::from_millis(500));
    assert!(lookup_v4(&parts, "no-touch-middle.test").is_ok());
    thread::sleep(Duration::from_millis(1_800));
    assert!(lookup_v4(&parts, "no-touch-after-expiry.test").is_ok());

    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 3);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
    assert_eq!(report.cache_hits(), 0);
}

#[test]
fn multi_address_bootstrap_fails_over_in_stable_order() {
    let first = UdpFixture::spawn(UdpBehavior::Malformed);
    let second = UdpFixture::spawn_at(
        SocketAddr::new("127.0.0.2".parse().unwrap(), first.address.port()),
        UdpBehavior::Answer {
            address: "192.0.2.83".parse().unwrap(),
            ttl: 60,
        },
    );
    let root = UdpFixture::spawn(UdpBehavior::Answers {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 60,
    });
    let parts =
        spawn_configured_network(&domain_server_plan(root.address, first.address.port(), 500))
            .unwrap();
    assert_eq!(
        lookup_v4(&parts, "endpoint-failover.test").unwrap(),
        vec!["192.0.2.83".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(first.requests.load(Ordering::Acquire), 1);
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.endpoint_failovers(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
}

#[test]
fn silent_first_endpoint_gets_a_bounded_slice_before_failover() {
    let first = UdpFixture::spawn(UdpBehavior::Silent);
    let second = UdpFixture::spawn_at(
        SocketAddr::new("127.0.0.2".parse().unwrap(), first.address.port()),
        UdpBehavior::Answer {
            address: "192.0.2.109".parse().unwrap(),
            ttl: 60,
        },
    );
    let root = UdpFixture::spawn(UdpBehavior::Answers {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 60,
    });
    let parts =
        spawn_configured_network(&domain_server_plan(root.address, first.address.port(), 200))
            .unwrap();
    assert_eq!(
        lookup_v4(&parts, "silent-endpoint-failover.test").unwrap(),
        vec!["192.0.2.109".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(first.requests.load(Ordering::Acquire), 1);
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.endpoint_failovers(), 1);
    assert_eq!(report.timeouts(), 0);
}

#[test]
fn dual_family_answers_never_merge_across_resolved_endpoints() {
    let first = UdpFixture::spawn(UdpBehavior::AnswerFamilyMalformedOther {
        family: QueryFamily::Ipv4,
        address: "192.0.2.110".parse().unwrap(),
        ttl: 60,
    });
    let second = UdpFixture::spawn_at(
        SocketAddr::new("127.0.0.2".parse().unwrap(), first.address.port()),
        UdpBehavior::AnswerFamily {
            family: QueryFamily::Ipv6,
            address: "2001:db8::110".parse().unwrap(),
            ttl: 60,
        },
    );
    let root = UdpFixture::spawn(UdpBehavior::Answers {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIP",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIP",
                  "timeoutMs":200}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        first.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("pinned-endpoint.test").unwrap(),
                ResolveQuery::BOTH,
            )
            .unwrap(),
        vec!["192.0.2.110".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(first.requests.load(Ordering::Acquire), 2);
    assert_eq!(second.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.endpoint_failovers(), 0);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn bootstrap_rebind_moves_to_a_new_endpoint_generation() {
    let first = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.84".parse().unwrap(),
        ttl: 60,
    });
    let second = UdpFixture::spawn_at(
        SocketAddr::new("127.0.0.2".parse().unwrap(), first.address.port()),
        UdpBehavior::Answer {
            address: "192.0.2.85".parse().unwrap(),
            ttl: 60,
        },
    );
    let root = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 1,
    });
    let parts =
        spawn_configured_network(&domain_server_plan(root.address, first.address.port(), 500))
            .unwrap();
    assert_eq!(
        lookup_v4(&parts, "endpoint-rebind.test").unwrap(),
        vec!["192.0.2.84".parse::<IpAddr>().unwrap()]
    );
    thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        lookup_v4(&parts, "endpoint-rebind.test").unwrap(),
        vec!["192.0.2.85".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(first.requests.load(Ordering::Acquire), 1);
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.endpoint_rebinds(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
}

#[test]
fn failed_application_query_does_not_commit_successful_bootstrap() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        60,
    ))
    .unwrap();
    assert!(lookup_v4(&parts, "failed-application.test").is_err());
    assert!(lookup_v4(&parts, "failed-application.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn cancellation_interrupts_silent_bootstrap_without_target_or_cache_publication() {
    let root = UdpFixture::spawn(UdpBehavior::Silent);
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.114".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        2_000,
    ))
    .unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-bootstrap-io.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while root.requests.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(root.requests.load(Ordering::Acquire), 1);

    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "silent bootstrap root exceeded the cancellation publication bound"
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(upstream.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.commands_admitted(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn cancellation_during_final_query_drops_successful_bootstrap_action() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        2_000,
    ))
    .unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-after-bootstrap.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while upstream.requests.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);

    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "silent final upstream exceeded the cancellation publication bound"
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.commands_admitted(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn cancellation_at_publication_drops_bootstrap_and_answer_actions() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.86".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        500,
    ))
    .unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("bootstrap-publication.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
}

#[test]
fn bootstrap_root_filter_falls_back_before_target_execution() {
    let rejected_root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let accepted_root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.87".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4","disableFallbackIfMatch":true,
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "domains":["full:resolver.test"],"skipFallback":true,
                  "expectedIPs":["127.0.0.2/32"]}},
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "domains":["full:resolver.test"],"skipFallback":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4"}}
            ]
        }}"#,
        rejected_root.address.ip(),
        rejected_root.address.port(),
        accepted_root.address.ip(),
        accepted_root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "bootstrap-filter.test").unwrap(),
        vec!["192.0.2.87".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(rejected_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(accepted_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.bootstrap_root_attempts(), 2);
    assert_eq!(report.bootstrap_policy_fallbacks(), 1);
    assert_eq!(report.bootstrap_filtered_answers(), 1);
}

#[test]
fn short_root_timeout_falls_back_within_the_enclosing_deadline() {
    let silent_root = UdpFixture::spawn(UdpBehavior::Silent);
    let answering_root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.111".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4","disableFallbackIfMatch":true,
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":50,
                  "domains":["full:resolver.test"],"skipFallback":true}},
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":100,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":300}}
            ]
        }}"#,
        silent_root.address.ip(),
        silent_root.address.port(),
        answering_root.address.ip(),
        answering_root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "root-timeout-fallback.test").unwrap(),
        vec!["192.0.2.111".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(silent_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(answering_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.bootstrap_root_attempts(), 2);
    assert_eq!(report.bootstrap_policy_fallbacks(), 1);
    assert_eq!(report.bootstrap_failures(), 0);
    assert_eq!(report.timeouts(), 0);
}

#[test]
fn dual_family_bootstrap_prefers_deadline_over_an_earlier_family_error() {
    let root = UdpFixture::spawn(UdpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: "2001:db8::112".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.112".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIP",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIP","timeoutMs":80,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":300}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "family-error-timeout.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.timeouts(), 1);
    assert_eq!(report.bootstrap_failures(), 1);
}

#[test]
fn bootstrap_dual_family_accepts_a_partial_root_result() {
    let root = UdpFixture::spawn(UdpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.88".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIP",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIP","timeoutMs":80,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":300}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "bootstrap-partial.test").unwrap(),
        vec!["192.0.2.88".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_failures(), 0);
}

#[test]
fn bootstrap_and_final_query_share_one_unrefreshed_attempt_deadline() {
    let root = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(50),
    });
    let upstream = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.89".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(100),
    });
    let parts = spawn_configured_network(&domain_server_plan(
        root.address,
        upstream.address.port(),
        120,
    ))
    .unwrap();
    let started = Instant::now();
    assert!(lookup_v4(&parts, "shared-deadline.test").is_err());
    let elapsed = started.elapsed();
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 1);
    assert!(elapsed < Duration::from_millis(220), "elapsed={elapsed:?}");
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.timeouts(), 1);
}

#[test]
fn silent_bootstrap_root_preserves_timeout_classification() {
    let root = UdpFixture::spawn(UdpBehavior::Silent);
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.94".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":60,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":300}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "silent-bootstrap.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.timeouts(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
}

#[test]
fn endpoint_deadline_overrides_an_earlier_failover_error() {
    let first = UdpFixture::spawn(UdpBehavior::Malformed);
    let second = UdpFixture::spawn_at(
        SocketAddr::new("127.0.0.2".parse().unwrap(), first.address.port()),
        UdpBehavior::Silent,
    );
    let root = UdpFixture::spawn(UdpBehavior::Answers {
        addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        ttl: 60,
    });
    let parts =
        spawn_configured_network(&domain_server_plan(root.address, first.address.port(), 80))
            .unwrap();
    assert!(lookup_v4(&parts, "endpoint-timeout.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(first.requests.load(Ordering::Acquire), 1);
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.endpoint_failovers(), 1);
    assert_eq!(report.timeouts(), 1);
}

#[test]
fn bootstrap_root_disable_cache_prevents_both_cache_namespaces() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.90".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "disableCache":true,"domains":["full:resolver.test"],
                  "skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4"}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "bootstrap-no-cache.test").is_ok());
    assert!(lookup_v4(&parts, "bootstrap-no-cache.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn target_disable_cache_preserves_bootstrap_cache_only() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.115".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "domains":["full:resolver.test"],"skipFallback":true,
                  "finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "disableCache":true}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "target-no-cache.test").is_ok());
    assert!(lookup_v4(&parts, "target-no-cache.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.cache_hits(), 0);
}

#[test]
fn oversized_bootstrap_answer_fails_before_target_and_counts_failure() {
    let ipv4 = (0..MAX_BOOTSTRAP_ADDRESSES)
        .map(|index| {
            Ipv4Addr::new(
                198,
                18,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let root = UdpFixture::spawn(UdpBehavior::AnswersByFamily {
        ipv4,
        ipv6: vec!["2001:db8::116".parse().unwrap()],
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.116".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIP",
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIP",
                  "timeoutMs":500,"domains":["full:resolver.test"],
                  "skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let error = lookup_v4(&parts, "bootstrap-resource-limit.test").unwrap_err();
    assert!(error.to_string().contains("exceeded its address bound"));
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(root.responses.load(Ordering::Acquire), 2);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.bootstrap_failures(), 1);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn parallel_bootstrap_root_loser_cannot_warm_either_cache() {
    let slow_root = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "127.0.0.2".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(200),
    });
    let fast_root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let upstream = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.91".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4","enableParallelQuery":true,
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":500,
                  "domains":["full:resolver.test"],"skipFallback":true}},
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":500,
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500}}
            ]
        }}"#,
        slow_root.address.ip(),
        slow_root.address.port(),
        fast_root.address.ip(),
        fast_root.address.port(),
        upstream.address.port(),
    ))
    .unwrap();
    assert_eq!(plan.servers[0].policy_id, plan.servers[1].policy_id);
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "parallel-bootstrap.test").unwrap(),
        vec!["192.0.2.91".parse::<IpAddr>().unwrap()]
    );
    let late_response_deadline = Instant::now() + Duration::from_secs(1);
    while slow_root.responses.load(Ordering::Acquire) == 0
        && Instant::now() < late_response_deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slow_root.responses.load(Ordering::Acquire), 1);
    assert_eq!(
        lookup_v4(&parts, "parallel-bootstrap-after-loser.test").unwrap(),
        vec!["192.0.2.91".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(slow_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(fast_root.requests.load(Ordering::Acquire), 1);
    assert_eq!(upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_parallel_lookups(), 1);
    assert_eq!(report.bootstrap_root_attempts(), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.bootstrap_cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 2);
}

#[test]
fn parallel_application_loser_drops_its_resolved_endpoint_actions() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let slow_upstream = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.92".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(300),
    });
    let fast = UdpFixture::spawn(UdpBehavior::DelayEvery {
        address: "192.0.2.93".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(100),
    });
    let plan = prepare_json(&format!(
        r#"{{
            "queryStrategy":"UseIPv4","enableParallelQuery":true,
            "disableFallbackIfMatch":true,
            "servers":[
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "domains":["full:resolver.test"],"skipFallback":true,"finalQuery":true}},
                {{"address":"resolver.test","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500,"domains":["domain:parallel.test"]}},
                {{"address":"{}","port":{},"queryStrategy":"UseIPv4",
                  "timeoutMs":500,"domains":["domain:parallel.test"]}}
            ]
        }}"#,
        root.address.ip(),
        root.address.port(),
        slow_upstream.address.port(),
        fast.address.ip(),
        fast.address.port(),
    ))
    .unwrap();
    assert_eq!(plan.servers[1].policy_id, plan.servers[2].policy_id);
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "first.parallel.test").unwrap(),
        vec!["192.0.2.93".parse::<IpAddr>().unwrap()]
    );
    let late_response_deadline = Instant::now() + Duration::from_secs(1);
    while slow_upstream.responses.load(Ordering::Acquire) == 0
        && Instant::now() < late_response_deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slow_upstream.responses.load(Ordering::Acquire), 1);
    assert_eq!(
        lookup_v4(&parts, "second.parallel.test").unwrap(),
        vec!["192.0.2.92".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(slow_upstream.requests.load(Ordering::Acquire), 2);
    assert_eq!(fast.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.bootstrap_cache_inserts(), 1);
    assert_eq!(report.cache_inserts(), 2);
}

#[test]
fn inactive_factory_rejects_before_starting_an_owner() {
    assert!(matches!(
        spawn_configured_network(&PreparedDnsPlan::inactive()),
        Err(ConfiguredNetworkSpawnError::InactivePlan)
    ));
}

#[test]
fn configured_network_observer_tracks_join_without_retaining_the_owner() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let observer = parts.owner.observer();
    let retained = observer.clone();
    assert_eq!(Arc::strong_count(&parts.owner.control), 1);
    let live = observer.snapshot().unwrap();
    assert_eq!(live.worker_running, Some(true));
    assert_eq!(live.worker_finished, Some(false));
    assert!(!live.worker_joined);
    assert!(!live.cancelled);
    assert_eq!(live.queued_commands, 0);
    assert_eq!(live.queue_capacity, COMMAND_QUEUE_CAPACITY);
    let report = parts.owner.finish().unwrap();
    let terminal = retained.snapshot().unwrap();
    assert!(terminal.cancelled && terminal.worker_joined && !terminal.worker_panicked);
    assert_eq!(terminal.worker_running, Some(false));
    assert_eq!(terminal.worker_finished, Some(true));
    assert_eq!(terminal.queued_commands, 0);
    assert_eq!(terminal.report, report);
    drop(parts.owner);
    assert!(observer.snapshot().is_none());
    assert!(retained.snapshot().is_none());
}

#[test]
fn retained_configured_observer_does_not_prevent_drop_join_or_accept_new_work() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let observer = parts.owner.observer();
    let resolver = parts.resolver.clone();
    drop(parts);
    assert!(observer.snapshot().is_none());
    assert!(
        resolver
            .lookup(
                &DomainName::new("observer-after-drop.test").unwrap(),
                ResolveQuery::IPV4
            )
            .is_err()
    );
}

#[test]
fn cache_retention_gauges_count_storage_separately_from_hits_and_expiry() {
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let plan = classic_plan(endpoint, 500, false);
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let key = CacheKey {
        domain: "retention.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::Classic,
            endpoint,
        },
        policy_id: 9,
        resolver_scope: None,
    };
    let expires = Instant::now() + Duration::from_secs(1);
    owner.apply_cache_actions(
        vec![CacheAction::Insert {
            key: key.clone(),
            addresses: vec!["192.0.2.121".parse().unwrap()],
            expires,
            metadata: FrontendDnsMetadata::default(),
        }],
        &counters,
    );
    assert_eq!(
        counters
            .answer_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(counters.snapshot().cache_hits(), 0);
    assert_eq!(counters.snapshot().cache_inserts(), 1);
    // Expiry changes validity without a cache mutation or eviction.
    assert!(
        owner
            .cache
            .frontend_entry(&key, expires + Duration::from_secs(1))
            .is_none()
    );
    owner.observe_cache_retention();
    assert_eq!(
        counters
            .answer_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    owner.apply_bootstrap_actions(
        vec![BootstrapCacheAction::Commit(BootstrapCacheCommit {
            server_index: 0,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(1),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: plan.servers[0].policy_id,
                transport: plan.servers[0].transport,
                endpoint,
                doh: None,
            },
            remote_binding: None,
            resolver_scope: None,
        })],
        &counters,
    );
    assert_eq!(
        counters
            .bootstrap_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(
        counters
            .bootstrap_last_endpoint_sets
            .load(Ordering::Acquire),
        1
    );
    Arc::make_mut(&mut owner.bootstrap_cache).remove_generation(0, EndpointGeneration(1));
    owner.observe_cache_retention();
    assert_eq!(
        counters
            .bootstrap_cache_retained_entries
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(
        counters
            .bootstrap_last_endpoint_sets
            .load(Ordering::Acquire),
        1
    );
}

#[test]
fn configured_network_rejects_missing_platform_coverage_before_owner_start() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let platform = crate::PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::none(),
    );
    assert!(matches!(
        spawn_configured_network_with_platform(&plan, platform.clone()),
        Err(ConfiguredNetworkSpawnError::PlatformCoverage(
            crate::PlatformNetworkError::UnsupportedPurpose {
                purpose: crate::PlatformNetworkPurpose::DnsClassicUdp,
            }
        ))
    ));
    assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
}

#[test]
fn classic_udp_and_tc_fallback_share_the_instance_platform_boundary() {
    let answer = "192.0.2.241".parse().unwrap();
    let (server, fixture) = spawn_udp_tc_tcp_fixture(Some((answer, 60)));
    let plan = classic_plan(server, 500, false);
    let (policy, platform) = recording_platform(&[
        crate::PlatformNetworkPurpose::DnsClassicUdp,
        crate::PlatformNetworkPurpose::DnsTcp,
    ]);
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();

    assert_eq!(lookup_v4(&parts, "platform-tc.test").unwrap(), vec![answer]);
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();

    assert_eq!(
        recorded_socket_events(&policy),
        vec![
            (
                1,
                crate::PlatformNetworkPurpose::DnsClassicUdp,
                crate::PlatformSocketKind::Udp,
                crate::PlatformAddressFamily::Ipv4,
            ),
            (
                2,
                crate::PlatformNetworkPurpose::DnsTcp,
                crate::PlatformSocketKind::Tcp,
                crate::PlatformAddressFamily::Ipv4,
            ),
        ]
    );
    let platform_report = platform.report();
    assert_eq!(platform_report.sockets_created(), 2);
    assert_eq!(platform_report.policy_calls(), 2);
    assert_eq!(platform_report.sockets_protected(), 2);
    assert_eq!(platform_report.sockets_bound(), 2);
    assert_eq!(platform_report.connects_started(), 1);
    assert_eq!(platform_report.connects_completed(), 1);
    assert_eq!(platform_report.failures(), 0);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.configured_tcp_connects(), 0);
}

#[test]
fn hosts_alias_drives_domain_server_selection_before_default_fallback() {
    let default = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
    });
    let matched = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.20".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:original.test":"alias.test"}},"servers":[
            {{"address":"{}","port":{},"timeoutMs":500}},
            {{"address":"{}","port":{},"timeoutMs":500,"domains":["full:alias.test"]}}
        ]}}"#,
        default.address.ip(),
        default.address.port(),
        matched.address.ip(),
        matched.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "original.test").unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(default.requests.load(Ordering::Acquire), 0);
    assert_eq!(matched.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.server_attempts(), 1);
}

#[test]
fn strict_expected_and_unexpected_rejections_fall_back_without_cache_commit() {
    for (field, rule, rejected_address) in [
        ("expectedIPs", "198.51.100.0/24", "192.0.2.10"),
        ("unexpectedIPs", "192.0.2.0/24", "192.0.2.10"),
    ] {
        let rejected = UdpFixture::spawn(UdpBehavior::Answer {
            address: rejected_address.parse().unwrap(),
            ttl: 60,
        });
        let accepted = UdpFixture::spawn(UdpBehavior::Answer {
            address: "198.51.100.20".parse().unwrap(),
            ttl: 60,
        });
        let plan = prepare_json(&format!(
            r#"{{"queryStrategy":"UseIPv4","servers":[
                {{"address":"{}","port":{},"timeoutMs":500,"{}":["{}"]}},
                {{"address":"{}","port":{},"timeoutMs":500}}
            ]}}"#,
            rejected.address.ip(),
            rejected.address.port(),
            field,
            rule,
            accepted.address.ip(),
            accepted.address.port(),
        ))
        .unwrap();
        let parts = spawn_configured_network(&plan).unwrap();
        assert_eq!(
            lookup_v4(&parts, "filter-fallback.test").unwrap(),
            vec!["198.51.100.20".parse::<IpAddr>().unwrap()]
        );
        let report = parts.owner.finish().unwrap();
        assert_eq!(rejected.requests.load(Ordering::Acquire), 1);
        assert_eq!(accepted.requests.load(Ordering::Acquire), 1);
        assert_eq!(report.server_attempts(), 2);
        assert_eq!(report.policy_fallbacks(), 1);
        assert_eq!(report.filtered_answers(), 1);
        assert_eq!(report.cache_inserts(), 1);
    }
}

#[test]
fn sequential_server_timeout_falls_back_within_one_absolute_deadline() {
    let silent = UdpFixture::spawn(UdpBehavior::Silent);
    let accepted = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.25".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"timeoutMs":100}},
            {{"address":"{}","port":{},"timeoutMs":100}}
        ]}}"#,
        silent.address.ip(),
        silent.address.port(),
        accepted.address.ip(),
        accepted.address.port(),
    ))
    .unwrap();
    assert_eq!(plan.query_timeout(), Duration::from_millis(200));
    let parts = spawn_configured_network(&plan).unwrap();
    let started = Instant::now();
    assert_eq!(
        lookup_v4(&parts, "timeout-fallback.test").unwrap(),
        vec!["198.51.100.25".parse::<IpAddr>().unwrap()]
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    let report = parts.owner.finish().unwrap();
    assert_eq!(silent.requests.load(Ordering::Acquire), 1);
    assert_eq!(accepted.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn skip_fallback_and_final_query_prevent_later_server_attempts() {
    let skipped = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
    });
    let terminal = UdpFixture::spawn(UdpBehavior::Silent);
    let later = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.30".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"timeoutMs":100,"skipFallback":true}},
            {{"address":"{}","port":{},"timeoutMs":100,"finalQuery":true}},
            {{"address":"{}","port":{},"timeoutMs":100}}
        ]}}"#,
        skipped.address.ip(),
        skipped.address.port(),
        terminal.address.ip(),
        terminal.address.port(),
        later.address.ip(),
        later.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert!(lookup_v4(&parts, "cutoff.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(skipped.requests.load(Ordering::Acquire), 0);
    assert_eq!(terminal.requests.load(Ordering::Acquire), 1);
    assert_eq!(later.requests.load(Ordering::Acquire), 0);
    assert_eq!(report.server_attempts(), 1);
}

#[test]
fn global_fallback_switches_use_match_state_and_server_zero_default() {
    for flag in ["disableFallback", "disableFallbackIfMatch"] {
        let default = UdpFixture::spawn(UdpBehavior::Answer {
            address: "192.0.2.10".parse().unwrap(),
            ttl: 60,
        });
        let matched = UdpFixture::spawn(UdpBehavior::Silent);
        let plan = prepare_json(&format!(
            r#"{{"queryStrategy":"UseIPv4","{}":true,"servers":[
                {{"address":"{}","port":{},"timeoutMs":100}},
                {{"address":"{}","port":{},"timeoutMs":100,"domains":["full:matched.test"]}}
            ]}}"#,
            flag,
            default.address.ip(),
            default.address.port(),
            matched.address.ip(),
            matched.address.port(),
        ))
        .unwrap();
        let parts = spawn_configured_network(&plan).unwrap();
        assert!(lookup_v4(&parts, "matched.test").is_err());
        assert_eq!(
            lookup_v4(&parts, "unmatched.test").unwrap(),
            vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
        );
        let report = parts.owner.finish().unwrap();
        assert_eq!(default.requests.load(Ordering::Acquire), 1);
        assert_eq!(matched.requests.load(Ordering::Acquire), 1);
        assert_eq!(report.server_attempts(), 2);
    }
}

#[test]
fn parallel_same_policy_races_but_only_the_winner_commits_cache() {
    let slow = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(200),
    });
    let fast = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.20".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":500}},
            {{"address":"{}","port":{},"timeoutMs":500}}
        ]}}"#,
        slow.address.ip(),
        slow.address.port(),
        fast.address.ip(),
        fast.address.port(),
    ))
    .unwrap();
    assert_eq!(plan.servers[0].policy_id, plan.servers[1].policy_id);
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let (_cancel, cancellation) = watch::channel(false);
    let deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
    let outcome = runtime.block_on(owner.lookup(
        "parallel-race.test",
        ResolveQuery::IPV4,
        deadline,
        cancellation,
    ));
    assert_eq!(
        outcome.result.as_ref().unwrap().as_slice(),
        &["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    owner.apply_cache_actions(outcome.cache_actions, &counters);
    let late_deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
    while slow.responses.load(Ordering::Acquire) == 0 && Instant::now() < late_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slow.responses.load(Ordering::Acquire), 1);

    // The slow loser's datagram has now really arrived at the abandoned
    // branch, but only the selected outcome's action may reach the cache.
    let now = Instant::now();
    let slow_key = CacheKey {
        domain: "parallel-race.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: plan.servers[0].transport,
            endpoint: plan.servers[0].address.literal().unwrap(),
        },
        policy_id: plan.servers[0].policy_id,
        resolver_scope: None,
    };
    let fast_key = CacheKey {
        domain: "parallel-race.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: plan.servers[1].transport,
            endpoint: plan.servers[1].address.literal().unwrap(),
        },
        policy_id: plan.servers[1].policy_id,
        resolver_scope: None,
    };
    assert!(owner.cache.peek(&slow_key, now).is_none());
    assert_eq!(
        owner.cache.peek(&fast_key, now).unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let report = counters.snapshot();
    assert_eq!(slow.requests.load(Ordering::Acquire), 1);
    assert_eq!(fast.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.parallel_lookups(), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn parallel_preserves_policy_group_priority_and_advances_after_group_failure() {
    let slow_top = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
        delay: Duration::from_millis(120),
    });
    let lower = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.20".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":400}},
            {{"address":"{}","port":{},"timeoutMs":400,"expectedIPs":["198.51.100.0/24"]}}
        ]}}"#,
        slow_top.address.ip(),
        slow_top.address.port(),
        lower.address.ip(),
        lower.address.port(),
    ))
    .unwrap();
    assert_ne!(plan.servers[0].policy_id, plan.servers[1].policy_id);
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "parallel-priority.test").unwrap(),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(slow_top.requests.load(Ordering::Acquire), 1);
    assert_eq!(lower.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.cache_inserts(), 1);

    let failed_top_a = UdpFixture::spawn(UdpBehavior::Silent);
    let failed_top_b = UdpFixture::spawn(UdpBehavior::Silent);
    let next_group = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.30".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":100}},
            {{"address":"{}","port":{},"timeoutMs":100}},
            {{"address":"{}","port":{},"timeoutMs":300,"expectedIPs":["198.51.100.0/24"]}}
        ]}}"#,
        failed_top_a.address.ip(),
        failed_top_a.address.port(),
        failed_top_b.address.ip(),
        failed_top_b.address.port(),
        next_group.address.ip(),
        next_group.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "parallel-next-group.test").unwrap(),
        vec!["198.51.100.30".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(failed_top_a.requests.load(Ordering::Acquire), 1);
    assert_eq!(failed_top_b.requests.load(Ordering::Acquire), 1);
    assert_eq!(next_group.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn simultaneous_cached_parallel_results_tie_break_by_configuration_order() {
    let plan = prepare_json(
        r#"{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {"address":"192.0.2.53","timeoutMs":500},
            {"address":"198.51.100.53","timeoutMs":500}
        ]}"#,
    )
    .unwrap();
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let now = Instant::now();
    for (server, address) in plan.servers.iter().zip([
        "192.0.2.10".parse::<IpAddr>().unwrap(),
        "198.51.100.20".parse::<IpAddr>().unwrap(),
    ]) {
        assert!(Arc::make_mut(&mut owner.cache).insert(
            CacheKey {
                domain: "tie.test".into(),
                question: CacheQuestion::Address(QueryFamily::Ipv4),
                server: CacheServerIdentity::Literal {
                    transport: server.transport,
                    endpoint: server.address.literal().unwrap(),
                },
                policy_id: server.policy_id,
                resolver_scope: None,
            },
            vec![address],
            now + Duration::from_mins(1),
            now,
        ));
    }
    let (_cancel, cancellation) = watch::channel(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let outcome = runtime.block_on(owner.lookup(
        "tie.test",
        ResolveQuery::IPV4,
        now + Duration::from_secs(1),
        cancellation,
    ));
    assert_eq!(
        outcome.result.unwrap(),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn parallel_arbiter_rejects_an_expired_entry_without_touching_ready_cache() {
    let plan = prepare_json(
        r#"{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {"address":"192.0.2.53","timeoutMs":500},
            {"address":"198.51.100.53","timeoutMs":500}
        ]}"#,
    )
    .unwrap();
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let now = Instant::now();
    for (server, address) in plan.servers.iter().zip([
        "192.0.2.10".parse::<IpAddr>().unwrap(),
        "198.51.100.20".parse::<IpAddr>().unwrap(),
    ]) {
        assert!(Arc::make_mut(&mut owner.cache).insert(
            CacheKey {
                domain: "expired-parallel.test".into(),
                question: CacheQuestion::Address(QueryFamily::Ipv4),
                server: CacheServerIdentity::Literal {
                    transport: server.transport,
                    endpoint: server.address.literal().unwrap(),
                },
                policy_id: server.policy_id,
                resolver_scope: None,
            },
            vec![address],
            now + Duration::from_mins(1),
            now,
        ));
    }
    let (_cancel, cancellation) = watch::channel(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let expired = now.checked_sub(Duration::from_millis(1)).unwrap();
    let outcome = runtime.block_on(owner.lookup(
        "expired-parallel.test",
        ResolveQuery::IPV4,
        expired,
        cancellation,
    ));
    assert_eq!(outcome.result, Err(LookupFailure::DeadlineExceeded));
    assert!(outcome.cache_actions.is_empty());
}

#[test]
fn parallel_cache_snapshot_valid_at_admission_expires_for_the_next_command() {
    let high = UdpFixture::spawn(UdpBehavior::Silent);
    let low = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.40".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":200}},
            {{"address":"{}","port":{},"timeoutMs":200,
              "expectedIPs":["198.51.100.0/24"]}}
        ]}}"#,
        high.address.ip(),
        high.address.port(),
        low.address.ip(),
        low.address.port(),
    ))
    .unwrap();
    assert_ne!(plan.servers[0].policy_id, plan.servers[1].policy_id);
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let admitted = Instant::now();
    let low_key = CacheKey {
        domain: "snapshot-expiry.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: plan.servers[1].transport,
            endpoint: plan.servers[1].address.literal().unwrap(),
        },
        policy_id: plan.servers[1].policy_id,
        resolver_scope: None,
    };
    assert!(Arc::make_mut(&mut owner.cache).insert(
        low_key.clone(),
        vec!["198.51.100.40".parse().unwrap()],
        admitted.checked_add(Duration::from_millis(100)).unwrap(),
        admitted,
    ));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();

    let (_cancel, cancellation) = watch::channel(false);
    let first = runtime.block_on(
        owner.lookup(
            "snapshot-expiry.test",
            ResolveQuery::IPV4,
            Instant::now()
                .checked_add(Duration::from_millis(400))
                .unwrap(),
            cancellation,
        ),
    );
    assert_eq!(
        first.result.as_ref().unwrap().as_slice(),
        &["198.51.100.40".parse::<IpAddr>().unwrap()]
    );
    owner.apply_cache_actions(first.cache_actions, &counters);
    assert!(owner.cache.peek(&low_key, Instant::now()).is_none());
    assert_eq!(low.requests.load(Ordering::Acquire), 0);

    let (_cancel, cancellation) = watch::channel(false);
    let second = runtime.block_on(
        owner.lookup(
            "snapshot-expiry.test",
            ResolveQuery::IPV4,
            Instant::now()
                .checked_add(Duration::from_millis(400))
                .unwrap(),
            cancellation,
        ),
    );
    assert_eq!(
        second.result.unwrap(),
        vec!["198.51.100.40".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(high.requests.load(Ordering::Acquire), 2);
    assert_eq!(low.requests.load(Ordering::Acquire), 1);
}

#[test]
fn dual_family_filter_caches_only_the_accepted_family_subset() {
    let fixture = UdpFixture::spawn(UdpBehavior::AnswerByFamily {
        ipv4: Ipv4Addr::new(192, 0, 2, 40),
        ipv6: "2001:db8::40".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","servers":[{{"address":"{}","port":{},
            "queryStrategy":"UseIP","timeoutMs":500,"expectedIPs":["192.0.2.0/24"]}}]}}"#,
        fixture.address.ip(),
        fixture.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("filtered-dual.test").unwrap(),
                ResolveQuery::BOTH
            )
            .unwrap(),
        vec!["192.0.2.40".parse::<IpAddr>().unwrap()]
    );
    assert!(
        parts
            .resolver
            .lookup(
                &DomainName::new("filtered-dual.test").unwrap(),
                ResolveQuery::IPV6,
            )
            .is_err()
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.filtered_answers(), 2);
}

#[test]
fn soft_filters_run_once_after_dual_family_answers_are_merged() {
    let fixture = UdpFixture::spawn(UdpBehavior::AnswerByFamily {
        ipv4: Ipv4Addr::new(192, 0, 2, 45),
        ipv6: "2001:db8::45".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","servers":[{{"address":"{}","port":{},
            "queryStrategy":"UseIP","timeoutMs":500,
            "expectedIPs":["192.0.2.0/24","*"],
            "unexpectedIPs":["192.0.2.45/32","*"]}}]}}"#,
        fixture.address.ip(),
        fixture.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        parts
            .resolver
            .lookup(
                &DomainName::new("soft-dual.test").unwrap(),
                ResolveQuery::BOTH
            )
            .unwrap(),
        vec!["192.0.2.45".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.filtered_answers(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn rejected_policy_does_not_pollute_equivalent_upstream_cache() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.20".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"timeoutMs":500,"expectedIPs":["192.0.2.0/24"]}},
            {{"address":"{}","port":{},"timeoutMs":500,"expectedIPs":["198.51.100.0/24"]}}
        ]}}"#,
        fixture.address.ip(),
        fixture.address.port(),
        fixture.address.ip(),
        fixture.address.port(),
    ))
    .unwrap();
    assert_ne!(plan.servers[0].policy_id, plan.servers[1].policy_id);
    let parts = spawn_configured_network(&plan).unwrap();
    for _ in 0..2 {
        assert_eq!(
            lookup_v4(&parts, "policy-cache.test").unwrap(),
            vec!["198.51.100.20".parse::<IpAddr>().unwrap()]
        );
    }
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.filtered_answers(), 2);
}

#[test]
fn cancelling_parallel_lookup_drops_every_branch_without_publication() {
    let first = UdpFixture::spawn(UdpBehavior::Silent);
    let second = UdpFixture::spawn(UdpBehavior::Silent);
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":2000}},
            {{"address":"{}","port":{},"timeoutMs":2000}}
        ]}}"#,
        first.address.ip(),
        first.address.port(),
        second.address.ip(),
        second.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("parallel-cancel.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let started = Instant::now();
    while (first.requests.load(Ordering::Acquire) == 0
        || second.requests.load(Ordering::Acquire) == 0)
        && started.elapsed() < Duration::from_secs(1)
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(first.requests.load(Ordering::Acquire), 1);
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    let cancelled = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(cancelled.elapsed() < Duration::from_secs(1));
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn dual_family_deadline_returns_partial_success_and_reuses_its_cache() {
    for (family, address) in [
        (QueryFamily::Ipv4, "192.0.2.40".parse::<IpAddr>().unwrap()),
        (QueryFamily::Ipv6, "2001:db8::40".parse::<IpAddr>().unwrap()),
    ] {
        let fixture = UdpFixture::spawn(UdpBehavior::AnswerFamily {
            family,
            address,
            ttl: 60,
        });
        let parts = spawn_configured_network(&dual_plan(fixture.address, 150)).unwrap();
        let started = Instant::now();
        for _ in 0..2 {
            assert_eq!(
                parts
                    .resolver
                    .lookup(
                        &DomainName::new("partial.test").unwrap(),
                        ResolveQuery::BOTH,
                    )
                    .unwrap(),
                vec![address]
            );
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
        assert_eq!(report.udp_queries(), 3);
        assert_eq!(report.lookups_succeeded(), 2);
        assert_eq!(report.cache_inserts(), 1);
        assert_eq!(report.cache_hits(), 1);
    }
}

#[test]
fn parallel_arbiter_accepts_partial_success_formed_at_the_command_deadline() {
    let partial = UdpFixture::spawn(UdpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: "192.0.2.45".parse().unwrap(),
        ttl: 60,
    });
    let silent = UdpFixture::spawn(UdpBehavior::Silent);
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIP","enableParallelQuery":true,"servers":[
            {{"address":"{}","port":{},"timeoutMs":100}},
            {{"address":"{}","port":{},"timeoutMs":100}}
        ]}}"#,
        partial.address.ip(),
        partial.address.port(),
        silent.address.ip(),
        silent.address.port(),
    ))
    .unwrap();
    assert_eq!(plan.servers[0].policy_id, plan.servers[1].policy_id);

    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan, Arc::clone(&counters));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let (_cancel, cancellation) = watch::channel(false);
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(100))
        .unwrap();
    let outcome = runtime.block_on(owner.lookup(
        "parallel-partial.test",
        ResolveQuery::BOTH,
        deadline,
        cancellation,
    ));

    assert_eq!(
        outcome.result.unwrap(),
        vec!["192.0.2.45".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(outcome.cache_actions.len(), 1);
    assert_eq!(partial.requests.load(Ordering::Acquire), 2);
    assert_eq!(silent.requests.load(Ordering::Acquire), 2);
}

#[test]
fn cancelling_after_one_family_answer_drops_unpublished_cache_action() {
    let fixture = UdpFixture::spawn(UdpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: "192.0.2.41".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&dual_plan(fixture.address, 2_000)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-partial.test").unwrap(),
            ResolveQuery::BOTH,
        )
    });
    let started = Instant::now();
    while fixture.requests.load(Ordering::Acquire) < 2
        && started.elapsed() < Duration::from_secs(1)
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    thread::sleep(Duration::from_millis(25));
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn cancel_linearizes_before_paused_dns_publication_and_cache_commit() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.42".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("publication-race.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(1))
        .unwrap();

    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn owner_udp_cache_disable_ttl_zero_and_source_validation() {
    let fixture = UdpFixture::spawn(UdpBehavior::WrongSourceThenAnswer {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert_eq!(
        lookup_v4(&parts, "cache.test").unwrap(),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    assert!(lookup_v4(&parts, "cache.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.bootstrap_lookups(), 0);
    assert_eq!(report.bootstrap_root_attempts(), 0);
    assert_eq!(report.bootstrap_cache_hits(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.endpoint_failovers(), 0);
    assert_eq!(report.endpoint_rebinds(), 0);

    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.11".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, true)).unwrap();
    assert!(lookup_v4(&parts, "disabled.test").is_ok());
    assert!(lookup_v4(&parts, "disabled.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 0);

    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.12".parse().unwrap(),
        ttl: 0,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert!(lookup_v4(&parts, "ttl-zero.test").is_ok());
    assert!(lookup_v4(&parts, "ttl-zero.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn nonzero_ttl_expiry_forces_a_new_wire_query() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.14".parse().unwrap(),
        ttl: 1,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    thread::sleep(Duration::from_millis(1_100));
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.udp_queries(), 2);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 2);
}

#[test]
fn timeout_and_late_response_do_not_populate_cache() {
    let fixture = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.13".parse().unwrap(),
        ttl: 60,
        // Deliberately arrives after the 200 ms network deadline but
        // inside the caller's fixed publication grace.
        delay: Duration::from_millis(250),
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 200, false)).unwrap();
    assert!(lookup_v4(&parts, "late.test").is_err());
    assert_eq!(
        lookup_v4(&parts, "late.test").unwrap(),
        vec!["192.0.2.13".parse::<IpAddr>().unwrap()]
    );
    assert!(lookup_v4(&parts, "late.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.udp_queries(), 2);
    assert_eq!(report.cache_hits(), 1);
    assert!(report.timeouts() >= 1);
}

#[test]
fn ignored_id_responses_have_fixed_saturation_bound() {
    let fixture = UdpFixture::spawn(UdpBehavior::WrongIds {
        count: MAX_IGNORED_RESPONSES + 1,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    let error = lookup_v4(&parts, "wrong-id.test").unwrap_err();
    assert!(error.to_string().contains("malformed"));
    parts.owner.finish().unwrap();
}

#[test]
fn cancel_wakes_active_lookup_rejects_later_work_and_joins() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let started = Instant::now();
    let lookup = thread::spawn(move || {
        resolver.lookup(&DomainName::new("cancel.test").unwrap(), ResolveQuery::IPV4)
    });
    while fixture.requests.load(Ordering::Acquire) == 0
        && started.elapsed() < Duration::from_secs(1)
    {
        thread::sleep(Duration::from_millis(5));
    }
    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "active UDP lookup exceeded the cancellation publication bound"
    );
    assert!(lookup_v4(&parts, "after-cancel.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert!(report.cancelled() >= 1);
}

#[test]
fn concurrent_cancel_callers_publish_one_sticky_wake() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("concurrent-cancel.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while fixture.requests.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);

    let participants = 8;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for _ in 0..participants {
        let owner = parts.owner.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            owner.cancel();
        }));
    }
    barrier.wait();
    for join in joins {
        join.join().unwrap();
    }
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert!(report.cancelled() >= 1);
}

#[test]
fn bounded_queue_saturates_without_detached_work() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 300, false)).unwrap();
    let resolver = parts.resolver.clone();
    let participants = COMMAND_QUEUE_CAPACITY + 10;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for index in 0..participants {
        let resolver = resolver.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            resolver.lookup(
                &DomainName::new(format!("queue-{index}.test")).unwrap(),
                ResolveQuery::IPV4,
            )
        }));
    }
    barrier.wait();
    for join in joins {
        let _ = join.join().unwrap();
    }
    let report = parts.owner.finish().unwrap();
    assert!(report.queue_saturation() > 0);
}

#[test]
fn abandoned_queued_command_is_skipped_without_a_second_packet() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.15".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let first_resolver = parts.resolver.clone();
    let first = thread::spawn(move || {
        first_resolver.lookup(
            &DomainName::new("queue-first.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let request_deadline = Instant::now() + Duration::from_secs(2);
    while fixture.requests.load(Ordering::Acquire) < 1 && Instant::now() < request_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let first_request_count = fixture.requests.load(Ordering::Acquire);
    if first_request_count != 1 {
        publication_release.send(()).unwrap();
        let _ = first.join();
        let _ = parts.owner.finish();
        panic!("first DNS request did not reach the fixture: got {first_request_count}");
    }
    let second_resolver = parts.resolver.clone();
    let second = thread::spawn(move || {
        second_resolver.lookup(
            &DomainName::new("queue-abandoned.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });

    let first_result = first.join().unwrap();
    let second_result = second.join().unwrap();
    let requests_before_release = fixture.requests.load(Ordering::Acquire);
    publication_release.send(()).unwrap();
    let report = parts.owner.finish().unwrap();
    assert!(first_result.is_err());
    assert!(second_result.is_err());
    assert_eq!(requests_before_release, 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.commands_admitted(), 2);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.timeouts() >= 2);
}

#[test]
fn tc_response_uses_bounded_tcp_fallback() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        let response = answer_response(&query, "192.0.2.20".parse().unwrap(), 60);
        stream
            .write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    });
    let parts = spawn_configured_network(&classic_plan(address, 1_000, false)).unwrap();
    assert_eq!(
        lookup_v4(&parts, "truncated.test").unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
}

#[test]
fn failed_tcp_retry_then_policy_fallback_are_counted_separately() {
    let (tcp, udp, first_address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let first_fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let accept_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < accept_deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        // Closing without a response makes the bounded TCP retry fail and
        // leaves the policy layer responsible for selecting server two.
    });
    let second = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.26".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","servers":[
            {{"address":"{}","port":{},"timeoutMs":500}},
            {{"address":"{}","port":{},"timeoutMs":500}}
        ]}}"#,
        first_address.ip(),
        first_address.port(),
        second.address.ip(),
        second.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "tcp-policy-fallback.test").unwrap(),
        vec!["198.51.100.26".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    first_fixture.join().unwrap();
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn cancellation_interrupts_silent_tcp_fallback_without_cache_publication() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (accepted, accepted_receiver) = std_mpsc::sync_channel(1);
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        accepted.send(()).unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    });

    let parts = spawn_configured_network(&classic_plan(address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-tcp.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    accepted_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "silent TCP fallback exceeded the cancellation publication bound"
    );
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn tcp_fallback_rejects_an_oversized_frame_before_allocating_its_body() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        let oversized = u16::try_from(MAX_DNS_MESSAGE_BYTES + 1).unwrap();
        stream.write_all(&oversized.to_be_bytes()).unwrap();
    });

    let parts = spawn_configured_network(&classic_plan(address, 1_000, false)).unwrap();
    let error = lookup_v4(&parts, "oversized-tcp.test").unwrap_err();
    assert!(error.to_string().contains("malformed"));
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.lookups_failed(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn cancel_linearizes_before_paused_connected_socket_publication() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_address = listener.local_addr().unwrap();
    let (accepted, accepted_receiver) = std_mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        accepted.send(()).unwrap();
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).unwrap()
    });
    let plan = prepare_json(r#"{"hosts":{"full:unused.test":"127.0.0.1"}}"#).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let dialer = parts.dialer.clone();
    let dial = thread::spawn(move || {
        dialer.dial(&Destination::new(
            Network::Tcp,
            Host::Ip(target_address.ip()),
            target_address.port(),
        ))
    });
    accepted_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    publication_reached
        .recv_timeout(Duration::from_secs(1))
        .unwrap();

    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(dial.join().unwrap().is_err());
    assert_eq!(peer.join().unwrap(), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn concurrent_finish_callers_join_once_and_share_the_report() {
    let plan = prepare_json(r#"{"hosts":{"full:join.test":"127.0.0.1"}}"#).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let participants = 8;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for _ in 0..participants {
        let owner = parts.owner.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            owner.finish()
        }));
    }
    barrier.wait();
    let reports = joins
        .into_iter()
        .map(|join| join.join().unwrap().unwrap())
        .collect::<Vec<_>>();
    assert!(reports.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(lookup_v4(&parts, "join.test").is_err());
    assert_eq!(parts.owner.finish().unwrap(), reports[0]);
}

#[test]
fn domain_dial_hands_off_exact_socket_that_survives_cancel() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0_u8; 5];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    });
    let plan = prepare_json(r#"{"hosts":{"full:dial.test":"127.0.0.1"}}"#).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("dial.test").unwrap()),
        port,
    );
    let mut stream = parts.dialer.dial(&target).unwrap();
    parts.owner.cancel();
    stream.write_all(b"hello").unwrap();
    assert_eq!(peer.join().unwrap(), *b"hello");
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 1);
}

#[test]
fn configured_freedom_dial_uses_the_instance_platform_boundary() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = [0_u8; 4];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    });
    let plan = prepare_json(r#"{"hosts":{"full:platform-dial.test":"127.0.0.1"}}"#).unwrap();
    let (policy, platform) = recording_platform(&[crate::PlatformNetworkPurpose::FreedomTcp]);
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("platform-dial.test").unwrap()),
        port,
    );

    let mut stream = parts.dialer.dial(&target).unwrap();
    stream.write_all(b"ping").unwrap();
    assert_eq!(peer.join().unwrap(), *b"ping");
    let report = parts.owner.finish().unwrap();

    assert_eq!(
        recorded_socket_events(&policy),
        vec![(
            1,
            crate::PlatformNetworkPurpose::FreedomTcp,
            crate::PlatformSocketKind::Tcp,
            crate::PlatformAddressFamily::Ipv4,
        )]
    );
    let platform_report = platform.report();
    assert_eq!(platform_report.sockets_created(), 1);
    assert_eq!(platform_report.policy_calls(), 1);
    assert_eq!(platform_report.sockets_protected(), 1);
    assert_eq!(platform_report.sockets_bound(), 1);
    assert_eq!(platform_report.connects_started(), 1);
    assert_eq!(platform_report.connects_completed(), 1);
    assert_eq!(platform_report.failures(), 0);
    assert_eq!(report.dials_succeeded(), 1);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered real-owner cache and late-publication scenario"
)]
fn network_scoped_configured_dns_partitions_cache_and_rejects_late_publication() {
    let answers = [
        "192.0.2.1".parse::<IpAddr>().unwrap(),
        "192.0.2.2".parse::<IpAddr>().unwrap(),
        "192.0.2.3".parse::<IpAddr>().unwrap(),
        "192.0.2.4".parse::<IpAddr>().unwrap(),
    ];
    let fixture = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: answers.to_vec(),
        ttl: 60,
    });
    let static_answer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254));
    let plan = prepare_json(&format!(
        r#"{{"queryStrategy":"UseIPv4","hosts":{{"full:static-scope.test":"{static_answer}"}},"servers":[{{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":1000}}]}}"#,
        fixture.address.ip(),
        fixture.address.port(),
    ))
    .unwrap();
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let parts = spawn_configured_network_with_platform(&plan, platform).unwrap();
    let cancel = CancellationToken::new();
    let lookup = |scope, domain: &str| {
        parts.resolver.lookup_with_context_scoped(
            &DomainName::new(domain).unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            Some(scope),
        )
    };
    let scope_a = authority.resolver_scope();
    assert_eq!(
        lookup(scope_a, "cache-scope.test").unwrap(),
        vec![answers[0]]
    );
    assert_eq!(
        lookup(scope_a, "cache-scope.test").unwrap(),
        vec![answers[0]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(
        lookup(scope_a, "static-scope.test").unwrap(),
        vec![static_answer]
    );

    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 2,
        })
        .unwrap();
    let scope_b = authority.resolver_scope();
    assert_eq!(
        lookup(scope_b, "cache-scope.test").unwrap(),
        vec![answers[1]]
    );
    assert_eq!(
        lookup(scope_b, "cache-scope.test").unwrap(),
        vec![answers[1]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);

    let (reached, release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let request_cancel = cancel.clone();
    let late = thread::spawn(move || {
        resolver.lookup_with_context_scoped(
            &DomainName::new("late-scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
            Some(scope_b),
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 3,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 3,
        })
        .unwrap();
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert!(late.join().unwrap().is_err());
    let scope_c = authority.resolver_scope();
    assert_eq!(
        lookup(scope_c, "late-scope.test").unwrap(),
        vec![answers[3]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 4);

    assert_eq!(
        lookup(scope_c, "static-scope.test").unwrap(),
        vec![static_answer]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 4);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 3);
    assert_eq!(report.cache_hits(), 2);
    assert_eq!(report.lookups_succeeded(), 7);
}

#[test]
fn network_scoped_doh_reuses_only_matching_bootstrap_and_connection_scope() {
    let root = UdpFixture::spawn(UdpBehavior::Answer {
        address: "127.0.0.1".parse().unwrap(),
        ttl: 60,
    });
    let answer = "192.0.2.196".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = remote_domain_doh_root_plan(&fixture, root.address, "/dns-query", 2_000);
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let pool = ConfiguredDohPool::test_roots_with_network(
        fixture.roots.clone(),
        109,
        platform,
        CancellationToken::new(),
    )
    .unwrap();
    let parts = spawn_configured_network_with_doh_pool(&plan, Some(pool.clone())).unwrap();
    let cancel = CancellationToken::new();
    let lookup = |scope, domain: &str| {
        parts.resolver.lookup_with_context_scoped(
            &DomainName::new(domain).unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            Some(scope),
        )
    };
    let scope_a = authority.resolver_scope();
    assert_eq!(
        lookup(scope_a, "first-scope-a.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup(scope_a, "second-scope-a.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 1);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);

    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 2,
        })
        .unwrap();
    let scope_b = authority.resolver_scope();
    assert_eq!(
        lookup(scope_b, "first-scope-b.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup(scope_b, "second-scope-b.domain-doh.test").unwrap(),
        vec![answer]
    );
    assert_eq!(root.requests.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 4);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(pool.test_slot_count(), 1);

    let report = parts.owner.finish().unwrap();
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(report.bootstrap_lookups(), 4);
    assert_eq!(report.bootstrap_cache_inserts(), 2);
    assert_eq!(report.bootstrap_cache_hits(), 2);
    assert_eq!(report.configured_tcp_connects(), 2);
    fixture.assert_healthy();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DoT TLS config test verifying NTP time provider and dynamic trust roots"
)]
fn resolved_dot_tls_config_uses_ntp_time_provider_and_dynamic_trust_roots() {
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::ClientConnection;

    fn make_ca_and_future_leaf(
        cn: &str,
        dns_name: &str,
    ) -> (String, CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = date_time_ymd(2020, 1, 1);
        ca_params.not_after = date_time_ymd(2050, 1, 1);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let ca_key = KeyPair::generate().unwrap();
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
        let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

        let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        leaf_params.not_before = date_time_ymd(2040, 1, 1);
        leaf_params.not_after = date_time_ymd(2040, 12, 31);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        (
            ca_pem,
            leaf_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
    }

    fn try_tls_handshake(
        client_cfg: &Arc<rustls::ClientConfig>,
        leaf_der: CertificateDer<'static>,
        leaf_key: PrivateKeyDer<'static>,
        host: &str,
    ) -> Result<(), rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], leaf_key)
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            Arc::clone(client_cfg),
            ServerName::try_from(host.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                client.read_tls(&mut cursor).unwrap();
                client.process_new_packets()?;
            }
        }
        assert!(!client.is_handshaking());
        Ok(())
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "weneed-dot-ntp-roots-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let ca_file = tmp_dir.join("ca.pem");
    let (ca1_pem, leaf1_der, leaf1_key) = make_ca_and_future_leaf("DoT-CA-1", "dot.ntp.test");
    let (ca2_pem, leaf2_der, leaf2_key) = make_ca_and_future_leaf("DoT-CA-2", "dot.ntp.test");
    std::fs::write(&ca_file, &ca1_pem).unwrap();

    let cfg_json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {"enabled": true},
            "trust": {
                "store": "none",
                "caCertFiles": [ca_file.to_string_lossy()],
                "autoReload": true
            }
        },
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"a.test": "127.0.0.1"}}}],
            "final": "h"
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let reg = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    reg.set_ntp_enabled(true);

    let empty_roots = Arc::new(RootCertStore::empty());
    let dot_cfg = super::build_resolved_dot_tls_config(Some(&reg), &empty_roots).unwrap();
    assert_eq!(dot_cfg.alpn_protocols, vec![b"dot".to_vec()]);

    // 1. Before NTP shift, 2040-valid leaf MUST fail verification (NotValidYet).
    assert!(
        try_tls_handshake(&dot_cfg, leaf1_der.clone(), leaf1_key.clone_key(), "dot.ntp.test")
            .is_err(),
        "future leaf must fail before NTP clock shifts into 2040"
    );

    // 2. Shift LiveReloadRegistry's NtpClock to 2040-06-15T00:00:00Z (unix secs 2_223_331_200).
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_ms = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_ms, target_2040_ms, 5);
    try_tls_handshake(&dot_cfg, leaf1_der, leaf1_key, "dot.ntp.test")
        .expect("DoT TLS config must use NtpTimeProvider and accept 2040 leaf after NTP shift");

    // 3. Hot-reload CA file to CA2; the SAME dot_cfg must dynamically trust Leaf2!
    assert!(
        try_tls_handshake(&dot_cfg, leaf2_der.clone(), leaf2_key.clone_key(), "dot.ntp.test")
            .is_err(),
        "Leaf2 must fail before CA2 is reloaded"
    );
    std::fs::write(&ca_file, &ca2_pem).unwrap();
    let _ = reg.poll_once();
    try_tls_handshake(&dot_cfg, leaf2_der, leaf2_key, "dot.ntp.test")
        .expect("DoT TLS config must dynamically verify Leaf2 after trust root hot-reload");

    // 4. Verify native DNS prepare wires SharedRouteEnv to LiveReloadRegistry's NtpClock.
    {
        let _scope = crate::live_reload::enter_prepare_scope(&reg);
        let prepared = super::prepare_dns_plan(plan.dns()).unwrap();
        let native = prepared.native.as_ref().unwrap();
        let env_now = native.plan.shared_route_env().current_unix_ms();
        assert!(
            (env_now - target_2040_ms).abs() < 60_000,
            "native DNS SharedRouteEnv must reflect NtpClock offset (got {env_now}, expected ~{target_2040_ms})"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

mod network_resource {
    include!("../config_driven_dns_network_resource_tests.rs");
}
