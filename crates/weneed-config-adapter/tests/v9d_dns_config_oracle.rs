// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    AddressPlan, DnsDomainKind, DnsDomainRulePlan, DnsHostMappingPlan, DnsIpRulePlan,
    DnsNameServerPlan, DnsPlan, DnsQueryStrategy, parse_dns_json,
};

const FIXTURE: &str = include_str!("../fixtures/v9d-dns-config.txt");

#[test]
fn matches_frozen_v9d_dns_plans() {
    let cases = [
        ("empty", r"{}"),
        (
            "advanced",
            r#"{
                "servers":[
                    "1.1.1.1",
                    {
                        "address":"8.8.8.8","port":5353,"clientIp":"192.0.2.7",
                        "skipFallback":true,
                        "domains":["full:Example.COM","domain:example.org","keyword:needle","plain"],
                        "expectedIPs":["*","192.0.2.129/24"],
                        "expectIPs":["198.51.100.0/24"],
                        "unexpectedIPs":["*","2001:db8::/32"],
                        "queryStrategy":"use-ipv4","tag":"Direct","timeoutMs":1500,
                        "disableCache":false,"serveStale":true,"serveExpiredTTL":30,
                        "finalQuery":true
                    },
                    {
                        "address":"localhost","expectIPs":["203.0.113.0/24"],
                        "queryStrategy":"USE_SYS","disableCache":true
                    }
                ],
                "clientIp":"2001:db8::1","tag":"dns-in","queryStrategy":"use-ip6",
                "disableCache":true,"serveStale":true,"serveExpiredTTL":60,
                "disableFallback":true,"disableFallbackIfMatch":true,
                "enableParallelQuery":true,
                "hosts":{
                    "full:example.com":"192.0.2.1",
                    "domain:alias.example":"target.example",
                    "keyword:multi":["192.0.2.2","2001:db8::2"]
                }
            }"#,
        ),
        (
            "policy",
            r#"{
                "queryStrategy":"unknown-means-use-ip",
                "servers":[
                    {"address":"9.9.9.9","domains":["domain:B.example","full:a.example"],"tag":"EDGE"},
                    {"address":"149.112.112.112","domains":["full:A.EXAMPLE","domain:b.example"],"tag":"edge"},
                    {"address":"1.0.0.1","expectedIPs":[],"expectIPs":["203.0.113.0/24"]},
                    {"address":"1.1.1.1","expectedIPs":["192.0.2.0/24"],"expectIPs":["203.0.113.0/24"]}
                ],
                "hosts":{"full:empty":[],"full:first-domain":["192.0.2.9","alias.example","192.0.2.10"]}
            }"#,
        ),
        (
            "policy-edge",
            r#"{
                "servers":[
                    {"address":"9.9.9.9","tag":"Ä"},
                    {"address":"149.112.112.112","tag":"ä","domains":["[]"]},
                    {"address":"1.1.1.1"},
                    {"address":"1.0.0.1","domains":[""]}
                ]
            }"#,
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source)| format!("{name}|{}", dns_summary(&parse_dns_json(source).unwrap())))
        .collect::<Vec<_>>();
    assert_eq!(actual, FIXTURE.lines().collect::<Vec<_>>());
}

fn dns_summary(plan: &DnsPlan) -> Value {
    json!({
        "clientIp": plan.client_ip().map(|address| address.to_string()),
        "disableCache": plan.disable_cache(),
        "disableFallback": plan.disable_fallback(),
        "disableFallbackIfMatch": plan.disable_fallback_if_match(),
        "enableParallelQuery": plan.enable_parallel_query(),
        "hosts": plan.hosts().iter().map(host_summary).collect::<Vec<_>>(),
        "queryStrategy": query_strategy(plan.query_strategy()),
        "serveExpiredTtl": plan.serve_expired_ttl(),
        "serveStale": plan.serve_stale(),
        "servers": plan.servers().iter().map(server_summary).collect::<Vec<_>>(),
        "tag": plan.tag(),
    })
}

fn server_summary(server: &DnsNameServerPlan) -> Value {
    json!({
        "actPrior": server.act_prior(),
        "actUnprior": server.act_unprior(),
        "address": address_summary(server.address()),
        "clientIp": server.client_ip().map(|address| address.to_string()),
        "disableCache": server.disable_cache(),
        "domains": server.domains().iter().map(domain_summary).collect::<Vec<_>>(),
        "expectedIps": server.expected_ips().iter().copied().map(ip_summary).collect::<Vec<_>>(),
        "finalQuery": server.final_query(),
        "policyId": server.policy_id(),
        "port": server.port(),
        "queryStrategy": query_strategy(server.query_strategy()),
        "serveExpiredTtl": server.serve_expired_ttl(),
        "serveStale": server.serve_stale(),
        "skipFallback": server.skip_fallback(),
        "tag": server.tag(),
        "timeoutMs": server.timeout_ms(),
        "unexpectedIps": server.unexpected_ips().iter().copied().map(ip_summary).collect::<Vec<_>>(),
    })
}

fn host_summary(host: &DnsHostMappingPlan) -> Value {
    json!({
        "domain": domain_summary(host.domain()),
        "ips": host.ips().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "proxiedDomain": host.proxied_domain().unwrap_or_default(),
    })
}

fn address_summary(address: &AddressPlan) -> Value {
    match address {
        AddressPlan::Ip(address) => json!({"kind":"ip","value":address.to_string()}),
        AddressPlan::Domain(domain) => json!({"kind":"domain","value":domain}),
    }
}

fn domain_summary(domain: &DnsDomainRulePlan) -> Value {
    json!({
        "kind": match domain.kind() {
            DnsDomainKind::Full => "Full",
            DnsDomainKind::Suffix => "Domain",
            DnsDomainKind::Substring => "Substr",
        },
        "value": domain.value(),
    })
}

fn ip_summary(rule: DnsIpRulePlan) -> Value {
    json!({"address":rule.address().to_string(),"prefix":rule.prefix()})
}

const fn query_strategy(strategy: DnsQueryStrategy) -> &'static str {
    match strategy {
        DnsQueryStrategy::UseIp => "USE_IP",
        DnsQueryStrategy::UseIpv4 => "USE_IP4",
        DnsQueryStrategy::UseIpv6 => "USE_IP6",
        DnsQueryStrategy::UseSystem => "USE_SYS",
    }
}
