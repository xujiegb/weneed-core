// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    RoutingDomainKind, RoutingDomainStrategy, RoutingNetwork, RoutingPlan, RoutingRulePlan,
    parse_routing_json,
};

const FIXTURE: &str = include_str!("../fixtures/v9d-routing-config.txt");

#[test]
fn matches_frozen_v9d_routing_plans() {
    let cases = [
        ("empty", r"{}"),
        (
            "mixed",
            r#"{
                "domainStrategy":"IPIfNonMatch",
                "rules":[{
                    "type":"field","ruleTag":"web","outboundTag":"proxy",
                    "balancerTag":"ignored-by-outbound-precedence",
                    "domains":["full:Example.COM","domain:example.org","keyword:needle","plain"],
                    "ip":["192.0.2.129/24","2001:db8::1"],
                    "port":"80, 443-445","network":"tcp,udp"
                }],
                "balancers":[]
            }"#,
        ),
        (
            "overrides",
            r#"{
                "domainStrategy":"IpOnDemand",
                "rules":[
                    {
                        "outboundTag":"direct","domain":["full:ignored.example"],
                        "domains":[],"port":443,"source":["192.0.2.1"],"sourceIP":[]
                    },
                    {"outboundTag":"zero","network":["UDP"],"port":"0"},
                    {"outboundTag":"numeric-zero","network":"tcp","port":0}
                ]
            }"#,
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source)| {
            format!(
                "{name}|{}",
                routing_summary(&parse_routing_json(source).unwrap())
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(actual, FIXTURE.lines().collect::<Vec<_>>());
}

fn routing_summary(plan: &RoutingPlan) -> Value {
    json!({
        "rules": plan.rules().iter().map(rule_summary).collect::<Vec<_>>(),
        "strategy": match plan.strategy() {
            RoutingDomainStrategy::AsIs => "AsIs",
            RoutingDomainStrategy::IpIfNonMatch => "IpIfNonMatch",
            RoutingDomainStrategy::IpOnDemand => "IpOnDemand",
        },
    })
}

fn rule_summary(rule: &RoutingRulePlan) -> Value {
    json!({
        "domains": rule.domains().iter().map(|domain| json!({
            "kind": match domain.kind() {
                RoutingDomainKind::Full => "Full",
                RoutingDomainKind::Suffix => "Domain",
                RoutingDomainKind::Substring => "Substr",
            },
            "value": domain.value(),
        })).collect::<Vec<_>>(),
        "ips": rule.ips().iter().copied().map(|ip| json!({
            "address": ip.address().to_string(),
            "prefix": ip.prefix(),
        })).collect::<Vec<_>>(),
        "networks": rule.networks().iter().map(|network| match network {
            RoutingNetwork::Tcp => "TCP",
            RoutingNetwork::Udp => "UDP",
        }).collect::<Vec<_>>(),
        "outboundTag": rule.outbound_tag(),
        "ports": rule.ports().iter().copied().map(|port| json!({
            "from": port.from(),
            "to": port.to(),
        })).collect::<Vec<_>>(),
        "ruleTag": rule.rule_tag().unwrap_or_default(),
    })
}
