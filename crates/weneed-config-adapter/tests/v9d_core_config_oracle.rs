// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{CoreConfigPlan, parse_core_config_json};

const FIXTURE: &str = include_str!("../fixtures/v9d-core-config.txt");
const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[test]
fn matches_frozen_v9d_core_composition() {
    let cases = [
        ("empty", "{}".to_owned()),
        (
            "nulls_and_transport",
            r#"{"transport":{},"inbounds":null,"outbounds":null,"routing":null,"dns":null}"#
                .to_owned(),
        ),
        (
            "full",
            format!(
                r#"{{
                    "transport":{{}},
                    "inbounds":[
                        {{"protocol":"vless","tag":"first","port":443,"settings":{{"clients":[],"decryption":"none"}}}},
                        {{"protocol":"vless","tag":"second","port":8443,"settings":{{"clients":[],"decryption":"none"}}}}
                    ],
                    "outbounds":[
                        {{"protocol":"vless","tag":"proxy","settings":{{"address":"proxy.example","port":443,"id":"{ID}","encryption":"none"}}}},
                        {{"protocol":"direct","tag":"direct","settings":{{}}}},
                        {{"protocol":"block","tag":"blocked","settings":{{}}}}
                    ],
                    "routing":{{"domainStrategy":"IPIfNonMatch","rules":[{{"type":"field","outboundTag":"direct","domain":["full:example.com"]}}]}},
                    "dns":{{"servers":["1.1.1.1"]}}
                }}"#
            ),
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source)| {
            let plan = parse_core_config_json(&source).unwrap();
            format!("{name}|{}", summary(&plan))
        })
        .collect::<Vec<_>>();
    let expected = FIXTURE.lines().collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

fn summary(plan: &CoreConfigPlan) -> Value {
    json!({
        "dns": plan.dns().is_some(),
        "inboundTags": plan.inbounds().iter().map(weneed_config_adapter::InboundHandlerPlan::tag).collect::<Vec<_>>(),
        "outboundTags": plan.outbounds().iter().map(weneed_config_adapter::OutboundHandlerPlan::tag).collect::<Vec<_>>(),
        "routing": plan.routing().is_some(),
    })
}
