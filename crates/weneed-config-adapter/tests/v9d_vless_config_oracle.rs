// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use serde_json::{Value, json};
use weneed_config_adapter::{
    AddressPlan, VlessFlow, VlessInboundDecryptionPlan, VlessInboundPlan, VlessInboundUserPlan,
    VlessOutboundEncryptionPlan, VlessOutboundPlan, VlessOutboundUserPlan, VlessPaddingPlan,
    VlessRoundTrip, VlessXorMode, parse_vless_inbound_json, parse_vless_outbound_json,
};

const FIXTURE: &str = include_str!("../fixtures/v9d-vless-config.txt");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const X25519_ZERO: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn matches_frozen_v9d_vless_plans() {
    let mlkem_public = "A".repeat(1_579);
    let mlkem_seed = "A".repeat(86);
    let cases = [
        (
            "inbound_clients",
            r#"{
                "users":[{"id":"this-invalid-user-must-be-shadowed"}],
                "clients":[{"id":"example","email":"fixture@example.com","level":3}],
                "decryption":"none","flow":"xtls-rprx-vision"
            }"#
            .to_owned(),
            true,
        ),
        (
            "inbound_mlkem",
            format!(
                r#"{{
                    "users":[],
                    "decryption":"mlkem768x25519plus.random.1800-3000s.100-111-1111.75-0-111.{mlkem_seed}.{X25519_ZERO}"
                }}"#
            ),
            true,
        ),
        (
            "outbound_simplified",
            format!(
                r#"{{
                    "address":"edge.example","port":443,"id":"{UUID}",
                    "flow":"xtls-rprx-vision","encryption":"none",
                    "vnext":[{{"definitely":"ignored"}}]
                }}"#
            ),
            false,
        ),
        (
            "outbound_mlkem",
            format!(
                r#"{{
                    "vnext":[{{"address":"[2001:db8::1]","port":8443,"users":[{{
                        "id":"example","email":"fixture@example.com","level":7,
                        "flow":"xtls-rprx-vision-udp443",
                        "encryption":"mlkem768x25519plus.random.1rtt.100-111-1111.75-0-111.{X25519_ZERO}.{mlkem_public}"
                    }}]}}]
                }}"#
            ),
            false,
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source, inbound)| {
            let summary = if inbound {
                inbound_summary(&parse_vless_inbound_json(&source).unwrap())
            } else {
                outbound_summary(&parse_vless_outbound_json(&source).unwrap())
            };
            format!("{name}|{summary}")
        })
        .collect::<Vec<_>>();
    let expected = FIXTURE.lines().collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

fn inbound_summary(plan: &VlessInboundPlan) -> Value {
    let (mode, xor_mode, seconds_from, seconds_to, padding, key_lengths) = match plan.decryption() {
        VlessInboundDecryptionPlan::None => ("none", 0, 0, 0, String::new(), Value::Null),
        VlessInboundDecryptionPlan::MlKem768X25519Plus {
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
            secret_keys,
            ..
        } => (
            "mlkem768x25519plus",
            xor_mode_number(*xor_mode),
            *seconds_from,
            seconds_to.unwrap_or(0),
            padding_text(padding.as_ref()),
            json!(
                secret_keys
                    .iter()
                    .map(|key| key.bytes().len())
                    .collect::<Vec<_>>()
            ),
        ),
    };
    json!({
        "decryptionMode": mode,
        "fallbackCount": 0,
        "keyLengths": key_lengths,
        "padding": padding,
        "secondsFrom": seconds_from,
        "secondsTo": seconds_to,
        "users": plan.users().iter().map(inbound_user_summary).collect::<Vec<_>>(),
        "xorMode": xor_mode,
    })
}

fn inbound_user_summary(user: &VlessInboundUserPlan) -> Value {
    json!({
        "email": user.email(),
        "encryptionMode": "",
        "flow": flow_text(user.flow()),
        "id": uuid_text(user.id()),
        "keyLengths": Value::Null,
        "level": user.level(),
        "padding": "",
        "seconds": 0,
        "xorMode": 0,
    })
}

fn outbound_summary(plan: &VlessOutboundPlan) -> Value {
    json!({
        "address": address_text(plan.address()),
        "addressKind": match plan.address() {
            AddressPlan::Ip(_) => "ip",
            AddressPlan::Domain(_) => "domain",
        },
        "port": plan.port(),
        "user": outbound_user_summary(plan.user()),
    })
}

fn outbound_user_summary(user: &VlessOutboundUserPlan) -> Value {
    let (mode, xor_mode, seconds, padding, key_lengths) = match user.encryption() {
        VlessOutboundEncryptionPlan::None => ("none", 0, 0, String::new(), Value::Null),
        VlessOutboundEncryptionPlan::MlKem768X25519Plus {
            xor_mode,
            round_trip,
            padding,
            public_keys,
        } => (
            "mlkem768x25519plus",
            xor_mode_number(*xor_mode),
            u8::from(*round_trip == VlessRoundTrip::ZeroRtt),
            padding_text(padding.as_ref()),
            json!(
                public_keys
                    .iter()
                    .map(|key| key.bytes().len())
                    .collect::<Vec<_>>()
            ),
        ),
    };
    json!({
        "email": user.email(),
        "encryptionMode": mode,
        "flow": flow_text(user.flow()),
        "id": uuid_text(user.id()),
        "keyLengths": key_lengths,
        "level": user.level(),
        "padding": padding,
        "seconds": seconds,
        "xorMode": xor_mode,
    })
}

fn padding_text(plan: Option<&VlessPaddingPlan>) -> String {
    let Some(plan) = plan else {
        return String::new();
    };
    let mut components = Vec::with_capacity(plan.lengths().len() + plan.gaps_millis().len());
    for (index, length) in plan.lengths().iter().copied().enumerate() {
        components.push(format!(
            "{}-{}-{}",
            length.probability_percent(),
            length.from(),
            length.to()
        ));
        if let Some(gap) = plan.gaps_millis().get(index).copied() {
            components.push(format!(
                "{}-{}-{}",
                gap.probability_percent(),
                gap.from(),
                gap.to()
            ));
        }
    }
    components.join(".")
}

const fn xor_mode_number(mode: VlessXorMode) -> u8 {
    match mode {
        VlessXorMode::Native => 0,
        VlessXorMode::XorPublic => 1,
        VlessXorMode::Random => 2,
    }
}

const fn flow_text(flow: VlessFlow) -> &'static str {
    match flow {
        VlessFlow::None => "",
        VlessFlow::Vision => "xtls-rprx-vision",
        VlessFlow::VisionUdp443 => "xtls-rprx-vision-udp443",
    }
}

fn address_text(address: &AddressPlan) -> String {
    match address {
        AddressPlan::Ip(IpAddr::V6(value)) => format!("[{value}]"),
        AddressPlan::Ip(IpAddr::V4(value)) => value.to_string(),
        AddressPlan::Domain(value) => value.clone(),
    }
}

fn uuid_text(value: [u8; 16]) -> String {
    let hex = value.map(|byte| format!("{byte:02x}"));
    format!(
        "{}{}{}{}-{}{}-{}{}-{}{}-{}{}{}{}{}{}",
        hex[0],
        hex[1],
        hex[2],
        hex[3],
        hex[4],
        hex[5],
        hex[6],
        hex[7],
        hex[8],
        hex[9],
        hex[10],
        hex[11],
        hex[12],
        hex[13],
        hex[14],
        hex[15]
    )
}
