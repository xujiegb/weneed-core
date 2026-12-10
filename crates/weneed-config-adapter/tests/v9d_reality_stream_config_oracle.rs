// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    Presence, RealityFingerprint, RealityPlan, RealityTargetPlan, StreamNetwork, StreamPlan,
    StreamSecurityPlan, XhttpMode, parse_stream_json,
};

const FIXTURE: &str = include_str!("../fixtures/v9d-reality-stream-config.txt");
const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn matches_frozen_v9d_reality_and_stream_plans() {
    let mldsa = "A".repeat(2_603);
    let cases = [
        ("defaults", "{}".to_owned()),
        (
            "client",
            format!(
                r#"{{
                    "address":"edge.example","port":8443,
                    "network":"xhttp","security":"reality",
                    "realitySettings":{{
                        "fingerprint":"hellochrome_auto","serverName":"cdn.example",
                        "publicKey":"ignored-by-password","password":"{ZERO_KEY}",
                        "shortId":"0102","spiderX":""
                    }},
                    "xhttpSettings":{{"host":"cdn.example","path":"/api","mode":"packet-up",
                        "xmux":{{"maxConcurrency":"16-32"}}}},
                    "splithttpSettings":{{"mode":"stream-one"}}
                }}"#
            ),
        ),
        (
            "client_mldsa",
            format!(
                r#"{{
                    "network":"splithttp","security":"reality",
                    "realitySettings":{{
                        "serverName":"pq.example","password":"{ZERO_KEY}",
                        "shortId":"","mldsa65Verify":"{mldsa}"
                    }}
                }}"#
            ),
        ),
        (
            "server",
            format!(
                r#"{{
                    "network":"xhttp","security":"reality",
                    "realitySettings":{{
                        "dest":"ignored.example:8443","target":"origin.example:443",
                        "type":"tcp","serverNames":["origin.example"],
                        "privateKey":"{ZERO_KEY}","minClientVer":"26.6.27",
                        "maxClientVer":"26.6.30","maxTimeDiff":60,
                        "shortIds":["","0102"],
                        "limitFallbackUpload":{{}},"limitFallbackDownload":null
                    }},
                    "xhttpSettings":{{"mode":"stream-one","path":"/download"}}
                }}"#
            ),
        ),
        (
            "raw_alias",
            r#"{
                "network":"tcp",
                "rawSettings":{},
                "tcpSettings":{"header":{"type":"unsupported-shadow"}}
            }"#
            .to_owned(),
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source)| {
            let plan = parse_stream_json(&source).unwrap();
            format!("{name}|{}", stream_summary(&plan))
        })
        .collect::<Vec<_>>();
    let expected = FIXTURE
        .lines()
        .map(|line| {
            if let Some(body) = line.strip_prefix("client_mldsa|") {
                // This fixture records legacy Xray implicit Chrome. The candidate
                // selects native rustls for the same omitted field.
                let mut stream: Value = serde_json::from_str(body).unwrap();
                assert_eq!(stream["reality"]["fingerprint"], "chrome133");
                stream["reality"]["fingerprint"] = json!("rustls");
                format!("client_mldsa|{stream}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

fn stream_summary(plan: &StreamPlan) -> Value {
    let protocol_name = match plan.network() {
        StreamNetwork::Tcp => "tcp",
        StreamNetwork::Xhttp => "splithttp",
        StreamNetwork::Ws => "websocket",
        StreamNetwork::Grpc => "grpc",
        StreamNetwork::HttpUpgrade => "httpupgrade",
        StreamNetwork::Http1 => "http1",
        StreamNetwork::H2 => "h2",
        StreamNetwork::Mkcp => "mkcp",
        StreamNetwork::Quic => "quic",
    };
    let (security_type, reality) = match plan.security() {
        StreamSecurityPlan::None => ("", Value::Null),
        StreamSecurityPlan::Tls(_) => ("xray.transport.internet.tls.Config", Value::Null),
        StreamSecurityPlan::Reality(reality) => (
            "xray.transport.internet.reality.Config",
            reality_summary(reality),
        ),
    };
    let (xhttp_host, xhttp_path, xhttp_mode, xhttp_max_concurrency) = plan.xhttp().map_or_else(
        || ("", "", "", Value::Null),
        |xhttp| {
            let mode = match xhttp.mode() {
                XhttpMode::Auto => "auto",
                XhttpMode::PacketUp => "packet-up",
                XhttpMode::StreamUp => "stream-up",
                XhttpMode::StreamOne => "stream-one",
            };
            let max_concurrency = match xhttp.xmux().max_concurrency() {
                Presence::Omitted => Value::Null,
                Presence::Present(range) => json!([range.from(), range.to()]),
            };
            (xhttp.host(), xhttp.path(), mode, max_concurrency)
        },
    );
    json!({
        "address": plan.address().unwrap_or(""),
        "port": plan.port().unwrap_or(0),
        "protocolName": protocol_name,
        "reality": reality,
        "securityType": security_type,
        "xhttpHost": xhttp_host,
        "xhttpMaxConcurrency": xhttp_max_concurrency,
        "xhttpMode": xhttp_mode,
        "xhttpPath": xhttp_path,
    })
}

fn reality_summary(plan: &RealityPlan) -> Value {
    match plan {
        RealityPlan::Client(plan) => {
            let fingerprint = match plan.fingerprint() {
                None => "rustls",
                Some(RealityFingerprint::Chrome133) => "chrome133",
                Some(_) => {
                    panic!("the V9D comparison only exercises explicit Chrome and omitted profiles")
                }
            };
            json!({
                "dest": "",
                "fingerprint": fingerprint,
                "limitFallbackDownloadAfter": 0,
                "limitFallbackDownloadBurst": 0,
                "limitFallbackDownloadPerSec": 0,
                "limitFallbackUploadAfter": 0,
                "limitFallbackUploadBurst": 0,
                "limitFallbackUploadPerSec": 0,
                "masterKeyLog": "",
                "maxClientVer": "",
                "maxTimeDiff": 0,
                "minClientVer": "",
                "mldsa65SeedLength": 0,
                "mldsa65VerifyLength": plan.mldsa65_verify().map_or(0, <[u8]>::len),
                "privateKey": "",
                "publicKey": encode_hex(plan.public_key()),
                "serverName": plan.server_name(),
                "serverNames": Value::Null,
                "shortId": encode_hex(plan.short_id()),
                "shortIds": Vec::<String>::new(),
                "show": false,
                "spiderX": plan.spider_x(),
                "spiderY": vec![0_i64; 10],
                "type": "",
                "xver": 0,
            })
        }
        RealityPlan::Server(plan) => {
            let target = match plan.target() {
                RealityTargetPlan::Tcp { host, port } if host.contains(':') => {
                    format!("[{host}]:{port}")
                }
                RealityTargetPlan::Tcp { host, port } => format!("{host}:{port}"),
                RealityTargetPlan::Unix { path, .. } => path.to_string(),
            };
            json!({
                "dest": target,
                "fingerprint": "",
                "limitFallbackDownloadAfter": 0,
                "limitFallbackDownloadBurst": 0,
                "limitFallbackDownloadPerSec": 0,
                "limitFallbackUploadAfter": 0,
                "limitFallbackUploadBurst": 0,
                "limitFallbackUploadPerSec": 0,
                "masterKeyLog": "",
                "maxClientVer": plan.maximum_client_version().map_or_else(String::new, |value| encode_hex(&value)),
                "maxTimeDiff": plan.maximum_time_difference().map_or(0, |duration| {
                    u64::try_from(duration.as_millis())
                        .expect("parsed maxTimeDiff must round-trip through u64 milliseconds")
                }),
                "minClientVer": plan.minimum_client_version().map_or_else(String::new, |value| encode_hex(&value)),
                "mldsa65SeedLength": 0,
                "mldsa65VerifyLength": 0,
                "privateKey": encode_hex(plan.private_key()),
                "publicKey": "",
                "serverName": "",
                "serverNames": plan.server_names(),
                "shortId": "",
                "shortIds": plan.short_ids().iter().map(|value| encode_hex(value)).collect::<Vec<_>>(),
                "show": false,
                "spiderX": "",
                "spiderY": Value::Null,
                "type": "tcp",
                "xver": plan.proxy_protocol(),
            })
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}
