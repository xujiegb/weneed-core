// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::parse_native_config_json;

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[test]
fn off_state_rejects_h3_alpn_at_config_ingest() {
    // 关态拒绝：h3 在 weneed-config-adapter 能力矩阵处即 typed 拒绝，
    // 组合层入口无法摄入该配置（阶段 2 批次 C 行为在 runtime 入口的
    // observable 形态）。
    let result = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10801},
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
                "transport": {
                    "type": "xhttp",
                    "settings": {"httpVersion": "h3", "mode": "packet-up", "path": "/api"}
                }
            }],
            "route": {"final": "h3-proxy"}
        })
        .to_string(),
    );
    assert!(result.is_err());
}
