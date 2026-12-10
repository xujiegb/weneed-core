// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::parse_outbound_handler_json;

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[test]
fn off_state_rejects_h3_alpn_at_config_ingest() {
    // 关态拒绝：h3 ALPN 在 weneed-config-adapter 能力矩阵处即 typed 拒绝，
    // observable 形态）。
    let result = parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"h3-proxy",
            "settings":{{
                "address":"edge.example","port":8443,"id":"{ID}",
                "encryption":"none"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"tls",
                "tlsSettings":{{"serverName":"tls.example","alpn":["h3"]}},
                "xhttpSettings":{{"mode":"packet-up","path":"api"}}
            }}
        }}"#,
    ));
    assert!(result.is_err());
}
