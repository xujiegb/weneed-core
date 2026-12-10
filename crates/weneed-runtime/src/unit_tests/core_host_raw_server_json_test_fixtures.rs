// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn plain_server_json(port: u16) -> String {
    format!(
        r#"{{"inbounds":[{{"tag":"server","listen":"127.0.0.1","port":{port},"protocol":"vless","settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}},"streamSettings":{{"network":"raw","security":"none"}}}}],"outbounds":[{{"tag":"direct","protocol":"freedom"}}]}}"#
    )
}

fn reality_server_json(port: u16, observation: SocketAddr) -> String {
    format!(
        r#"{{"inbounds":[{{"tag":"server","listen":"127.0.0.1","port":{port},"protocol":"vless","settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}},"streamSettings":{{"network":"raw","security":"reality","realitySettings":{{"target":"{observation}","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_SERVER_PRIVATE_KEY}","minClientVer":"26.6.27","maxClientVer":"26.6.27","maxTimeDiff":5000,"shortIds":["1020304050607080"]}}}}}}],"outbounds":[{{"tag":"direct","protocol":"freedom"}}]}}"#
    )
}
