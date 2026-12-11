# VLESS mKCP 回环示例

在 Weneed Core 启用 `transport-grpc,transport-mkcp` 构建 `weneed-core`。将 `legacy-server.json` 和 `legacy-client.json` 分别交给两个进程的 `--config`。服务端监听 `127.0.0.1:26300/UDP`，客户端在 `127.0.0.1:26301/TCP` 提供 SOCKS CONNECT。启动前可加 `--check` 纯检查，运行时在标准输入按 Enter 会停止并打印回收记录。

`bare-server.json` 与 `bare-client.json` 使用 26302/UDP 和 26303/TCP，展示裸 mKCP 封装。两组配置使用同一个合成 UUID，各自形成完整的 Weneed 回环。

| Weneed 原生 `transport.settings` | UDP 封装 | 对端设置 |
| --- | --- | --- |
| 省略或 `{"packetEncryption":"legacyXor"}` | V2Ray 原始校验和与滚动 XOR | V2Fly、Exclave 的 `network: kcp`，header 省略或 `none`。Xray 在 `finalmask.udp` 增加 `mkcp-legacy`，settings 为 `{}` |
| `{"packetEncryption":"aes-128-gcm","seed":"loopback-example"}` | 由 seed 派生的 AES-128-GCM | V2Fly、Exclave 在 `kcpSettings.seed` 填同值。Xray 在 `mkcp-legacy` 的 `settings.value` 填同值，省略其 `header` |
| `{"packetEncryption":"none"}` | 直接发送 mKCP 段 | Xray `network: kcp`，省略 `finalmask` |

Weneed 原生 JSON 固定使用 `transport.type: "mkcp"`。可选 `mtu` 为发送的完整 UDP 负载上限，默认 1350，范围 576–1460。可选 `ttiMs` 为本地刷新间隔，默认 50 ms，范围 10–1000 ms。`header.type` 默认 `none`。当前组合省略 `security`（即 `none`）、空 VLESS flow、省略 VLESS `encryption`/`decryption` 与关闭 Multiplex。VLESS UUID 认证使用 Core 的现有实现。

应用 UDP 使用现有 TUN 包入口及固定目的 VLESS UDP 长度帧。可用 `transport-mkcp,tun-tcp` 构建 `mkcp_udp_probe`，传入客户端配置、本地 UDP 测试端口及虚拟来源端口。该示例向应用端发送六个长度不同的数据报，并核对指定测试响应。内核平台接入分别声明 `VlessMkcpUdp` 物理承载和 `FreedomUdp` 业务出站。mKCP 的结束是整个传输会话关闭。
