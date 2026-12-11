# VLESS QUIC

使用原生 JSON `transport.type: "quic"`。每个 QUIC 双向流承载一个 VLESS 会话，支持 TCP 和标准 VLESS UDP 帧。入站使用 UDP 监听，同一 Core 可按 `inbound` 和 `outbound` 配置组合 HTTPUpgrade、传统 HTTP 和 mKCP。

在 Weneed-Core 根目录用固定工具链构建候选。将 `$candidate` 设为候选源码目录，`$target` 设为独立输出目录。

```powershell
$features = 'transport-quic,transport-grpc,transport-httpupgrade,transport-legacy-http,transport-mkcp,transport-ws,tun-tcp'
& ./tools/cargo.ps1 -SourceDirectory $candidate -TargetDirectory $target -CargoArguments @(
    'build', '-p', 'weneed-runtime', '--bin', 'weneed-core', '--features', $features, '--locked', '--offline'
)
```

从 [客户端](client.json) 和 [服务端](server.json) 示例开始。将示例中的证书路径替换为本机绝对路径。服务端在 `security.settings.certificates` 使用匹配的 PEM 证书链（`certFile`）与 PEM PKCS#8 私钥（`keyFile`），客户端使用证书 SAN 中的 `serverName`。显式 `security.settings.trust.caCertFiles` 提供替换信任根，省略时使用默认根证书库。分别执行 `weneed-core --config <文件> --check` 校验，再去掉 `--check` 启动。普通 CLI 的 SOCKS 前端承载 TCP，内存 PacketChannel 和 TUN UDP 使用同一出站配置。

| 参数 | 含义 |
| --- | --- |
| `security.type` | 固定为 `tls`。QUIC 使用 TLS 1.3，验证证书和服务名。 |
| `security.settings.alpn` | 原生默认值：入站 `["h3", "h2", "http/1.1"]`，出站 `["h3"]`；双方必须有共同标签。对接仅接受 `h2` 的旧 V2Ray/Xray 对端时可在出站显式设为 `["h2"]`。 |
| `transport.settings.packetEncryption` | `none` 为默认值。`aes-128-gcm` 和 `chacha20-poly1305` 使用 V2Fly/Exclave 的 UDP 外层封装。 |
| `transport.settings.key` | 额外加密时双方填写相同的 UTF-8 字符串（至多 1024 字节）。`packetEncryption` 为 `none` 时不可设置。 |
| `transport.settings.header.type` | 默认 `none`，也可配置伪装 UDP 包头类型（如 `srtp`/`utp`/`wechat-video`/`dtls`/`wireguard`）。 |

该入口要求空 VLESS flow、省略 `encryption`/`decryption`（无加密），并使用 QUIC 自带的并发流。Vision、VLESS Encryption、VLESS Multiplex 与旧 Xray 的额外加密派生在这一入口超出支持范围。外部旧 Xray 对端使用 `quicSettings.security: "none"`。
