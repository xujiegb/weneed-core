# VLESS XHTTP 的 HTTP/3 入站与出站

在源码根使用 Rust 1.100.1 和 MSVC x64 构建普通 CLI。

```powershell
cargo build -p weneed-runtime --bin weneed-core --features transport-grpc,transport-xhttp-h3 --locked --offline
```

把 [server.json](server.json) 中 `security.settings.certificates` 的 `certFile`（证书链）和 `keyFile`（PKCS#8 私钥）替换为绝对 PEM 路径。客户端以受信根验证证书和服务名，使用与服务端一致的 UUID、XHTTP Host 和路径。示例的转发目标限定在本机 IPv4 回环。

```powershell
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/xhttp-h3/server.json --check
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/xhttp-h3/server.json
```

搭配外部 Xray v26.11.9 互通时，[xray-client.json](xray-client.json) 保留为外部 `xray.exe` 所需的 Xray 原格式配置。将其 CA 路径改为签发该证书的信任根并按实际证书 SAN 修改 `serverName`，执行 `xray.exe run -c xray-client.json` 后，通过 `127.0.0.1:18754` 的 SOCKS5 入口访问回环目标。

## Weneed 客户端

把原生 JSON 配置 [weneed-client.json](weneed-client.json) 的 UUID、Host 和路径与服务端对齐，并将 `security.settings.serverName` 设为服务端证书的 SAN。两个 Core 分别启动后，通过 `127.0.0.1:18754` 的 SOCKS5 CONNECT 访问服务端可达的回环 TCP 目标。使用私有 CA 时，可在 `security.settings.trust.caCertFiles` 配置 CA PEM 文件，或将其路径传给 `--reality-root` 参数。省略时使用默认根证书库。

```powershell
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/xhttp-h3/weneed-client.json --reality-root ./ca.pem --check
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/xhttp-h3/weneed-client.json --reality-root ./ca.pem
```

显式 `packet-up` 使用递增序号的上传请求与一个普通 GET。`stream-up` 使用同一会话 ID 的流式 POST 和 GET。`stream-one` 在同一 POST 中双向传送。`auto` 和省略 `mode` 均选择 `packet-up`。普通 H3 出站使用 Core 的 QUIC 连接复用和回收策略，`xmux` 使用默认设置。标准 VLESS UDP 由 `PreparedTunCore` 的 IPv4 PacketChannel 入口送入同一个出站传输。

### 会话写入回执

每条 `GRPC_CORE_SESSION.data_ownership` 中的 `frontend_pipeline_*`、`uplink_*` 和 `downlink_*` 字段是前端业务进度。`*_committed_bytes` 统计对应输出写入成功返回的业务字节，CONNECT 携带的已提交前缀也计入上行。

`carrier_write_observed` 表示该会话已启用原生请求头或载荷写入观测。值为 `true` 时，`request_header_accepted_bytes` 与 `payload_write_accepted_bytes` 是记录到的接受字节数，数值 `0` 表示接受量为零。`*_uncertain_bytes` 为 `null` 表示当次回执没有附加的不确定字节量。混合 SOCKS 中委托给同步 XHTTP/H1 或 H2 的会话，以及在安装观测前失败的会话，均报告 `carrier_write_observed=false`，这四个载体字段为 `null`。业务进度仍由同一条回执中的前端字段提供。

## 服务端运行方式

原生 JSON 使用 `transport.type: "xhttp"`，在入站设 `transport.settings.httpVersions: ["h3"]`、出站设 `transport.settings.httpVersion: "h3"`，并搭配 `security.type: "tls"` 与 `alpn: ["h3"]` 选择 UDP 上的 HTTP/3。省略入站 `httpVersions` 时默认在 TCP 上接受 HTTP/1.1 和 HTTP/2。普通 H3 接受 `packet-up`、`stream-up` 和 `stream-one`。`auto` 根据对端实际发出的 XHTTP 请求接入相应模式；普通 TLS 下的三家固定客户端默认选用 `packet-up`。

Quinn 待受理队列使用宿主的 `max_pending_handshakes`，并行建连数取该值和 32 的较小值。取得待受理连接后，QUIC TLS 握手和本地 HTTP/3 初始化共享宿主的 `establishment_timeout`，每步最多 10 秒。每个 VLESS 应用从入队开始另用同一宿主时限完成认证、目标建连和应答。

同一配置可再添加 HTTP/1.1、HTTP/2 或独立 `transport.type: "quic"` 的 VLESS 入站。TCP 与 UDP 入站可以在同一个 IP 使用同号端口，每个协议内的监听地址必须唯一。独立 QUIC 需要额外启用 `transport-quic` 并使用自己的 UDP 端口。运行中输入 `stop-inbound 0` 可请求停止第一条入站，`snapshot` 显示各监听器的工作状态。空行或 EOF 停止整个 Core。

验收平台为 Windows x64 与 IPv4 回环。
