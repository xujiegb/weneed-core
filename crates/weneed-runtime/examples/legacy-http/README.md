# VLESS 传统 HTTP 传输

客户端和服务端使用同一个 VLESS UUID。配置中的示例 UUID 仅用于本机回环测试。

- 原生 JSON 使用 **transport.type: "http"**。明文 HTTP/1.1 出站设 **transport.settings.httpVersion: "h1"**、入站设 **transport.settings.httpVersions: ["h1"]**。请求头之后接 VLESS 字节。入站接受省略 Content-Length 的 sing-box 首段，也接受带单个 Content-Length 的 mihomo 首段。
- HTTP/2 出站设 **httpVersion: "h2"**、入站设 **httpVersions: ["h2"]**，并搭配 **security.type: "tls"**。TLS 使用已采用的证书校验和 fingerprint 配置，ALPN 选择 **h2**，服务端证书位于 **security.settings.certificates[].certFile / keyFile**，客户端信任根位于 **security.settings.trust.caCertFiles**。一个请求流的双向 DATA 承载一个 VLESS 会话。
- **transport.settings.host** 指定发送并匹配的 HTTP authority，独立于 TLS `serverName`。**path** 默认是 **/**，匹配完整请求目标，包括显式配置的 query。**method** 默认是 **PUT**，与服务端配置精确匹配。mihomo 的明文 H1 可以通过其 http-opts.method 选择同一方法。
- 两个传输均支持空 flow、省略 VLESS `encryption`/`decryption`（无加密），以及 VLESS 原生定长目标 UDP 数据报。出站 TCP 可经 SOCKS CONNECT，出站 UDP 由启用 tun-tcp 的 PacketIo/PacketChannel 接入。XUDP、packetaddr、REALITY 和 VLESS Encryption 属于其他组合。

在 Weneed Core 构建入口启用 **transport-grpc,transport-legacy-http**。需要运行本机 UDP 示例时同时启用 **tun-tcp** 并构建 **vless_http_udp** 示例。在以下 PowerShell 命令里，现有变量 **$cli** 指向该构建的 weneed-core.exe，**$examples** 指向本目录。

明文 HTTP/1.1 可直接用以下两个文件启动，在两个终端分别运行。SOCKS 监听是 127.0.0.1:26290。

    & $cli --config "$examples/h1-server.json"
    & $cli --config "$examples/h1-client.json"

准备 HTTP/2 的临时证书和配置，再在两个终端分别运行。SOCKS 监听是 127.0.0.1:26292。可通过脚本参数替换本机端口和 OpenSSL 路径。证书只写入用户指定新目录，根证书通过客户端配置加载。

    $h2 = & "$examples/prepare-h2.ps1" -OutputDirectory './legacy-http-h2-loopback'
    & $cli --config "$h2/h2-server.json"
    & $cli --config "$h2/h2-client.json"

用 **--check** 只执行准备检查。按 Enter 可触发 Core 正常停止并输出回收报告。运行 **vless_http_udp.exe CLIENT_CONFIG 127.0.0.1:UDP_ECHO_PORT** 可通过内存 PacketChannel 驱动同一客户端配置，需要在目标端口启动 UDP 回显应用。
