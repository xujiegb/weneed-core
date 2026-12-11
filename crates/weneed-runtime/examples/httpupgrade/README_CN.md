# VLESS HTTPUpgrade

用 `transport-grpc,transport-httpupgrade` 构建 `weneed-core` CLI。加入 `tun-tcp` 可使用包设备入口和本目录旁的 UDP 验证程序。客户端和服务端示例使用合成 UUID，只监听 `127.0.0.1`。

从已构建 CLI 与示例所在位置执行。服务端和客户端各占一个终端，按回车停机。

```powershell
& $cli --config "$examples/server.json" --check
& $cli --config "$examples/client.json" --check
& $cli --config "$examples/server.json"
& $cli --config "$examples/client.json"
```

另开终端运行 `py -3.10 -m http.server 26112 --bind 127.0.0.1`。使用 `curl.exe --noproxy "" --proxy socks5h://127.0.0.1:26110 http://127.0.0.1:26112/` 经 VLESS 获取该本机 HTTP 响应。

## 配置字段

- `transport.type` 取 `httpupgrade`。请求目标由 `transport.settings.path` 指定，默认为 `/`。使用转义后的 origin-form 路径。监听端逐字匹配路径，配置带查询时也逐字匹配查询。
- 出站 `transport.settings.host` 优先取明确配置，其次采用 TLS `serverName`，最后采用物理对端地址。入站可用 `transport.settings.host`（字符串或数组）限定 HTTP Host，以不区分 ASCII 大小写的方式比较。HTTP Host 和 TLS 认证身份各自独立。
- 出站可用 `transport.settings.headers` 附加 GET 请求头，入站可用 `requestHeaders` 校验请求头并用 `responseHeaders` 追加 101 响应头。框架字段由内核生成。对端附带合法的 `Sec-WebSocket-Key` 时，入站按握手规范返回 `Sec-WebSocket-Accept`。切换后直接传输 VLESS 字节。
- 早期数据通过 `transport.settings.maxEarlyDataBytes`（0 到 65535）和可选 `earlyDataHeaderName` 配置。出站设置 `maxEarlyDataBytes > 0` 且省略 `earlyDataHeaderName` 时，在读取 101 前按流式首包直接发送未编码初始字节（需先确认对端保留同读字节）；指定 `earlyDataHeaderName` 时以 Base64 编码写入该头。入站启用 `maxEarlyDataBytes > 0` 时默认读取 `Sec-WebSocket-Protocol`（或指定的 `earlyDataHeaderName`）。出站启用早期数据时须省略 `settings.encryption`（无加密）。
- `security.type: "tls"` 使用现有 TLS 1.3、HTTP/1.1 ALPN、证书校验和客户端指纹配置。入站在 `security.settings.certificates` 指定 `certFile`/`keyFile` 路径。出站用 `security.settings.serverName` 校验证书名，可用 `security.settings.trust.caCertFiles` 指定信任 PEM 文件。
- 标准 VLESS UDP 使用固定目标、空 flow、无加密和各数据报独立的长度前缀。入站沿原生 `route` 的 `direct`/`reject` 策略处理。出站 UDP 使用 Core 的包设备入口 `PreparedTunCore`，CLI 的 SOCKS 入口用于 TCP CONNECT。
