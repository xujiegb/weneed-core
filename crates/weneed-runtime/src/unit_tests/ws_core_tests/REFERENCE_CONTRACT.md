# WebSocket 互通参考约定

本目录包含 Weneed Core 的 WebSocket / WSS（含 VLESS Encryption 与 Vision 组合）单元与回环互通测试。

## 线协议要点

- `ws` / `websocket` 传输支持路径与显式 query 约束；early data（`ed`）为首写整块，按无 padding URL-safe Base64 编码并通过 `Sec-WebSocket-Protocol` 传递。
- HTTP Host 优先级为显式 `host` → TLS `serverName` → 目标地址；Host 比较忽略端口与大小写。
- `heartbeatPeriod` 周期发送空 Ping，WebSocket 规范无强制 Pong 超时；关闭为整条连接关闭语义，不宣称 TCP 独立半关闭。
- 开启 VLESS Encryption 的 WS/WSS 可组合 Vision；Direct 仅退出内层 Encryption AEAD，保留外层 WS / TLS 与 `random` 模式完整 XOR。

## 外部 Xray 对端互通测试

以下两个 `#[ignore]` 测试用于与外部 Xray 可执行程序做双向 6 格回环互通验证：

- `ws_core_tests::ws_core_rust_client_to_xray_server_six_cells`
- `ws_core_tests::ws_core_xray_client_to_rust_server_six_cells`

运行前通过环境变量 `XRAY_BIN` 指定外部 `xray` / `xray.exe` 可执行路径。
