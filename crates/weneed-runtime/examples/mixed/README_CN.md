# 本地混合出站示例

这一组配置使用 Weneed 原生 JSON（`general`/`inbound`/`dns`/`outbound`/`route`）、回环地址和公开演示 UUID。客户端的一份配置由一个 Core 实例持有 `direct`、选定 TCP RAW、固定 gRPC 与尾随 `reject` 规则。规则按声明顺序匹配，未命中则由尾随 `{"action": {"type": "reject"}}` 拒绝。REALITY 通过原生 `security.type: "reality"` 与客户端依赖装配，目标域名、节点 DNS（`dial.domainResolver`）、认证 `serverName` 和 HTTP/2 `authority` 各自保持原语义；真实认证与半关闭由验收测试覆盖。

从源码根构建并检查配置：

```powershell
cargo build --package weneed-runtime --bin weneed-core --features transport-grpc --locked --offline
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/mixed/client-asis.json --check
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/mixed/client-ipifnonmatch.json --check
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/mixed/client-ipondemand.json --check
```

使用外部 `CARGO_TARGET_DIR` 时从该目录的对应 profile 运行 EXE。`--check` 只执行 prepare。启动本地业务 TCP 程序后，在三个终端分别运行 `weneed-core.exe raw-server.json --socks-execution native-raw-server`、`weneed-core.exe grpc-server.json`、`weneed-core.exe client-ipifnonmatch.json`，配置路径均位于本目录。客户端 SOCKS 为 `127.0.0.1:10890`。按 Enter 或发送 EOF 正常停止。

| SOCKS 目标 | 选择 |
| --- | --- |
| `direct.mixed.invalid:<业务端口>` | `direct`，按出站 `dial.ipStrategy: "ipv4Only"` 与 `hosts` 解析器解析 |
| `raw-target.mixed.invalid:<业务端口>` | RAW（`transport.type: "tcp"`），代理节点解析与目标转发分离 |
| `grpc-target.mixed.invalid:<业务端口>` | gRPC，多个 RPC 复用当前合格 parent |
| `resolved.mixed.invalid:<业务端口>` | `client-asis.json` 落入尾随 `reject`；另两份经 `resolve` 动作解析后命中 `dstIp` 规则 |
| `127.0.0.1:<业务端口>` | 字面 `dstIp` 规则 `direct` |
| `blocked.mixed.invalid:<任意端口>` | 显式 `reject`，不解析、不拨号 |
| `192.0.2.1:<任意端口>` | 尾随默认 `reject`，不拨号 |

`client-asis.json` 在路由阶段不含 `resolve` 规则；`direct` 的实际建连仍遵循其出站 `dial` 策略。`client-ipifnonmatch.json` 先完成不解析的一轮规则，未命中才执行 `{"action": {"type": "resolve", "resolver": "hosts", "ipStrategy": "ipv4Only"}}` 再匹配 `dstIp`。`client-ipondemand.json` 在进入 `dstIp` 规则前按需执行 `resolve`，同轮共享结果。解析失败时后续独立规则仍遵循既有 Router 合同；未命中且解析失败以 RouteDns 失败，不伪造默认命中。

带 DNS 的路由决定、Direct 地址及节点地址须属于一致 resolver scope。网络变化后的迟到结果类型化拒绝，不自动重试；调用者可在新请求中重试。总 deadline 不刷新。停止/取消不会提前释放仍在运行的真实阻塞工作配额，旧工作结束后才归还。

仅含 RAW 的混合客户端显式选择 `CoreSocksExecutionMode::NativeVlessRawExperimental`，CLI 对应 `--socks-execution native-raw`。gRPC 和 WS 继续使用已有自动装配选择。通知通过公开 builder 的显式方法启用，默认未启用；本示例 CLI 不新增系统网络设置操作。

Windows IPv4 TCP 是本阶段真实业务代表路径。确定性 source/reducer/worker 注入与真实物理双网、OS DNS-only、IPv6、Android/Apple、TUN、业务 UDP 和性能专项分别认定。
