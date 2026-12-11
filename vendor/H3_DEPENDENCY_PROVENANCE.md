# H3 依赖溯源记录（ADR 0005 审查单）

阶段 2（H3 MVP）把 bakeoff 已验收的冻结组合从 ignored fixture 提升进产品树。
本文件是 ADR 0005 要求的逐依赖审查记录：来源身份、许可证、引入原因、修改
记录与目的地头。两棵 vendored 树在阶段 2 提升时均为**零修改字节镜像**
（`.git` 除外），当时逐文件 SHA-256 校验一致。此身份描述是历史导入事实；
当前 `vendor/h3` 与 `vendor/quinn` 另含下文分别登记的 R2.1 本地增补。

## R2.1 本地 overlay：请求解析失败的记账回收（2026-09-06）

- 产品提交：`178748dc558b6c3601744ead11d53f1f92430469`。
- 变更文件：`h3/h3/src/server/connection.rs`、`h3/h3/src/server/request.rs`。
- 接受请求流时立即创建 `Arc<RequestEnd>`，成功解析后把同一守卫移交响应流；
  解析提前结束时也会通知连接移除对应记账项。没有升级版本、依赖或 feature。
- 公开 API 红绿证据：`.audit/r2-1-astra-20260905/b-resolver-retirement/before-01`
  与 `after-02`。运行时同连接继续服务的红绿证据位于 `b-request-resolution/`。
- 资格检查：`final-gates/request-resolution-*`，严格 clippy 双态通过，
  完整测试开态 1289/0/30、关态 1217/0/27。历史导入镜像身份仍只描述导入时状态。

## vendor/quinn（quinn 引擎三件套及其仓库工作区骨架）

- 来源：`D:\conf\references\network-core-study-20260824\quinn-proto-0.11.17`，
  commit `0343120eb7ccdd067a7e975613b96190c8562bf7`（拷贝时工作区零 status 行）。
- 内容：仓库全树 147 文件（含 `quinn` 0.11.11 / `quinn-proto` 0.11.17 /
  `quinn-udp` 0.5.15 及根工作区清单、README、双许可证文本；成员清单继承
  需要根 `Cargo.toml`）。校验：逐文件 SHA-256，missing=0 / diff=0 / extra=0。
- 许可证：`MIT OR Apache-2.0`（`LICENSE-MIT` / `LICENSE-APACHE` 随树携带），
  与 MPL-2.0 产品兼容。
- 引入原因：章程 D1 —— quinn 是 H3 唯一原生 MVP 引擎；成员清单使用
  `workspace = ".."` 继承，必须整树镜像才能脱离外部绝对路径。
- 导入时修改记录：无。R2.1 新增的专用 Close timer 只读观测接口见下节；
  历史导入校验不代表当前树仍是零差异镜像。

## vendor/h3（hyperium h3，candidate-B 修订树）

- 来源：`.audit/network-evolution-20260824/h3-buffered-close-overlay-evaluation-v1/candidate-b`，
  commit `22dd926eba44d6f2dcb3c5d4d169e1dadb011025`（拷贝时工作区零 status 行；
  该树即 G04 已验收的 buffered-close 修订本体）。
- 内容：`h3` 0.0.8（53 文件）、`h3-quinn` 0.0.10（5 文件）、`h3-datagram`
  0.0.2（9 文件，仅满足 `h3-quinn` 的可选路径引用，不激活）+ 根 `LICENSE` /
  `README.md`。校验：逐文件 SHA-256，missing=0 / diff=0 / extra=0；
  LICENSE/README 哈希一致。
- 许可证：`MIT`（`LICENSE` 随树携带），与 MPL-2.0 产品兼容。
- 引入原因：章程 D1/第 3.3 节 —— hyperium h3 + candidate-B overlay 是
  冻结的 H3 语义层；`h3-quinn` 以相对路径 `../h3` 引用 `h3`，故保持同层布局。
  成员清单无工作区继承，无需镜像仓库根清单。
- 导入时修改记录：无。candidate-B 相对上游 h3 的差异即已验收的 G04
  overlay，其历史身份以源检查点文档为准。当前本地增量见下节。

## R2.1 本地 overlay：发送流停止通知（2026-09-05）

- 原因：Rust H3 响应泵在等待应用事件时，无法通过现有 H3 发送接口观察
  对端 `STOP_SENDING`。一条 QUIC 连接仍活时，对应请求因此可能继续等待。
  主线修复需要同时等待应用事件和发送面停止，并在正常 FIN 后区分 QUIC
  已确认交付与取消。此次仅提供能力接缝，泵的等待策略由产品层实施。
- 变更文件：`h3/h3/src/quic.rs`、`h3/h3/src/stream.rs`、
  `h3/h3/src/server/stream.rs`、`h3/h3-quinn/src/lib.rs`。
- 新增可选 `h3::quic::SendStreamStopped` 与 owned、`Send + Sync + 'static`
  的 boxed future；既有传输 trait 的必需方法及 bound 保持。Quinn 发送流、
  双向流、H3 缓冲包装及服务端 `RequestStream::stopped()` 逐层转发现有
  `quinn::SendStream::stopped()`，不新增后台任务、轮询、定时器或探测数据。
- 结果保留底层语义：`Some(u64)` 为对端停止码；未发生本地 reset 的正常
  FIN 路径上，`None` 表示全部流数据已获 QUIC 确认，并非应用处理确认。
  连接终止沿既有连接错误映射；0-RTT 拒绝保留 typed 底层错误为 `Unknown`。
- 此发送流停止通知 overlay 未修改 `vendor/quinn`、QUIC 算法、TLS、ALPN、
  0-RTT 策略、依赖版本或 feature 集；`h3` 0.0.8 / `h3-quinn` 0.0.10 为包版本，本地 overlay
  不冒充新的上游发布，也不再把当前 H3 文件称为原始零差异镜像。
- 原 G04/candidate-B、阶段 2 导入的校验记录继续作为历史证据保留；R2.1
  当前源差异以本阶段提交及 `.audit/r2-1-astra-20260905/` 构建、回归记录
  为准。此段不以 API 接缝已实现代替产品层 B 回归通过。

## R2.1 本地增补：专用 Close timer 只读观测（2026-09-05）

- 原因：A 阶梯中，请求和连接工作完成后，endpoint 仍可能等待 QUIC 的
  closing/draining 保留期。需要记录协议已设定的真实截止时间，为终局
  归因提供依据；不能把所有 timer 的最早截止误称为关闭保留期截止。
- 变更仅在 `quinn/quinn/src/connection.rs` 与
  `quinn/quinn-proto/src/connection/mod.rs` 增加 `Connection::close_deadline()`。
  proto 层只在 closed/draining 且非 drained 时读取 `Timer::Close`；Quinn
  层持现有连接状态锁调用此 getter。使用既有 `Instant` 类型，原生目标为
  `std::time::Instant`，保留已有浏览器目标的时间类型兼容。
- 返回 `None` 表示连接开放、尚在握手、已经 drained 或没有该关闭定时器；
  `Some(deadline)` 是读取瞬间的实际 Close timer 截止。即使时间已过，
  driver 仍可能尚未处理到期事件，不能据此证明任务、连接或套接字已释放。
- 不使用 `poll_timeout()`：它返回所有 timer 的最早值，且 closed 状态
  仍可能收到 CID 事件并设置其他 timer。此次不改变定时器设定、数值、
  状态、算法、调用顺序或协议行为，也不更改任何版本、TLS 或 feature。
- 正常关闭是否通过，仍由应用数据、实际任务归零、endpoint drain/rebind
  等直接证据判断；此 getter 只提供观测，不提高预算、不实施强制回收。

## R2.1 续作修复：接收预读期间立即发送 STOP（2026-09-05）

- 变更仅在 `h3/h3-quinn/src/lib.rs`。原接收适配器将 `quinn::RecvStream`
  移入可复用的 pending 读取 future；H3 预读返回 Pending 后仍可能向应用
  返回已有 DATA，之后应用调用 `stop_sending` 却不再读取时，停止码只保留
  在 `pending_stop`，未排入 QUIC，导致同连接的请求/应用/租约继续存活。
- 接收适配器现在始终拥有原 `quinn::RecvStream`，每次 `poll_data` 栈上
  pin 并轮询其原有、明确 cancel-safe 的 `read_chunk(usize::MAX, true)`。
  Pending 后仅释放借用；数据、EOF/reset 状态及 blocked-reader waker
  仍归 Quinn 连接/接收流持有。`stop_sending` 因而可立即调用原 `stop`
  并保留传入的错误码，无需再次读、丢弃整连接或额外后台任务。
- 未改变 Quinn API、协议算法、定时数值、TLS/ALPN/0-RTT、依赖版本、
  features 或 H3 buffered-close/ordered 数据顺序；没有新增 unsafe。
- 直接红/绿：`.audit/r2-1-astra-20260905/b-retained/diagnosis-03/`
  在2秒后仍为 STOP tx1→1、同QUIC活、请求1/registry1/应用reader未退出；
  `after-recv-stop-fix-04/` 为 STOP tx1→2、请求/应用/租约在27,173µs
  退出并成功复用同QUIC，最后双方正常关闭。红二进制单独保留；全阶段
  五次重复、正式阶梯、弱网与门禁结果由当前检查点继续记录，不由本节代替。

## 身份基准

2026-09-05/06续作另在`quinn/quinn-udp/src/windows.rs`增加默认关闭的诊断日志：仅`WENEED_H3_RUNTIME_DIAGNOSTICS=1`时，保留原先被软化的非WouldBlock发送错误及OS错误码，最多256条并显式标记截断。原返回值、发送次数、协议算法和重发策略不变，没有新增unsafe。主要任务/UDP元数据观察器位于产品`xray-h3-transport`，不持额外传输所有者。服务端2MiB接收队列配置位于产品runtime，使用已有Socket2；未改Quinn默认算法、版本、feature或新增依赖。

一切身份以 `docs/network-evolution-20260824/H3_CANDIDATE_B_FULL_QUINN_SOURCE_CHECKPOINT.md`
为准：quinn 三件套 commit/版本、h3 恰好一个 0.0.8、h3-quinn 恰好一个 0.0.10、
产品 rustls `vendor/rustls` 0.23.43（manifest SHA-256
`DC7D5D22A30EEDE3DE5BDAB5C583268824349026C4ADBCBB82A6AFB37B633E96`，唯一 rustls）。
quinn 活跃 feature 精确集为 `aws-lc-rs,futures-io,runtime-tokio,rustls-aws-lc-rs`，
不得扩张；Windows target 下 `cargo tree -i ring` 必须为空。
