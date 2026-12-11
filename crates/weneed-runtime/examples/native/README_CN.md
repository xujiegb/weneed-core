# 原生 JSON 示例

`socks-direct.json` 在 `127.0.0.1:10880` 接受 SOCKS5 TCP CONNECT，由 `route.final` 选择 `direct` 出站。普通 CLI 的校验和启动都经过同一套解析与运行计划准备流程。实际监听在启动时绑定。

```powershell
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/native/socks-direct.json --check
./target/debug/weneed-core.exe --config crates/weneed-runtime/examples/native/socks-direct.json
```

SOCKS 入站可用 `settings.versions` 选择 SOCKS4、SOCKS4a 和 SOCKS5 的 TCP CONNECT。SOCKS4a 同时接受 IPv4 和域名目标。配置账号后，空密码账号用于 SOCKS4/4a 的 User ID，非空密码账号用于 SOCKS5。

`listen.accessControl` 按实际套接字对端筛选 TCP、mKCP、独立 QUIC 和 XHTTP H3 的来源。`denyIps` 优先于 `allowIps`，启用白名单时按需显式加入 `127.0.0.1`、`::1` 和内网网段。两组列表可引用纯 IP 的内联或本地规则集。`general.defaults.inbound.accessControl` 提供整个默认对象，监听组写 `accessControl: {}` 可取消继承。QUIC 先验证初始来源地址，迁移时保留已准入路径，等新路径验证通过后再判定新 IP 并提交迁移。

SOCKS 的 `settings.skipAuthIps` 可按可信直连来源豁免账号认证，接受字面 IP、网段和纯 IP 规则集。通过 `listen.accessControl` 后才判定豁免。SOCKS5 同时提供两种方法时选无认证，客户端仅提供用户名密码方法时仍完成协议规定的认证报文交换。

路由支持 `route.rules`、命名 `subRules`、内联及本地规则集。`resolve` 将地址交给后续路由谓词，可通过 `resolver` 指定 `dns.resolvers` 中的解析器。出站 `dial.domainResolver` 为 `direct` 的目的域名或 VLESS 的代理服务器地址选择解析器。`bindAddress4` 和 `bindAddress6` 为 `direct` 或 VLESS 的实际拨号族指定字面量源 IP。这三个字段可逐项从 `general.defaults.outbound` 继承。`direct.settings.egressFilter` 依据实际拨号候选应用有序规则和 `nat64Prefixes` 的地址格式校验。

`resolve` 可为单次查询设置 `ipStrategy`、`timeoutSecs`、`disableCache`、`disableOptimistic`、`rewriteTtlSecs` 和 `clientSubnet`。指定解析器时直接在该解析器上应用这些选项。经 DNS 规则调度时，`setOptions` 和终结动作的显式值优先，缓存禁用选项逐层累加。

`resolve.overrideDest: true` 将解析得到的 IP 用于拨号。后续规则仍可匹配原域名和解析所得地址。`overridePort` 对整组候选生效，后续显式 `overrideAddress` 会替换候选。普通及原生异步 SOCKS5、VLESS 服务端的 `direct` 出站会在连接失败时按解析结果顺序试下一地址，沿用同一次查询结果。

SOCKS TCP 和嵌入式 TUN TCP/UDP 路由可用 `srcIp`、`srcIpIsPrivate` 和 `srcPort` 匹配入站来源。`srcRuleSet` 保留规则集的 `all`、`any` 和 `not` 结构，把其中的 IP 叶用于来源地址，其他叶求值为未知。引用无 IP 叶的集合会在校验时告警。

`inbound` 匹配实际入站的标签，`inboundProtocol` 匹配入站协议。SOCKS、VLESS 和嵌入式 TUN 的业务路由使用各自的入站身份。TUN 接管的 DNS 查询也保留同一标签和协议。

`inboundUser` 使用已验证的代理账号。SOCKS 按用户名逐字匹配，免认证请求的账号求值为未知。VLESS 规则中的规范 UUID 格式匹配账号 UUID，其他字符串精确匹配非空 `name`。同名账号可以共享一条名称规则。

原生 VLESS 默认校验完整的 16 字节 UUID。开启入站 `settings.routeIdFromUuid` 后，认证按其余 14 字节定位账号，第 7–8 字节按大端读取为 `inboundRouteId`，范围为 `0–65535`。开启时出现 14 字节账号冲突会在配置校验中报错，`inboundUser` 仍按配置账号的完整 UUID 匹配。

VLESS 的 TCP、TLS、REALITY、WebSocket、HTTPUpgrade、旧版 HTTP、gRPC、mKCP 和独立 QUIC 承载也会把实际对端带入业务路由。QUIC 仅在迁移路径验证通过后才把新地址用于后续流。

内置系统解析、静态 `hosts`、UDP、TCP 和 DoT 解析器可用于 DNS 分流。静态 `hosts` 支持内联 `entries` 和按顺序加载的 `files`，文件模式使用 `autoReload: false`。`setOptions` 可累加地址族、超时和缓存限制。UDP 默认允许一次重试，TCP 和 DoT 默认零次，重试共用该次查询的时限。UDP 收到截断响应时按同一个地址和端口走 TCP。

嵌入式 TUN 接管的 DNS 查询可按实际 `srcIp`、`srcIpIsPrivate`、`srcPort`、`srcRuleSet`、`dstPort` 和 `network` 选择解析器。TUN 的 `hijackOnly` 与路由的 `hijackDns` 都使用该上下文。DNS `reject` 的 `method: "drop"` 会静默丢弃该查询。

普通 CLI 可配置独立的 `protocol: "dns"` 入站。缺省 `settings.mode` 为 `"plain"`，在同一地址和端口提供 UDP 与 TCP，也可用 `listen.networks` 选择其一。每个监听组应用各自的 `accessControl`。查询携带本组监听端口、来源地址和逻辑入站标签，直接由 `dns.rules` 选择解析器。仅提供 DNS 服务时可省略 `outbound` 和 `route`。

DNS 入站的 `settings.mode: "dot"` 在 TCP 上提供 DNS over TLS。通过入站 `security.type: "tls"` 配置静态证书，可引用顶层 `certificates`。服务器默认提供 `dot` ALPN，兼容不发送 ALPN 的客户端。显式 `security.settings.alpn` 接受 `["dot"]` 或 `[]`。同一个 TLS 连接可连续交换多条 DNS 请求。[RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html#section-3.3)

DNS 入站的 `settings.mode: "doh"` 通过 HTTP 接收 `GET ?dns=...` 和 `POST application/dns-message`。`settings.path` 默认 `/dns-query`。TLS 可协商 `h2` 或 `http/1.1`，明文监听支持 HTTP/1.1 和直接建立的 h2c。合法的 DNS 应答使用 HTTP 200 和 `Cache-Control: no-store`。[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html#section-4)

DoH 可通过 `settings.trustedXForwardedFor` 按 IP、网段和纯 IP 规则集指定受信反代，也可从 `general.defaults.inbound` 继承，显式 `[]` 取消继承。Core 从右向左跳过受信代理，使用首个合法的非受信 IP 参与 DNS 规则匹配。受信反代缺少可解析的客户端来源时，来源谓词求值为未知。监听组的 `accessControl` 应用于物理对端。

DNS 入站的 `settings.mode: "doq"` 通过 UDP 提供 DoQ，固定使用 TLS 1.3 和 `doq` ALPN。Core 等待客户端双向流上的单条完整 DNS 报文和 FIN，然后提交查询。报文 ID 非零、出现多余字节、禁止的 EDNS TCP Keepalive 等协议错误会关闭 QUIC 连接，客户端取消只影响对应流。跨 IP 迁移在验证新路径后执行监听组 ACL。[RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html#section-4.2)

DNS 入站的 `settings.mode: "doh3"` 在 UDP 上使用 TLS 1.3 和 `h3` ALPN。HTTP 路径、请求格式和反代来源规则沿用 DoH。经过验证的跨 IP 迁移会更新后续请求的物理对端，之后按该地址判定 `trustedXForwardedFor`。[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html#section-4) · [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html#section-10.10)

DoT、TLS 上的 DoH、DoQ 和 DoH3 可用 `security.settings.clientAuth` 请求客户端证书。验证模式支持静态 CA 文件、目录、内联 PEM，以及叶证书、非叶 CA 和 SPKI 的 SHA-256 钉扎。`all`、`any`、`not` 可组合信任条件，根条件必须包含有效的正向信任锚。文件和目录模式使用 `autoReload: false`。启用客户端证书认证后每次连接执行完整握手，已验证证书到期后停止接纳新查询。

DNS 的 `queryType` 接受记录类型名或 `0–65535` 的类型码，`ipVersion` 中的 `4` 和 `6` 分别匹配 A 与 AAAA。Core 依据原始查询类型匹配；显式单地址族的内部解析也使用该条件。[IANA DNS 类型注册表](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)

`queryClientSubnet` 匹配来路 ECS 是否完全包含于规则网段，缺少 ECS 时求值为未知。`queryDnssec` 匹配来路 EDNS DO 位。远程解析器的 `clientSubnet` 继承 `dns` 全局值，并支持组、`setOptions` 和终结 `route` 覆写。IP 或 CIDR 表示显式位置提示，空字符串剥离 ECS。透传来路 ECS 时，Core 至多发送 IPv4 /24 或 IPv6 /56，并保留来路更短的前缀。[RFC 7871](https://www.rfc-editor.org/rfc/rfc7871.html#section-11.1)

Core 按实发子网隔离响应缓存，并核对上游返回的 ECS。只有上游作用域覆盖来路时，Core 才按当前事务恢复来路前缀。剥离、异地点覆写或作用域过窄时，当前下游响应的每条记录均使用零 TTL，包括负应答中的 SOA。内部发起的 A/AAAA 查询使用配置的显式位置提示，并且没有可用于匹配 `queryClientSubnet` 的来路 ECS。

`evaluate` 查询指定的解析器，供后续规则读取结果。可通过 `resultTag` 命名，再用 `fromResult` 选择要匹配的结果。省略名称时，响应条件读取前一条匿名 `evaluate`。可匹配答案 IP、私网状态、IP 规则集、完整 RCODE 和 Answer 段是否为空。`respond` 直接返回已取得的结果，也可指定另一条 `evaluate` 的 `resultTag`。没有有效结果时，响应条件求值为未知，命中的 `respond` 则返回 `SERVFAIL`。

`responseAnswer`、`responseNs` 和 `responseExtra` 分别匹配完整应答的三段记录。它们接受与 `predefined` 相同的记录语法。比较忽略 TTL，按 DNS 名称的 ASCII 大小写等价规则匹配属主和 RDATA 中的域名字段。记录类型、类别和其余 RDATA 字节须一致。[RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343#section-2)

有响应条件的终结规则可以设置 `race: true`。多个符合条件的结果同时就绪时，按规则声明顺序选择。后续 `evaluate` 或 `route` 可用 `speculative: true` 提前查询，结果在前序竞速均未命中后生效。选中结果提交后，Core 取消仍在途的竞速和预查请求。携带逐事务私有 EDNS 选项的查询按规则顺序执行。

网络视图更新与 DNS 结果交付、响应缓存和 bootstrap 缓存写入使用同一个准入锁。网络视图失效时，Core 丢弃对应的待交付结果。

独立 DNS 入站和嵌入式 TUN 可以并行处理多个查询。每个查询使用自己的时限，由同一个 Core 实例交付响应并管理缓存。

发往同一叶子解析器、缓存键相同的简单查询可以共享在途上游交换。每个调用独立处理超时和取消。最后一个等待者退出时，上游任务随之取消。关闭缓存的查询可加入正在执行的共享交换，缓存写入由具有写入许可的调用完成。

`dns.cache.disableExpire: true` 允许继续使用已到期的正应答和带 SOA 的负应答，由容量淘汰条目。过期应答以 1 秒 TTL 返回并清除 AD，原始 RRSIG 随应答保留。反查沿用原始记录期限。

`dns.cache.optimistic.enabled: true` 在宽限期内先返回过期数据，并在后台刷新同一缓存键。`staleTtlSecs` 默认 259200 秒，设为 `0` 可取消宽限期上限。解析器、组和查询规则可用 `disableOptimistic: true` 要求等待新应答。沿调度路径的任一启用层都会生效。后台结果随当前网络视图校验通过后才写入缓存。

`general.state.enabled` 启用实例的状态命名空间，须填写 `dir`。普通 CLI 按配置文件目录解析相对路径。Core 启动时解析状态根目录的实际路径，按 `profileId` 原始字节计算目录名，获取排他文件锁，并在停机时释放。同一物理目录下相同配置标识的第二个实例会收到启动冲突。[Rust 文件锁](https://doc.rust-lang.org/std/fs/struct.File.html#method.try_lock)

`general.state.storeDnsCache: true` 可在停机时保存回环 UDP、TCP、HTTP H1、h2c、DoT、DoH、DoQ 和 DoH3 解析器的有效缓存。恢复时校验快照的 HMAC 及解析器的标签和有效端点配置，记录 TTL 按原来的期限继续递减。HTTP 缓存身份包含版本、方法、Authority、路径和请求头，配置身份以 HMAC 保存。加密解析器的身份还绑定实际载入的信任根和 TLS 验证参数，恢复后的 AD 仍遵守请求标志和签名时限。单个快照最多 32 MiB，优先保存最近使用的条目。

`dns.rules` 的 `predefined` 动作可在本地生成 `answer`、`ns` 和 `extra` 三段，支持常见 Zone 记录文本、`TYPE` 通用记录文本和 Base64 编码的无压缩 RR。匹配的通配属主替换为来路查询名，保留其大小写。扩展 RCODE 通过 Core 生成的 OPT 承载，未协商 EDNS 时返回 `SERVFAIL`。UDP 应答超出当前容量时置 `TC`，同一查询可经 TCP 取得完整应答。内部地址解析也可使用该动作给出的 A 和 AAAA。[RFC 3597](https://www.rfc-editor.org/rfc/rfc3597.html#section-5) · [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3)

网络解析器也可转发 TXT 等非地址查询。Core 核对上游问题和事务 ID，重建记录中的压缩名称与下游 OPT，保留未知类型的 RDATA 字节。UDP 上游截断后使用同一端点的 TCP，HTTP `Age` 从逐记录 TTL 扣减。内部系统和 hosts 地址解析继续使用各自的地址能力。[RFC 3597](https://www.rfc-editor.org/rfc/rfc3597.html#section-4)

来路 A/AAAA 查询携带 AD、DO 或 CD 时，网络解析器会保留完整的记录段。转发完整记录时，经过身份验证的 DoT、DoH、DoQ 和 DoH3 可以转授上游的 AD。来路须请求 AD 或 DO，已有 RRSIG 须处于有效期限。明文上游和地址合成应答使用 `AD=0`。缓存中的签名到期后仍可随原应答返回，届时 Core 清零 AD。[RFC 6840](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8)

`ipStrategy` 可在出包时移除未签名 HTTPS/SVCB 记录中禁用地址族的 hint。若该 hint 属于 `mandatory`，Core 省略对应 ServiceMode 记录。修改应答后清零 AD。带覆盖 RRSIG 的记录集保持完整，缓存保留上游原记录。[RFC 9460](https://www.rfc-editor.org/rfc/rfc9460.html#section-4.2.1)

独立 DNS 入站和嵌入式 TUN DNS 接管共用只读门禁。多题 `QUERY` 返回 `FORMERR`，零题查询、`UPDATE`、`NOTIFY`、区域传送和带事务签名的请求返回 `NOTIMP`。不支持的 EDNS 版本返回 `BADVERS`。拒绝响应在本地生成。[RFC 9619](https://www.rfc-editor.org/rfc/rfc9619.html#section-4) · [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3)

Core 将受支持的未分配及私有 EDNS 选项转给选中的网络解析器，并且只在同一事务中返回与请求选项码匹配的上游选项。NSID、Cookie 和 TCP keepalive 留在各自的连接上。包含这些选项的来路查询绕过响应缓存和 TUN 反查。空 OPT、合规 ECS 与填充仍可使用缓存。[IANA EDNS0 选项注册表](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-11)

外部客户端查询 `_dns.resolver.arpa` 的 SVCB 时默认收到 `NODATA`。需要接管时，将该域写入顶层 `when.domain` 或顶层 `when.all` 的直接 `domain` 成员，并配置 `predefined`、`reject` 或指向可处理 SVCB 的解析器的 `route`。此前匹配的 `setOptions` 可为这条终结规则提供查询选项。[RFC 9462](https://www.rfc-editor.org/rfc/rfc9462.html#section-4)

DoT 使用 `type: "tls"`，默认端口为 `853`，默认校验证书并按 128 字节块填充查询。配置 `padding: false` 可关闭填充。需要自定义信任根时，用 `tls.trust.caCertFiles` 和 `tls.trustAutoReload: false`。TCP 和 DoT 默认复用连接，`settings.connectionReuse` 可关闭复用，`settings.idleTimeoutSecs` 可调整 30 秒空闲时限。

DoH 使用 `type: "https"`，默认端口 `443`。省略 `tls.alpn` 时提供 `h2` 和 `http/1.1`，Core 验证证书和协商结果后在同一连接发送请求。显式填写单项可固定 HTTP 版本。协商到 H2 时可复用连接，协商到 H1 时每次查询使用单独的连接。默认用 POST 请求 `/dns-query`，也可用 `settings.method` 选择 GET。`settings.host` 和 `settings.path` 设置 HTTP 请求目标，`tls.serverName` 设置证书校验名。配置 `settings.headers` 可发送自定义请求头。DNS 缓存时间按上游返回的 HTTP `Age` 扣减。

明文 DoH 使用 `type: "http"`，默认端口为 `80`。`settings.httpVersion` 省略或设为 `"h1"` 时使用 HTTP/1.1，每次查询使用单独的 TCP 连接。设为 `"h2c"` 时直接使用 HTTP/2 并复用连接。两种模式沿用 DoH 的请求和应答校验。字面公网地址会在配置校验时给出明文传输警告。

DoH3 使用 `type: "h3"`，默认端口 `443`，以 TLS 1.3 和 `h3` ALPN 建立 QUIC 连接。HTTP 请求方法、Authority、路径、自定义头和 `Age` 的处理与 DoH 共用。

DoQ 使用 `type: "quic"`，默认端口为 `853`。解析器使用 TLS 1.3 和 `doq` ALPN，默认启用 EDNS 填充。每个查询使用同一 QUIC 连接上的独立双向流，收到完整应答和 FIN 后才交付结果。

远程解析器的 `server.address` 可填写域名，并须通过 `dial.domainResolver` 指定用于解析上游的命名解析器。Bootstrap 与业务查询共用时限，并按实际解析地址拨号。HTTP Authority 和证书校验名仍由各自配置推导。字面 IP 无需执行 bootstrap，命名解析器与 `group` 之间的循环依赖会在配置校验时报错。

上游查询可缓存带有效 SOA 的 `NXDOMAIN` 和 `NODATA`，按解析器视图隔离。非地址结果还按 QTYPE、QCLASS 和实际发送的 RD、CD、DO 标志区分。正响应和这两种负响应与地址结果共用 `dns.cache.maxEntries` 的内存容量。上游由域名解析得到时，响应缓存还受 bootstrap 结果的到期时间限制。

`rewriteTtlSecs` 可设置在 `setOptions`、终结 `route` 或 `route.resolve` 上。Core 在序列化当前应答时应用覆盖值，`0` 发送零 TTL。缓存和反查仍按原始期限到期。带 RRSIG 的记录受对应签名的 `OriginalTTL` 和到期时间约束。[RFC 4035](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3.3)

本地规则集可用 `format: "adguard"` 加载 DNS 过滤列表，并由路由和 DNS 规则引用。列表内按重要例外、重要规则、普通例外、普通规则的优先级匹配，例外作用于所在列表。Core 汇总报告跳过的浏览器过滤规则和未支持的修饰符行数。[AdGuard DNS 过滤语法](https://adguard-dns.io/kb/general/dns-filtering-syntax/)

本地 `mihomoText` 规则集须声明 `behavior`。`domain` 支持精确域名、`+.` 含根后缀、`.` 仅子域后缀和单级 `*` 通配符。`ipCidr` 支持地址和 CIDR。`classical` 支持域名指令、`IP-CIDR`、`IP-CIDR6`、`DST-PORT`、`SRC-PORT` 和 `NETWORK`。显式来源 IP 指令和路由动作指令会在配置校验时指出所在行。[Mihomo 规则集内容](https://wiki.metacubex.one/en/config/rule-providers/content/)

`mihomoYaml` 以相同的 `behavior` 读取 YAML 的 `payload` 字符串序列。块序列、行内序列和 YAML 别名均可使用，空序列会产生配置告警。

本地 `format: "mrs"` 支持 Mihomo 的 `ipCidr` 和 `domain` 二进制规则集。Core 从文件头推断 `behavior`，并核对显式值。域名匹配直接使用载入的紧凑字典树。原始字节数和解压后的字节数分别受 `maxSizeBytes` 约束。

本地 `singboxJson` 读取版本 `1–5` 的源码规则集，支持域名、目标 IP、来源与目标端口、TCP/UDP、DNS `query_type`、逻辑组和取反。普通规则内，域名与目标 IP 按 OR 合并，端口单值和范围在各自组内按 OR 合并，各组之间按 AND 匹配。`domain_suffix` 的前导 `.` 限定为子域。加载错误会指出未知版本、区间或字段所在位置。

本地 `singboxSrs` 读取版本 `1–5` 的二进制规则集。已支持紧凑域名表、关键词、正则、源与目标 IP、端口、TCP/UDP、DNS 查询类型和逻辑组。压缩文件和解压内容分别按 `maxSizeBytes` 校验。

本地 `geoip` 与 `geosite` 可从 `.dat` 文件通过 `select` 提取分类，分类名按 ASCII 忽略大小写。多个标签可用 `select: "{tag}"` 共享一次文件读取。GeoSite 的 `attributes` 须全部匹配，Core 将配置键转成 ASCII 小写后按文件字面键查找。GeoIP 读取字段 3 的取反标记。[V2Fly 文件结构](https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto)

`type: "group"` 可通过 `settings.members` 引用解析器和嵌套组。默认策略 `fallback` 按声明顺序尝试，`fallbackDelayMs` 可配置发起备用查询的间隔。`roundRobin` 每次查询轮换首选成员。`fastest` 优先采用按声明顺序找到的新鲜缓存，其次并发查询成员。组内查询共用根请求时限，缓存保存在应答解析器名下。

XHTTP 的 `packet-up` 入站可在同一 TCP 端口接受 H1 和 H2，`httpVersions` 省略时采用这一组合。XHTTP H2 支持明文 prior knowledge 和 TLS。H2 与 H3 均支持 `stream-one`、`stream-up` 和 `packet-up`。客户端 H1 的 `xmux.maxEntries` 管理池条目，`maxConnectionsPerEntry` 管理每条目的 TCP 连接。H2/H3 的 `xmux.maxConnections` 管理实际连接。

XHTTP 的业务来源由首个实际交付上行字节的请求确定。补齐缺失序号后，`packet-up` 按排序后的第一个非空包取来源。上下行可以使用不同 IP 或 HTTP 版本，每个请求各自通过入口校验。

原生 `packet-up` 的 `packetUp.pipelineDepth` 默认值为 `30`，限制每个会话中尚未结束的上行请求数。H1 的并行请求各占池条目内一条 TCP 连接，长下载 GET 也持续占一条。H2/H3 的请求并发受本端和对端流容量约束，长 GET 持续占一个请求位。TLS `httpVersion: "auto"` 在协商后的版本上应用该限制。`minPostsIntervalMs` 控制请求的最小间隔。处理状态不明的上行请求会导致当前会话结束。H2/H3 仅重试 GOAWAY 明确排除的同一分包。

同一 Core 内，H3 出站在地址族、绑定地址和网络路径作用域相同时可以复用一个 UDP 套接字。独立上下行即使拨往不同远端地址，也可在满足这些条件时使用同一套接字。每条 QUIC 连接分别验证当前建连作用域，从建连到排空都各占一个 `xmux.maxConnections` 名额。单条连接排空后，其余连接仍可通过原套接字转发。

`general.limits.maxOutboundConnections` 限制该实例的出站物理套接字，默认 `0` 表示无额外上限。直连、协议出站、嵌入式 TUN、Core 管理的 DNS、VLESS 服务端业务目标及 REALITY 观测目标共用额度。空闲的复用连接仍占名额，共享的 H3 UDP 套接字占一个名额。全局额度耗尽时，H2/H3 可继续复用已有容量的连接。

`general.limits.maxStreams` 限制该实例的并发业务流，默认 `0`。SOCKS CONNECT、VLESS 服务端及嵌入式 TUN 按一个业务流占一个名额。XHTTP 的独立上行和下行请求共用一个业务流名额，各自占用 HTTP 请求位。嵌入式 TUN 的 UDP 代理流与 TCP 业务流共用额度。

H2 和 H3 的 `packet-up` 使用普通 HTTP 响应完成分包。长下载 GET 一直占一个请求位，POST 完成后释放自己的位。H3 还须等待 QUIC 对端提供新的双向流信用。连接达到请求数或时长限制时，客户端可将下一包交给新连接并保留原下载 GET。收到 `GOAWAY` 时，当前分包只有落在对端明确排除的范围内才可在原会话重试一次。H2 的流 ID 必须大于最后可能处理的 ID，H3 的流 ID 必须大于或等于首个排除 ID。

H1 `packet-up` 在每个 XMUX 条目内为活跃会话各保留一条 GET 连接，并共享一条串行发送有限 POST 的连接。POST 连接达到复用期限或请求数上限后可以替换，原 GET 继续接收数据。普通 HTTP 响应完成当前分包。提交状态不确定时结束该会话。

H1、H2 和 H3 的 `packetUp.minPostsIntervalMs` 控制普通 POST 串行发送的间隔。默认在上一个 POST 响应结束后等待 30 毫秒。可填写非负整数或闭区间 `{"min": 0, "max": 30}`，填写 `0` 时取消额外等待。

两端可通过 `placement.session` 和 `placement.seq` 将会话 ID 和分包序号放在路径、查询参数、头字段或 Cookie。非路径通道可指定 `key`。独立下载默认继承主腿的放置配置。重复元数据键和非规范十进制序号会在配对前收到 HTTP 400。

XHTTP 入站可用 `requestHeaders` 校验业务请求的头字段。普通字段接受一个字符串或一组候选值。配置 `Cookie` 时，每组用分号列出必须同时匹配的键值对，任意一组匹配即可。校验失败返回 HTTP 404，重复或格式错误的鉴权 Cookie 返回 HTTP 400。

`responseHeaders` 向会话响应追加字段。数组按声明顺序发送多条同名字段，可用于 `Set-Cookie`。H1 保留声明的字段名大小写，H2 和 H3 使用小写。Core 为会话响应设置 `Cache-Control: no-store`。默认的 SSE 响应头生效时，`responseHeaders` 中的 `Content-Type` 会在配置校验时报错。

出站通过 `uplinkHttpMethod` 选择上行方法，入站可用 `allowedUplinkMethods` 限制上行。标准方法的配置值按大写规范化，自定义方法按声明大小写匹配。下载 GET 和 CORS 预检走各自的准入。显式选择 `packet-up` 上行 GET 或 HEAD 并配置 `placement.uplinkData.in: "body"` 时，Core 会提示中间层可能拒绝这种请求体。

入站 `placement.uplinkData.in` 支持 `auto`、`body`、`header` 和 `cookie`。`auto` 按头字段、Cookie、请求体的顺序拼接载荷。默认 Cookie 分片识别 `x_data` 和兼容前缀 `X-Data`。分片下标须从 0 连续递增，重复下标、非规范下标或同一请求混用两个默认 Cookie 前缀会收到 HTTP 400。

H1、H2 和 H3 的 `packet-up` 出站可将载荷放入头字段或 Cookie，并可设置 `chunkBytes`。每包根据实际字段、填充和分片编码计算可容纳的原始字节数，同时受 `maxHeaderBytes` 与 `packetUp.maxEachPostBytes` 约束。H1 计入请求行。H2 和 H3 分别按对端的 `SETTINGS_MAX_HEADER_LIST_SIZE` 和 `SETTINGS_MAX_FIELD_SECTION_SIZE` 约束编码前字段节。剩余字节进入后续分包。首包的固定开销耗尽额度时，Core 在发送 HTTP 请求前结束建连。

H1 `stream-one` 的入站和出站均支持明文和 TLS。入站接收分块或 `Content-Length` 请求，出站以分块格式发送上传。上传结束后，目标仍可发送剩余应答。

TLS XHTTP 的 `stream-one`、`stream-up` 和 `packet-up` 出站均可用 `httpVersion: "auto"`。普通 TLS 出站省略 `mode` 时使用 `packet-up`。省略 `security.settings.alpn` 时同时提供 `h2` 和 `http/1.1`。握手选中 `h2` 时使用 H2 连接池，选中 `http/1.1` 或没有 ALPN 时使用 H1 条目池。独立下载腿可指定 `download.httpVersion` 为 `h1`、`h2`、`h3` 或 `auto`。省略此字段时继承主腿的版本选择，再按下载腿的安全设置和池容量解析。若只有一种版本满足同端点双腿容量，启动会报告另一种版本的配置警告。协商值未知或版本容量不足时，Core 会在发送请求前结束该流。

H1 `stream-up` 的入站和出站也支持明文和 TLS。同端点的上传和下载共用一个 XHTTP 会话，在同一 XMUX 条目内占用两条 TCP 连接。省略入站 `mode` 时，Core 按请求形态选择模式。

H1 `stream-up` 和 `packet-up` 出站可在 `transport.settings.download` 中单独配置 `server`、`security`、`host`、`headers`、`path`、`padding` 和 `xmux`。POST 与 GET 使用同一个会话 ID，各由自己的池分配连接。只有验证身份及 HTTP Authority 相同，或明文端点及 Authority 相同，才隐式继承主腿的请求头。改变身份或明文端点时，`download.headers: {}` 可明确清空继承的头。

H2 `stream-up` 和 `packet-up` 可使用独立的明文或 TLS H2 下载腿。H2 `stream-up` 也支持 REALITY 下载腿。H3 的 `stream-up` 和 `packet-up` 支持独立的 H3 下载腿。两腿各自管理连接池，准备两边的连接后才发送请求。`download.xmux` 可以将下行限制在一条连接和一个并发请求位。

H3 主腿也可通过 `download.httpVersion: "h1"` 将 GET 发到独立的 HTTP/1.1 端点，适用于 `stream-up` 和 `packet-up`。上行仍以 `maxConnections` 限制 QUIC 连接。H1 下行使用 `maxEntries` 和 `maxConnectionsPerEntry`，按自己的 TLS、Authority 与拨号设置建连。

H3 主腿可用 `download.httpVersion: "h2"` 连接独立的 H2 下行。它也支持 `stream-up` 和 `packet-up`。H2 下行复用 TCP 连接，分别以 `maxConnections` 约束实际连接数，以 `maxStreamsPerConnection` 约束并发 GET。

H1 `stream-up` 和 `packet-up` 主腿可通过 `download.httpVersion: "h3"` 将 GET 发到独立的 QUIC 端点。H3 下行按自己的 `maxConnections` 管理连接。`stream-up` 上行发送 FIN 后，H3 下行仍可送完应答。

H2 主腿也可配置 H3 下行，适用于 `stream-up` 和 `packet-up`。两腿分别复用各自的连接，沿用相同的会话 ID 和请求作用域。`stream-up` 上行结束后，H3 下行可继续送完应答。`packet-up` 以普通 HTTP 响应完成每个 POST，提交状态不确定时结束当前会话。

H1 与 H2 的 `stream-up` 和 `packet-up` 支持两种上下行组合。两腿各自配置端点、拨号字段和 XMUX 容量。H1 计条目和条目下的 TCP 连接，H2 计实际 TCP 连接和单连接并发请求位。

H2 和 H3 的同池分腿模式在每条连接只允许一个并发请求时，会在发出请求前为两腿各预留一条连接。`maxConnections` 至少需要为 `2` 或设为 `0` 取消局部上限。区间上限允许两条连接时，Core 从能容纳两腿的区间内采样。

`download.dial` 可逐项覆写 `domainResolver`、`bindAddress4` 和 `bindAddress6`。其余字段沿用主腿拨号设置。宿主指定固定源地址时，实际拨号要求配置的源地址与宿主路径一致。明文下行对同一域名切换解析器时，需显式声明 `download.headers` 才能跨端点发送主腿请求头。

同一 XHTTP 入站可配置多个 TCP 或 UDP `listen` 组。启用 TLS 并在 `httpVersions` 中加入 `"h3"` 后，可绑定 UDP，也可同时提供 TCP。TCP 和 UDP 可共用组内的地址和端口，或用 `networks: ["tcp"]` 和 `networks: ["udp"]` 指定各组用途。各组单独应用来源 ACL，所有组共用用户、证书和 XHTTP 会话表。CLI 启动成功时会列出实际绑定的各组地址。

入站 `limits.maxRequestsPerConnection` 计量同一连接上的在途请求，H1 逐条处理。`limits.maxHeaderBytes` 约束应用层请求头，Core 据此计算协议层上限。`padding` 可配置填充大小、位置和方法。`limits.maxEachPostBytes`、`limits.maxBufferedPosts` 和出站 `packetUp.maxEachPostBytes` 控制分包大小与入站队列。

`tun-packet.json` 用于 Windows x64 嵌入式包通道。宿主通过 `weneed_core_create_packet_json` 提交原生配置，经现有包通道收发 IPv4 TCP 和 UDP。TUN 与同实例的 DNS 套接字可共用解析器，并在 DNS 规则中使用各自的入站标签。`weneed_core_create_json` 可创建 SOCKS、独立 DNS 或两者共存的实例。仅配置 DNS 时，状态中的 `socks_port` 为 `0`。[C 接口](../../../weneed-core-ffi/include/weneed_core.h)

Windows DLL 的原生 SOCKS 实例可使用已接入的 VLESS 出站承载，包括 TCP/TLS/REALITY、WS、HTTPUpgrade、gRPC、传统 HTTP、mKCP、QUIC 和 XHTTP。嵌入式 TUN 可将 IPv4 TCP 流交给 XHTTP 出站。H1 的 `stream-one` 和 `stream-up`、普通 VLESS 的 H2 三种模式，以及原生跨 HTTP 版本的分腿均有 DNS 作用域拨号路径。沿用同步承载的 H1 `packet-up` 和 H2 出站使用字面代理 IP，路由判定需独立于 DNS 作用域。

嵌入式 TUN 可用 `settings.tcpEnabled` 和 `settings.udpEnabled` 独立控制 IPv4 流量。`settings.dns.mode: "hijackOnly"` 要求两种协议均启用，并将符合条件的 53 端口查询直接交给原生 DNS 引擎。省略 `settings.dns.addresses` 时匹配所有目的地址，填写地址列表时只匹配列表中的地址。宿主管理系统 DNS 设置。

嵌入式 TUN 也可用 `route.rules` 或 `route.subRules` 中的 `hijackDns` 接管规则选中的 TCP 或 UDP 查询，包括自定义端口。`dns.reverseMapping` 默认关闭。开启后，Core 会在交付 DNS 应答时登记客户端与地址的域名关联，供后续路由匹配。多个域名同时关联同一客户端的同一地址时，继续按 IP 路由。

`protocol: "shadowsocks"` 支持 SS-2022（`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` 与多跳 EIH `iPSK:uPSK` 密钥链）、传统 AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`）与 `none`、入站 `destinations` 源密钥中继、多用户 EIH、全承载与 `sing-UoT`（`v1`/`v2`）/ `sing-mux`。`trojan` 的 `settings.shadowsocks.method` 统一使用标准 SIP004 规范名 `"chacha20-ietf-poly1305"`，禁止简写 `"chacha20-poly1305"`。

> **重要兼容性提示（Weneed 私有扩展）**：`trojan` 入站与出站新增的 `settings.flow: "vision"` 属于 **Weneed Core 私有流控扩展，仅在客户端与服务端均为 Weneed Core 时可用，严禁用于对接官方 Trojan、`sing-box`、`Mihomo`、`Xray-core`、`V2Fly` 或 `Shoes` 等第三方服务端/客户端**（第三方实现请保持省略 `flow` 或显式 `flow: ""`）。Trojan Vision 仅支持纯净 `tcp` 承载与 TLS 1.3 / REALITY（禁止 `security: "none"`、`settings.shadowsocks` 与 `multiplex.enabled: true`），采用自描述命令字节 `0x11`（Vision TCP，支持内层 TLS 1.3 `0x02` 直通）与 `0x12`（Vision XUDP，可选 `settings.xudpMux` 连接池，禁发 TCP 子流），并使用 `SHA256("trojan-vision-id:" || password)[0..16]` 配合严格同步标记门禁 `strict_marker_check = true`；客户端首次写入强制将请求头与首块 Vision 填充块合并发出，同一 Trojan 入站内可按账号分别启用或关闭 `"vision"` 并与 `fallbacks` 共存。

`route.rules`、`route.subRules`、`dns.rules` 与规则集（内联、`weneedJson`、`singboxJson`、`singboxSrs`、`mihomoText`/`mihomoYaml`）支持本机进程与系统账号谓词：`osUser` 仅匹配本机系统用户名数组（与代理账号 `inboundUser` 严格隔离）；`osUid` 仅匹配类 Unix 与 Android 本机数字 UID（非空数组，支持 `0..=4294967295` 含 `0` 即 `root` 及 `"起-止"` 闭区间字符串如 `"1010000-1019999"`），Windows、iOS、信息缺失或源地址经 `trustedXForwardedFor`/`acceptProxyProtocol` 改写时跳过本地查表并求值为 `UNKNOWN`；`processName`/`processPath`/`processNameRegex`/`processPathRegex` 在 Windows 上不区分大小写且统一路径分隔符。`route.findProcess` 支持 `"auto"`（默认，按需检查静态规则与实时更新规则集）、`"always"` 和 `"off"`（命中相关谓词时启动发出告警并恒求值 `UNKNOWN`）。
