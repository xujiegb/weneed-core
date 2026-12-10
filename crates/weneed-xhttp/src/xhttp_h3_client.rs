// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! XHTTP-over-H3 客户端 L1 sink 绑定。
//!
//! 本模块把 H3 作为第三种物理 sink 绑定进既有 L1 语义（第 3 节
//! 契约）。L1 状态机一行不改：绑定只发生在 seam/adapter 层。契约 1 的配置
//! 流为 `H3OutboundSkeleton`（`weneed-config-adapter` 能力矩阵产物）→
//! [`H3ClientEndpointPlan`] → `PacketHttpEndpoint`；H3 请求 URI 在 wire 上
//! 保持 `https` scheme（[`PacketHttpScheme::H3`] 的 `as_str()` 恒为
//! `"https"`）。
//!
//! 特性关闭时本模块不编译任何 H3 绑定代码；`{"alpn":["h3"]}` 配置在
//! 行为），本模块的关态测试钉住该拒绝在组合层入口的 observable 形态。
#[cfg(feature = "experimental-h3")]
use crate::xhttp_packet_request::{PacketHttpEndpoint, PacketHttpScheme, PacketRequestBuildError};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h3"))]
#[path = "unit_tests/xhttp_h3_g1_observation.rs"]
pub mod g1_observation;
#[cfg(feature = "experimental-h3")]
use weneed_config_adapter::{AddressPlan, H3OutboundSkeleton, VlessOutboundPlan, XhttpPlan};

#[cfg(feature = "experimental-h3")]
use std::{
    error::Error,
    fmt,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(feature = "experimental-h3")]
use bytes::Buf;
#[cfg(feature = "experimental-h3")]
use tokio::time::{Instant as TokioInstant, timeout_at};
#[cfg(feature = "experimental-h3")]
use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{
        H3EndpointOwner, NORMAL_SHUTDOWN_BUDGET, immediate_rebind, protocol_drain_deadline,
    },
    error::H3Error,
    h3, h3_quinn, quinn,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
};
#[cfg(feature = "experimental-h3")]
use weneed_transport_core::{
    AmbiguousPacketFailure, PACKET_ACK_HEADER_NAME, PacketParent, PacketTerminalFailure,
};

#[cfg(feature = "experimental-h3")]
use crate::xhttp_h2_parent::{PreparedRequest, prepare_request_with_version};
#[cfg(feature = "experimental-h3")]
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHttpRequest, PacketParentLease, PacketParentPool,
    PacketPreflightFailure, PacketRequestRandom,
};
#[cfg(feature = "experimental-h3")]
use crate::xhttp_packet_up::{PacketHttpAck, PacketHttpAttemptDriver, PacketHttpAttemptOutcome};
#[cfg(feature = "experimental-h3")]
use crate::{CancellationToken, PlannedPacketHttpDriver};

/// H3 客户端端点计划： 契约 1 的配置流落点。
///
/// 由 `H3OutboundSkeleton` + XHTTP/VLESS 计划编译出的无副作用端点计划；
/// 不创建 DNS、线程、socket 或 QUIC 连接。authority 裁决链与 legacy Xray
/// `dialer.go` 的 `requestURL.Host` 链逐位同构：`xhttp.host` →
/// QUIC TLS 服务器名 → VLESS 地址。H3 的 `serverName` 在配置层强制
/// （`MissingField`），故第三级兜底实际不可达，保留仅为与 oracle 链同形。
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Debug)]
pub struct H3ClientEndpointPlan {
    endpoint: PacketHttpEndpoint,
    authority: Box<str>,
    server_name: Box<str>,
}

#[cfg(feature = "experimental-h3")]
impl H3ClientEndpointPlan {
    /// 从 H3 出站骨架与 XHTTP/VLESS 计划编译端点计划。
    ///
    /// # Errors
    ///
    /// authority 为空或含 HTTP authority 非法字节时返回
    /// [`PacketRequestBuildError::InvalidAuthority`]。
    pub fn from_h3_outbound(
        skeleton: &H3OutboundSkeleton,
        xhttp: &XhttpPlan,
        vless: &VlessOutboundPlan,
    ) -> Result<Self, PacketRequestBuildError> {
        Self::from_h3_outbound_address(skeleton, xhttp, vless.address())
    }

    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn from_h3_outbound_address(
        skeleton: &H3OutboundSkeleton,
        xhttp: &XhttpPlan,
        fallback_address: &AddressPlan,
    ) -> Result<Self, PacketRequestBuildError> {
        let authority = h3_authority(xhttp, skeleton.server_name(), fallback_address);
        let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::H3, authority.clone())?;
        Ok(Self {
            endpoint,
            authority: authority.into_boxed_str(),
            server_name: skeleton.server_name().into(),
        })
    }

    /// 解析后的 H3 端点（scheme 恒为 [`PacketHttpScheme::H3`]）。
    #[must_use]
    pub const fn endpoint(&self) -> &PacketHttpEndpoint {
        &self.endpoint
    }

    /// 请求 authority（Host/:authority 语义）。
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// QUIC TLS 名称验证使用的服务器名（骨架强制非空）。
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
}

/// H3 authority 裁决链，镜像 legacy Xray `dialer.go` 的
/// `requestURL.Host` 回退顺序（host → tls serverName → dest address）。
#[cfg(feature = "experimental-h3")]
fn h3_authority(xhttp: &XhttpPlan, server_name: &str, fallback_address: &AddressPlan) -> String {
    let raw = if !xhttp.host().is_empty() {
        xhttp.host().to_owned()
    } else if !server_name.is_empty() {
        server_name.to_owned()
    } else {
        fallback_address.as_text()
    };
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{raw}]")
    } else {
        raw
    }
}

/// H3 每连接双向流并发上限。取 legacy Xray `mux.go`
/// 的 H3 XMUX automatic 预算上限 `automaticH3MaxConcurrency = 96`：L1 XMUX
/// 层映射到一条 QUIC 连接上的逻辑会话/在途请求流不会超过该预算,超出即
/// 绑定层或 L1 行为异常的证据,以显式有限值（而非 Go quic-go 的 -1 无限）
/// fail-closed。
#[cfg(feature = "experimental-h3")]
pub const H3_MAX_CONCURRENT_BIDI_STREAMS: u32 = 96;

/// H3 每连接单向流并发上限。H3 每方向只需控制流 + QPACK 编/解码流
/// （至多 3 条,push 未启用）,8 为显式有界余量。
#[cfg(feature = "experimental-h3")]
pub const H3_MAX_CONCURRENT_UNI_STREAMS: u32 = 8;

/// H3 连接最大空闲超时,对齐 Go `common/net.H3ConnIdleTimeout`（60 秒）。
#[cfg(feature = "experimental-h3")]
pub const H3_MAX_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

/// H3 keep-alive 间隔,对齐 Go `common/net.QuicgoH3KeepAlivePeriod`（10 秒）。
#[cfg(feature = "experimental-h3")]
pub const H3_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// packet-up ACK 响应体的有界排干上限。Go wire 行为上该响应为 headers-only
/// （`hub.go` 的 `writer.WriteHeader(http.StatusOK)`,无 body 写入）,排干
/// 仅为稳健性;超过 1 MiB 即协议异常,归类 `Ambiguous(Transport)`。
#[cfg(feature = "experimental-h3")]
pub const H3_RESPONSE_BODY_DRAIN_CAP: usize = 1_000_000;

/// 构造绑定层显式固定的 quinn 传输参数。
#[cfg(feature = "experimental-h3")]
#[must_use]
pub fn h3_transport_config() -> quinn::TransportConfig {
    h3_transport_config_with(weneed_config_adapter::NativeQuicGeneralPlan::default())
}

#[cfg(feature = "experimental-h3")]
#[must_use]
pub fn h3_transport_config_with(
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(H3_MAX_CONCURRENT_BIDI_STREAMS));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(H3_MAX_CONCURRENT_UNI_STREAMS));
    if let Ok(idle) = quinn::IdleTimeout::try_from(H3_MAX_IDLE_TIMEOUT) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(H3_KEEP_ALIVE_INTERVAL));
    transport.enable_segmentation_offload(quic.gso);
    transport
}

#[cfg(feature = "transport-xhttp-h3")]
#[must_use]
pub fn native_h3_transport_config(
    xhttp: &weneed_config_adapter::XhttpPlan,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    limits: weneed_config_adapter::GeneralQuicLimits,
) -> (quinn::TransportConfig, u64) {
    let Some(nq) = xhttp.native_quic() else {
        let mut t = h3_transport_config_with(quic);
        let defaults = crate::quic_shared::QuicWindowDefaults::client();
        let resolved = weneed_config_adapter::NativeQuicWindowPlan::default().resolve_windows(
            defaults.init_stream,
            defaults.max_stream,
            defaults.init_conn,
            defaults.max_conn,
            10_000_000,
            limits,
        );
        let clamp_vi = |v: u64| {
            quinn::VarInt::try_from(v.min(quinn::VarInt::MAX.into_inner()))
                .unwrap_or(quinn::VarInt::MAX)
        };
        t.stream_receive_window(clamp_vi(resolved.init_stream));
        t.max_stream_receive_window(clamp_vi(resolved.max_stream));
        t.receive_window(clamp_vi(resolved.init_conn));
        t.max_receive_window(clamp_vi(resolved.max_conn));
        t.send_window(resolved.send);
        t.enable_segmentation_offload(quic.gso);
        let cost =
            crate::quic_shared::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
        return (t, cost);
    };
    let keep_alive_interval = match xhttp.native() {
        Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. })
            if xmux.keep_alive_secs > 0 =>
        {
            Some(Duration::from_secs(u64::from(xmux.keep_alive_secs)))
        }
        Some(weneed_config_adapter::NativeXhttpPlan::Outbound { .. }) => None,
        _ => Some(H3_KEEP_ALIVE_INTERVAL),
    };
    crate::quic_shared::build_transport_config(&crate::quic_shared::QuicTransportSpec {
        congestion: &nq.congestion,
        windows: nq.windows,
        max_idle_timeout: Duration::from_secs(u64::from(nq.max_idle_timeout_secs.get())),
        keep_alive_interval,
        initial_packet_size_bytes: nq.initial_packet_size_bytes,
        disable_path_mtu_discovery: nq.disable_path_mtu_discovery,
        node_gso: nq.gso,
        general_quic: quic,
        limits,
        window_defaults: crate::quic_shared::QuicWindowDefaults::client(),
        default_send_window: 10_000_000,
        max_concurrent_bidi_streams: Some(H3_MAX_CONCURRENT_BIDI_STREAMS),
        max_concurrent_uni_streams: Some(H3_MAX_CONCURRENT_UNI_STREAMS),
        congestion_override: None,
    })
}

/// H3 packet parent 池的终局报告。
#[cfg(feature = "experimental-h3")]
#[derive(Debug)]
pub struct H3PacketPoolShutdownReport {
    local_address: SocketAddr,
    snapshot: Snapshot,
}

#[cfg(feature = "experimental-h3")]
impl H3PacketPoolShutdownReport {
    /// endpoint 原本地地址（已验证立即 rebind 成功）。
    #[must_use]
    pub const fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// 终局五联计数快照（恒为 [`Snapshot::ZERO`]）。
    #[must_use]
    pub const fn snapshot(&self) -> Snapshot {
        self.snapshot
    }
}

/// H3 packet parent 池关闭失败（生命周期门禁未归零即证据）。
#[cfg(feature = "experimental-h3")]
#[derive(Debug)]
pub enum H3PacketPoolShutdownError {
    /// 传输底座终局序列失败。
    Transport(H3Error),
    /// 立即 rebind 失败（所有权未真正脱手）。
    Rebind(H3Error),
    /// 五联计数未归零（附实际快照）。
    Residue(Snapshot),
    /// Normal shutdown failed and its owned cleanup also failed.
    TerminalCleanup {
        primary: Box<Self>,
        cleanup: Box<Self>,
    },
}

#[cfg(feature = "experimental-h3")]
impl fmt::Display for H3PacketPoolShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => {
                write!(formatter, "H3 pool terminal sequence failed: {error}")
            }
            Self::Rebind(error) => write!(formatter, "H3 pool immediate rebind failed: {error}"),
            Self::Residue(snapshot) => write!(
                formatter,
                "H3 pool lifecycle residue: {snapshot:?} (expected zero)"
            ),
            Self::TerminalCleanup { primary, cleanup } => write!(
                formatter,
                "H3 pool close failed: {primary}; cleanup also failed: {cleanup}"
            ),
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl Error for H3PacketPoolShutdownError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) | Self::Rebind(error) => Some(error),
            Self::Residue(_) => None,
            Self::TerminalCleanup { primary, .. } => Some(primary),
        }
    }
}

/// H3 物理 parent 池：每个 driver 一个 `current_thread`
/// tokio 岛,`acquire`/`commit` 在 driver 线程内以受控 `block_on` 驱动岛上
/// 的 QUIC/H3 工作。`Fresh` requirement 恒取同 endpoint 下的新 QUIC 连接;
/// `Existing` 复用健康 parent,否则新建。L1 状态机一行不改。
///
/// 岛的驱动是排他的：`drive` 互斥把并发调用方（XMUX 共享连接时的多个
/// 上传线程、reliable 下行读线程与 ACK 控制线程）序列化到各自的
/// `block_on` 窗口;每个窗口有界（计划超时/步进预算）,不会无期限独占。
/// 驱动锁为 FIFO 票据锁（[`H3DriveLock`]）,保证等待者按到达次序获得
/// 窗口,热读循环无法饿死上传/控制线程。
#[cfg(feature = "experimental-h3")]
pub struct H3PacketParentPool {
    #[cfg(any(test, feature = "test-support"))]
    g1_observation: Option<Arc<g1_observation::G1Observation>>,
    island: Option<Arc<tokio::runtime::Runtime>>,
    drive: Arc<H3DriveLock>,
    counts: Arc<LiveCounts>,
    tracked: Option<Arc<TrackedRuntime>>,
    endpoint: Option<H3EndpointOwner>,
    client_config: quinn::ClientConfig,
    bind: SocketAddr,
    server: SocketAddr,
    server_name: Box<str>,
    current: Option<H3ClientConnection>,
    tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    current_tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
    cancellation: CancellationToken,
}

#[cfg(feature = "experimental-h3")]
impl H3PacketParentPool {
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_g1_observation(&mut self, observer: Arc<g1_observation::G1Observation>) {
        self.g1_observation = Some(observer);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn g1_observation(&self) -> Option<Arc<g1_observation::G1Observation>> {
        self.g1_observation.clone()
    }
    /// 构造 parent 池（无副作用）：只登记配置;岛与客户端 endpoint 在首次
    /// acquire 时惰性建立,失败归 preflight（XMUX factory 要求无错构造形
    /// 态,与 H1 "no pool/thread/socket until first session" 先例一致）。
    ///
    /// `server` 为预解析地址（DNS 在组合层上游完成,与 H1 connector 先例
    /// 一致）;`server_name` 为 QUIC TLS 名称验证;`client_config` 为调用方
    /// 预验证的 QUIC TLS 客户端配置（信任材料已内嵌）;`bind` 为客户端
    /// UDP 绑定地址。
    #[must_use]
    pub fn new(
        server: SocketAddr,
        server_name: impl Into<Box<str>>,
        client_config: quinn::ClientConfig,
        bind: SocketAddr,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            island: None,
            #[cfg(any(test, feature = "test-support"))]
            g1_observation: None,
            drive: Arc::new(H3DriveLock::new()),
            counts: Arc::new(LiveCounts::default()),
            tracked: None,
            endpoint: None,
            client_config,
            bind,
            server,
            server_name: server_name.into(),
            current: None,
            tls_meta: None,
            current_tls_guard: None,
            cancellation,
        }
    }

    #[must_use]
    pub fn with_tls_meta(
        mut self,
        tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    ) -> Self {
        self.tls_meta = tls_meta;
        self
    }

    /// 惰性建立岛与客户端 endpoint（全部岛交互的前置）。
    fn ensure_started(&mut self) -> Result<(), PacketPreflightFailure> {
        if self.island.is_some() {
            return Ok(());
        }
        let island = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| PacketPreflightFailure::Unavailable)?;
        let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&self.counts.tasks)));
        let mut client_config = self.client_config.clone();
        client_config.transport_config(Arc::new(h3_transport_config()));
        let counts = Arc::clone(&self.counts);
        let endpoint_tracked = Arc::clone(&tracked);
        let bind = self.bind;
        let endpoint = island.block_on(async move {
            H3EndpointOwner::client(bind, client_config, &counts, &endpoint_tracked)
        });
        let endpoint = endpoint.map_err(|_| PacketPreflightFailure::Unavailable)?;
        self.island = Some(Arc::new(island));
        self.tracked = Some(tracked);
        self.endpoint = Some(endpoint);
        Ok(())
    }

    /// 五联计数的只读引用（生命周期门禁观测用）。
    #[must_use]
    pub const fn counts(&self) -> &Arc<LiveCounts> {
        &self.counts
    }

    /// 在驱动互斥下于岛上 `block_on` 一个异步步（全部岛交互的唯一入口）。
    fn block_on_island<F: std::future::Future>(&self, future: F) -> Option<F::Output> {
        let island = self.island.as_ref()?;
        let _guard = self.drive.lock();
        Some(island.block_on(future))
    }

    /// 岛与驱动锁的共享引用（lease/exchange/reader 用）。
    fn island_context(&self) -> Option<(Arc<tokio::runtime::Runtime>, Arc<H3DriveLock>)> {
        Some((Arc::clone(self.island.as_ref()?), Arc::clone(&self.drive)))
    }

    /// 关闭并执行终局序列：关闭存活 parent（合流其驱动
    /// 任务）→ endpoint `wait_idle` → 脱手 → `drain` → 立即 rebind → 五零
    /// 断言。无睡眠/让渡/重试。
    ///
    /// # Errors
    ///
    /// 任一步失败或五联计数未归零时返回 typed 错误。
    pub fn shutdown(self) -> Result<H3PacketPoolShutdownReport, H3PacketPoolShutdownError> {
        self.shutdown_with_deadline(Instant::now() + NORMAL_SHUTDOWN_BUDGET)
    }

    /// Closes this pool under the endpoint's shared absolute normal deadline.
    /// Driver failure remains a failure after endpoint/socket cleanup finishes.
    ///
    /// # Errors
    ///
    /// Returns every normal close failure, retaining any additional cleanup error.
    pub fn shutdown_with_deadline(
        mut self,
        normal_deadline: Instant,
    ) -> Result<H3PacketPoolShutdownReport, H3PacketPoolShutdownError> {
        let quic = self
            .current
            .as_ref()
            .map(|connection| connection.connection().clone());
        let driver = if let Some(connection) = self.current.take() {
            let driver_deadline = normal_deadline
                .checked_sub(Duration::from_secs(20))
                .unwrap_or_else(Instant::now);
            self.block_on_island(connection.close_until(driver_deadline))
                .unwrap_or_else(|| {
                    Err(weneed_h3_transport::error::protocol_violation(
                        "H3 pool island not started",
                    ))
                })
        } else {
            Ok(())
        };
        // A retained current handle covers only one connection. Retired QUIC
        // states still in this endpoint make the timer coverage incomplete.
        let covered = self
            .endpoint
            .as_ref()
            .is_none_or(|owner| owner.endpoint().open_connections() <= 1);
        let close_deadline = if driver.is_ok() && covered {
            quic.as_ref().and_then(quinn::Connection::close_deadline)
        } else {
            None
        };
        drop(quic);
        let idle_deadline = protocol_drain_deadline(close_deadline, normal_deadline);
        let cleanup = self.finish_shutdown(idle_deadline);
        match (driver, cleanup) {
            (Ok(()), result) => result,
            (Err(error), Ok(_)) => Err(H3PacketPoolShutdownError::Transport(error)),
            (Err(error), Err(cleanup)) => Err(H3PacketPoolShutdownError::TerminalCleanup {
                primary: Box::new(H3PacketPoolShutdownError::Transport(error)),
                cleanup: Box::new(cleanup),
            }),
        }
    }

    fn finish_shutdown(
        mut self,
        idle_deadline: Instant,
    ) -> Result<H3PacketPoolShutdownReport, H3PacketPoolShutdownError> {
        let Some(island) = self.island.take() else {
            // 从未启动的池：五零天然成立。
            return Ok(H3PacketPoolShutdownReport {
                local_address: self.bind,
                snapshot: Snapshot::ZERO,
            });
        };
        let Some(endpoint) = self.endpoint.take() else {
            return Err(H3PacketPoolShutdownError::Residue(self.counts.snapshot()));
        };
        let local_address = {
            let _guard = self.drive.lock();
            island.block_on(endpoint.close_and_drain_until(idle_deadline, |_, _, _| {}))
        }
        .map_err(H3PacketPoolShutdownError::Transport)?;
        drop(island);
        immediate_rebind(local_address).map_err(H3PacketPoolShutdownError::Rebind)?;
        let snapshot = self.counts.snapshot();
        if let Some(tracked) = &self.tracked {
            tracked.print_diagnostics("client_terminal");
        }
        if snapshot != Snapshot::ZERO {
            return Err(H3PacketPoolShutdownError::Residue(snapshot));
        }
        Ok(H3PacketPoolShutdownReport {
            local_address,
            snapshot,
        })
    }

    /// 退役当前 parent：合流驱动任务并脱手（错误值忽略,连接语义由 L1
    /// 重试裁决;join 本身保证不残留任务）。
    fn retire_current(&mut self) {
        self.current_tls_guard = None;
        if let Some(connection) = self.current.take()
            && self.island.is_some()
        {
            // 岛已析构（并发 shutdown 竞态的防御路径）时不可能有存活
            // 连接;直接脱手即可,不做任何岛交互。
            let _ = self.block_on_island(connection.close());
        }
    }

    /// 连接建立（preflight 域）：在岛上执行 QUIC+H3 握手;失败发生在任何
    /// 请求字节离手之前,归 `PacketPreflightFailure::Unavailable`。
    fn connect(&mut self) -> Result<&H3ClientConnection, PacketPreflightFailure> {
        if self.cancellation.is_cancelled() {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let Some(endpoint) = self.endpoint.as_ref() else {
            return Err(PacketPreflightFailure::Unavailable);
        };
        let connect_started = Instant::now();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observer) = &self.g1_observation {
            observer.connect_started(endpoint.local_addr().ok(), self.server);
        }
        let h3_sni = if self.server_name.is_empty() {
            Some(self.server.ip().to_string())
        } else {
            None
        };
        let connection = self
            .block_on_island(H3ClientConnection::connect(
                endpoint,
                self.server,
                h3_sni.as_deref().unwrap_or(&self.server_name),
                &self.counts,
            ))
            .ok_or(PacketPreflightFailure::Unavailable)?
            .map_err(|error| {
                let connect_elapsed = connect_started.elapsed();
                #[cfg(any(test, feature = "test-support"))]
                if let Some(observer) = &self.g1_observation {
                    observer.client("connect_error", format!("elapsed_us={} error={error:?}", connect_elapsed.as_micros()));
                }
                if let Some(tracked) = &self.tracked {
                    tracked.print_diagnostics("client_connect_failure");
                }
                if std::env::var_os("WENEED_H3_CONNECT_DIAGNOSTICS")
                    .is_some_and(|value| value == "1")
                {
                    use std::io::Write as _;
                    let stage = match &error {
                        H3Error::Timeout(stage) => *stage,
                        H3Error::Connect(_) => "client QUIC initiation",
                        H3Error::Connection(_) => "client QUIC connect",
                        H3Error::Protocol(_) => "client ALPN validation",
                        H3Error::H3Connection(_) => "client HTTP/3 setup",
                        _ => "client connection setup",
                    };
                    // Opt-in failure evidence only. Do not expose TLS config or
                    // alter the existing preflight/retry classification.
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "WENEED_H3_CONNECT_FAILURE|local={:?}|remote={}|stage={stage:?}|connect_elapsed_us={}|outgoing_handshakes={}|error={error:?}",
                        endpoint.local_addr(),
                        self.server,
                        connect_elapsed.as_micros(),
                        endpoint.endpoint().stats().outgoing_handshakes,
                    );
                }
                PacketPreflightFailure::Unavailable
            })?;
        if self.cancellation.is_cancelled() {
            let _ = self.block_on_island(connection.close());
            return Err(PacketPreflightFailure::Cancelled);
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observer) = &self.g1_observation {
            observer.connected(connection.connection().stable_id(), endpoint.local_addr().ok(), self.server);
        }
        let peer_certs = connection.connection().peer_identity().and_then(|id| {
            id.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        });
        self.current_tls_guard = match (&self.tls_meta, peer_certs.as_deref().map(Vec::as_slice)) {
            (Some(meta), certs) => Some(meta.capture(certs)),
            (None, Some(certs)) => {
                crate::raw_tls_config::min_cert_chain_not_after_unix_secs(certs).map(|na| {
                    crate::raw_tls_config::ClientTlsSessionGuard {
                        tls_auth_gen: None,
                        client_cert_gen: None,
                        cert_not_after_unix_secs: Some(na),
                        ntp_clock: None,
                    }
                })
            }
            (None, None) => None,
        };
        Ok(self.current.insert(connection))
    }

    /// 当前健康 parent 的稳定标识（测试断言 parent 语义用）。
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn current_stable_id(&self) -> Option<usize> {
        self.current
            .as_ref()
            .map(|connection| connection.connection().stable_id())
    }

    /// 立即以 QUIC 层关闭当前 parent（测试的物理 parent 丢失仿真）。
    pub fn close_abrupt_current(&self, error_code: u32, reason: &[u8]) {
        if let Some(current) = self.current.as_ref() {
            current.close_abrupt(error_code, reason);
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl PacketParentPool for H3PacketParentPool {
    type Lease = H3PacketParentLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        self.acquire_with_cancellations(requirement, None, None)
    }
}

#[cfg(feature = "experimental-h3")]
impl H3PacketParentPool {
    /// 带请求级取消与外层 deadline 的 acquire（XMUX/VLESS 组合层形态,与
    /// H1/H2 的 `acquire_*_with_cancellations` 先例同构）。
    ///
    /// # Errors
    ///
    /// 取消/超时/无可用 parent 时返回对应 preflight 失败。
    pub fn acquire_with_cancellations(
        &mut self,
        requirement: PacketParent,
        request_cancellation: Option<crate::xhttp_request_cancellation::XhttpRequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> Result<H3PacketParentLease, PacketPreflightFailure> {
        if self.cancellation.is_cancelled() {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if request_cancellation
            .as_ref()
            .is_some_and(crate::xhttp_request_cancellation::XhttpRequestCancellation::is_cancelled)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if outer_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        self.ensure_started()?;
        #[cfg(any(test, feature = "test-support"))]
        let g1_observation = self.g1_observation.clone();
        let Some((island, drive)) = self.island_context() else {
            return Err(PacketPreflightFailure::Unavailable);
        };
        let connection = match requirement {
            PacketParent::Fresh => {
                // 契约 2：Fresh 必须取同 endpoint 下的新 QUIC 连接;先退役
                // 旧 parent（合流其驱动任务）再新建。
                self.retire_current();
                self.connect()?
            }
            PacketParent::Existing => match self.current.as_ref() {
                Some(current)
                    if current.close_reason().is_none()
                        && !self.current_tls_guard.as_ref().is_some_and(
                            crate::raw_tls_config::ClientTlsSessionGuard::is_stale,
                        ) =>
                {
                    current
                }
                _ => {
                    self.retire_current();
                    self.connect()?
                }
            },
        };
        Ok(H3PacketParentLease {
            #[cfg(any(test, feature = "test-support"))]
            g1_observation,
            island,
            drive,
            connection: connection.connection().clone(),
            send_request: connection.send_request_handle(),
            cancellation: self.cancellation.clone(),
            request_cancellation,
            outer_deadline,
        })
    }
}

/// 一条已获取但未接受请求所有权的 H3 parent lease。
#[cfg(feature = "experimental-h3")]
pub struct H3PacketParentLease {
    #[cfg(any(test, feature = "test-support"))]
    g1_observation: Option<Arc<g1_observation::G1Observation>>,
    island: Arc<tokio::runtime::Runtime>,
    drive: Arc<H3DriveLock>,
    connection: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    cancellation: CancellationToken,
    request_cancellation: Option<crate::xhttp_request_cancellation::XhttpRequestCancellation>,
    outer_deadline: Option<Instant>,
}

#[cfg(feature = "experimental-h3")]
impl H3PacketParentLease {
    /// 解构为裸流部件（reliable 下行 GET 等非 packet 模板请求的底层路径;
    /// packet-up 仍走 `stage`/`commit` 的模板形态）。返回岛、驱动锁、
    /// QUIC 连接与请求发送句柄。
    #[must_use]
    pub fn into_stream_parts(
        self,
    ) -> (
        Arc<tokio::runtime::Runtime>,
        Arc<H3DriveLock>,
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    ) {
        (self.island, self.drive, self.connection, self.send_request)
    }
}

#[cfg(feature = "experimental-h3")]
impl PacketParentLease for H3PacketParentLease {
    type Exchange = H3PacketParentExchange;

    fn stage(self, request: PacketHttpRequest) -> Result<Self::Exchange, PacketPreflightFailure> {
        if self.cancellation.is_cancelled() {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if self
            .request_cancellation
            .as_ref()
            .is_some_and(crate::xhttp_request_cancellation::XhttpRequestCancellation::is_cancelled)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if self
            .outer_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if let Some(reason) = self.connection.close_reason() {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(observer) = &self.g1_observation {
                observer.client("stage_closed", format!("raw_stable_id={} close_reason={reason:?}", self.connection.stable_id()));
            }
            #[cfg(not(any(test, feature = "test-support")))]
            let _ = reason;
            // parent 在 acquire 与 stage 之间死亡;尚无请求字节离手。
            return Err(PacketPreflightFailure::Unavailable);
        }
        let prepared = prepare_request_with_version(&request, http::Version::HTTP_3)?;
        Ok(H3PacketParentExchange {
            #[cfg(any(test, feature = "test-support"))]
            g1_observation: self.g1_observation,
            island: self.island,
            drive: self.drive,
            connection: self.connection,
            send_request: self.send_request,
            prepared,
            cancellation: self.cancellation,
            request_cancellation: self.request_cancellation,
            outer_deadline: self.outer_deadline,
        })
    }
}

/// 已在本地备好、尚未跨入 H3 I/O 的一次请求交换。
#[cfg(feature = "experimental-h3")]
pub struct H3PacketParentExchange {
    #[cfg(any(test, feature = "test-support"))]
    g1_observation: Option<Arc<g1_observation::G1Observation>>,
    island: Arc<tokio::runtime::Runtime>,
    drive: Arc<H3DriveLock>,
    connection: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    prepared: PreparedRequest,
    cancellation: CancellationToken,
    request_cancellation: Option<crate::xhttp_request_cancellation::XhttpRequestCancellation>,
    outer_deadline: Option<Instant>,
}

#[cfg(feature = "experimental-h3")]
impl crate::xhttp_packet_request::PacketUncommittedExchange for H3PacketParentExchange {
    #[allow(
    clippy::too_many_lines,
    reason = "keeps write, response, and drain failure classification linear in one step"
)]
    fn commit(self) -> PacketCommittedOutcome {
        let Self {
            #[cfg(any(test, feature = "test-support"))]
            g1_observation,
            island,
            drive,
            connection,
            mut send_request,
            prepared,
            cancellation,
            request_cancellation,
            outer_deadline,
        } = self;
        if cancellation.is_cancelled() {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        if request_cancellation
            .as_ref()
            .is_some_and(crate::xhttp_request_cancellation::XhttpRequestCancellation::is_cancelled)
        {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let Some(mut write_deadline) = Instant::now().checked_add(prepared.write_timeout) else {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction);
        };
        if let Some(outer_deadline) = outer_deadline {
            write_deadline = write_deadline.min(outer_deadline);
        }
        if Instant::now() >= write_deadline {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let response_timeout = prepared.response_timeout;
        #[cfg(any(test, feature = "test-support"))]
        let observed_uri = g1_observation.as_ref().map(|_| prepared.request.uri().to_string());
        let cancelled = move || {
            cancellation.is_cancelled()
                || request_cancellation.as_ref().is_some_and(
                    crate::xhttp_request_cancellation::XhttpRequestCancellation::is_cancelled,
                )
        };
        let write = async {
            let mut stream = send_request.send_request(prepared.request).await?;
            if let Some(body) = prepared.body.filter(|body| !body.is_empty()) {
                stream.send_data(bytes::Bytes::from_owner(body)).await?;
            }
            stream.finish().await?;
            Ok::<_, H3StepFailure>(stream)
        };
        let mut stream = match drive_block_on(
            &island,
            &drive,
            await_h3_step(write_deadline, &cancelled, &connection, write),
        ) {
            Ok(stream) => stream,
            Err(outcome) => return outcome,
        };
        let Some(mut response_deadline) = Instant::now().checked_add(response_timeout) else {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction);
        };
        if let Some(outer_deadline) = outer_deadline {
            response_deadline = response_deadline.min(outer_deadline);
        }
        let respond = async move {
            let response = stream.recv_response().await?;
            Ok::<_, H3StepFailure>((stream, response))
        };
        let (mut stream, response) = match drive_block_on(
            &island,
            &drive,
            await_h3_step(response_deadline, &cancelled, &connection, respond),
        ) {
            Ok(pair) => pair,
            Err(outcome) => return outcome,
        };
        let status = response.status().as_u16();
        let ack = extract_packet_ack(response.headers());
        // Go wire 上 packet-up ACK 响应为 headers-only;排干为稳健性断言,
        // 有界封顶,非空 trailers 即协议异常。
        #[cfg(any(test, feature = "test-support"))]
        let mut cap_exceeded = false;
        let drain = async {
            let mut received = 0usize;
            loop {
                let Some(chunk) = stream.recv_data().await? else {
                    break;
                };
                received = received.saturating_add(chunk.remaining());
                if received > H3_RESPONSE_BODY_DRAIN_CAP {
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(observer) = &g1_observation {
                        cap_exceeded = true;
                        observer.cap_rejected(observed_uri.as_deref().unwrap_or_default().to_owned(), stream.id().into_inner(), received, H3_RESPONSE_BODY_DRAIN_CAP);
                    }
                    return Err(H3StepFailure::ProtocolViolation);
                }
            }
            if stream.recv_trailers().await?.is_some() {
                return Err(H3StepFailure::ProtocolViolation);
            }
            Ok::<_, H3StepFailure>(())
        };
        let outcome = match drive_block_on(
            &island,
            &drive,
            await_h3_step(response_deadline, &cancelled, &connection, drain),
        ) {
            Ok(()) => PacketCommittedOutcome::Response { status, ack },
            Err(outcome) => outcome,
        };
        #[cfg(any(test, feature = "test-support"))]
        if cap_exceeded && let Some(observer) = &g1_observation && observer.is_controlled() {
            // The control keeps driving this same island after the real stream
            // drop, before the unchanged retry loop can retire the parent.
            drop(stream);
            observer.client("cap_stream_dropped", String::new());
            let result = drive_block_on(&island, &drive, async {
                timeout_at(TokioInstant::from_std(response_deadline), observer.wait_response_end()).await
            });
            observer.control_wait_finished(result.is_ok());
            observer.client("cap_control_wait_return", format!("result={result:?}"));
        }
        outcome
    }
}

/// 在驱动互斥下于岛上 `block_on`（lease/exchange 侧的自由函数形态;池内
/// 为 `H3PacketParentPool::block_on_island`）。
#[cfg(feature = "experimental-h3")]
pub fn drive_block_on<F: std::future::Future>(
    island: &tokio::runtime::Runtime,
    drive: &H3DriveLock,
    future: F,
) -> F::Output {
    let _guard = drive.lock();
    island.block_on(future)
}

/// 驱动窗口的 FIFO 票据锁：std Mutex（Windows SRWLOCK）无 FIFO 保证,
/// reliable 下行热读循环的即时重获取可反复插队、饿死等待中的上传/ACK
/// 无等待者时行为与普通互斥一致。
#[cfg(feature = "experimental-h3")]
pub struct H3DriveLock {
    state: std::sync::Mutex<H3DriveLockState>,
    window_free: std::sync::Condvar,
    active_waiter: tokio::sync::Notify,
}

#[cfg(feature = "experimental-h3")]
struct H3DriveLockState {
    held: bool,
    next_ticket: u64,
    serving: u64,
    active_waiters: usize,
}

#[cfg(feature = "experimental-h3")]
impl Default for H3DriveLock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "experimental-h3")]
impl H3DriveLock {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(H3DriveLockState {
                held: false,
                next_ticket: 0,
                serving: 0,
                active_waiters: 0,
            }),
            window_free: std::sync::Condvar::new(),
            active_waiter: tokio::sync::Notify::const_new(),
        }
    }

    pub fn lock(&self) -> H3DriveLockGuard<'_> {
        self.lock_operation(true)
    }

    /// Passive readers retain FIFO order without waking one another in a
    /// loop when every stream is waiting for remote data.
    pub fn lock_read(&self) -> H3DriveLockGuard<'_> {
        self.lock_operation(false)
    }

    fn lock_operation(&self, active: bool) -> H3DriveLockGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        if active {
            state.active_waiters += 1;
            self.active_waiter.notify_one();
        }
        while state.held || state.serving != ticket {
            state = self
                .window_free
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.held = true;
        if active {
            state.active_waiters -= 1;
        }
        drop(state);
        H3DriveLockGuard { lock: self }
    }

    /// Wakes a passive receive window when a real upload/control operation
    /// queues behind it. The predicate prevents stale notifications from
    /// causing retries, and Notify's stored permit closes the check/wait race.
    pub async fn active_operation_waiting(&self) {
        loop {
            let notified = self.active_waiter.notified();
            if self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active_waiters
                > 0
            {
                return;
            }
            notified.await;
        }
    }
}

/// [`H3DriveLock`] 的持有凭据;脱手即按票据序唤醒后续等待者。
#[cfg(feature = "experimental-h3")]
pub struct H3DriveLockGuard<'a> {
    lock: &'a H3DriveLock,
}

#[cfg(feature = "experimental-h3")]
impl Drop for H3DriveLockGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .lock
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.held = false;
        state.serving = state.serving.wrapping_add(1);
        drop(state);
        self.lock.window_free.notify_all();
    }
}

/// H3 异步步的失败域：流级错误（写/响应/排干;错误值在分类后随 H2 先例
/// 一并脱手）与本地协议违例（排干超帽/非空 trailers）。
#[cfg(feature = "experimental-h3")]
pub enum H3StepFailure {
    Stream,
    ProtocolViolation,
}

#[cfg(feature = "experimental-h3")]
impl From<h3::error::StreamError> for H3StepFailure {
    fn from(_: h3::error::StreamError) -> Self {
        Self::Stream
    }
}

/// H3 步失败的 packet 分类（与 H2 `is_io || is_go_away` 二分同构）：QUIC
/// 连接已关闭即连接级 `ConnectionLost`;连接存活时的流级失败与本地协议
/// 违例归 `Transport`。h3 0.0.8 的 `StreamError::ConnectionError` 变体是
/// `#[non_exhaustive]` 不可构造匹配,`close_reason()` 是等价的 typed 判据。
#[cfg(feature = "experimental-h3")]
fn classify_h3_step_failure(
    connection: &quinn::Connection,
    error: &H3StepFailure,
) -> AmbiguousPacketFailure {
    match error {
        H3StepFailure::Stream if connection.close_reason().is_some() => {
            AmbiguousPacketFailure::ConnectionLost
        }
        H3StepFailure::Stream | H3StepFailure::ProtocolViolation => {
            AmbiguousPacketFailure::Transport
        }
    }
}

/// 从 H3 响应头提取 packet ACK（基数保持：Missing/Value/Multiple）。
#[cfg(feature = "experimental-h3")]
fn extract_packet_ack(headers: &http::HeaderMap) -> PacketHttpAck {
    let mut values = headers.get_all(PACKET_ACK_HEADER_NAME).iter();
    match (values.next(), values.next()) {
        (None, _) => PacketHttpAck::Missing,
        (Some(value), None) => PacketHttpAck::Value(value.as_bytes().to_vec()),
        (Some(_), Some(_)) => PacketHttpAck::Multiple,
    }
}

/// 带 deadline 与取消观测的 H3 异步步;失败分类与 H2 的
/// `AwaitFailure::into_outcome` 逐条同构（Cancelled→Terminal,超时→
/// Ambiguous(WriteOrResponseTimeout),连接级→Ambiguous(ConnectionLost),
/// 其余→Ambiguous(Transport)）。取消以谓词组合（endpoint + 请求级）在进入
/// 步前检查;步内不打断该步——H3 的步被驱动互斥序列化,步内取消由下一步
/// 的进入检查覆盖。
///
/// # Errors
///
/// Returns `PacketCommittedOutcome` if validation, state transition, or transport execution fails.
#[cfg(feature = "experimental-h3")]
pub async fn await_h3_step<F, T>(
    deadline: Instant,
    cancelled: &(dyn Fn() -> bool + Send + Sync),
    connection: &quinn::Connection,
    future: F,
) -> Result<T, PacketCommittedOutcome>
where
    F: std::future::Future<Output = Result<T, H3StepFailure>>,
{
    if cancelled() {
        return Err(PacketCommittedOutcome::Terminal(
            PacketTerminalFailure::Cancelled,
        ));
    }
    match timeout_at(TokioInstant::from_std(deadline), future).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(PacketCommittedOutcome::Ambiguous(classify_h3_step_failure(
            connection, &error,
        ))),
        Err(_) => Err(PacketCommittedOutcome::Ambiguous(
            AmbiguousPacketFailure::WriteOrResponseTimeout,
        )),
    }
}

/// H3 packet attempt driver：把每个 attempt 映射为一条
/// H3 请求流（POST + packet 层语义头）,`Fresh` attempt 映射为新 QUIC 连接。
/// 组合 [`PlannedPacketHttpDriver`]（请求规划/冻结/绑定与 H1/H2 完全同构）
/// 与 [`H3PacketParentPool`]（H3 物理 parent）;L1 状态机一行不改。
///
/// `P` 默认为持有池的所有权形态;per-operation 组合（pool 长命、driver 每
/// packet 构造）用 `&mut H3PacketParentPool`（trait 的 blanket 实现）,与
/// H1/H2 生产组合形态一致。
#[cfg(feature = "experimental-h3")]
pub struct H3PacketAttemptDriver<R, P = H3PacketParentPool> {
    inner: PlannedPacketHttpDriver<R, P>,
}

#[cfg(feature = "experimental-h3")]
impl<R, P> H3PacketAttemptDriver<R, P> {
    /// 构造 driver：请求模板 + 会话标识 + 随机源 + H3 parent 池（或其可变
    /// 借用）。
    #[must_use]
    pub fn new(
        template: crate::xhttp_packet_request::PacketRequestTemplate,
        session_id: impl Into<String>,
        random: R,
        pool: P,
    ) -> Self {
        Self {
            inner: PlannedPacketHttpDriver::new(template, session_id, random, pool),
        }
    }

    /// 借用 parent 池（计数观测/shutdown 前检查用）。
    #[must_use]
    pub const fn pool(&self) -> &P {
        self.inner.pool()
    }

    /// 可变借用 parent 池。
    #[must_use]
    pub const fn pool_mut(&mut self) -> &mut P {
        self.inner.pool_mut()
    }

    /// 解构出 parent 池（shutdown 终局序列入口）。
    #[must_use]
    pub fn into_pool(self) -> P {
        self.inner.into_pool()
    }

    /// 最近一次请求构造错误（诊断用,与内层 `PlannedPacketHttpDriver` 镜像）。
    #[must_use]
    pub const fn last_build_error(
        &self,
    ) -> Option<crate::xhttp_packet_request::PacketRequestBuildError> {
        self.inner.last_build_error()
    }
}

#[cfg(feature = "experimental-h3")]
impl<R, P> PacketHttpAttemptDriver for H3PacketAttemptDriver<R, P>
where
    R: PacketRequestRandom,
    P: PacketParentPool,
{
    fn execute(
        &mut self,
        attempt: &weneed_transport_core::PacketAttempt,
    ) -> PacketHttpAttemptOutcome {
        self.inner.execute(attempt)
    }
}

/// XMUX manager 持有的共享 H3 池：manager 的 client 与 endpoint 的池注册
/// 表各持一份 `Arc`;endpoint shutdown（或下载会话结束）把物理池取出并
/// 执行终局序列,此后 acquire 一律 preflight 失败（与 H1 registry 的
/// late-pool 防御形态同构）。
#[cfg(feature = "experimental-h3")]
pub struct H3SharedPoolInner {
    pool: std::sync::Mutex<Option<H3PacketParentPool>>,
}

#[cfg(feature = "experimental-h3")]
pub type H3SharedPool = Arc<H3SharedPoolInner>;

#[cfg(feature = "experimental-h3")]
impl H3SharedPoolInner {
    #[must_use]
    pub fn new(pool: H3PacketParentPool) -> H3SharedPool {
        Arc::new(Self {
            pool: std::sync::Mutex::new(Some(pool)),
        })
    }

    /// 取出物理池（终局序列入口）;已取走返回 `None`。
    pub fn take(&self) -> Option<H3PacketParentPool> {
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// 借用内部池槽（下行 transport 的 acquire 路径;持有期间禁止调用
    /// `take`——`take` 只在 reader close 或注册表 close 时发生,均有
    /// 所有权纪律保证）。
    pub fn lock_pool(&self) -> std::sync::MutexGuard<'_, Option<H3PacketParentPool>> {
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 立即以 QUIC 层关闭当前 parent（进程级互操作 harness 的物理 parent
    /// 丢失仿真）。
    pub fn close_abrupt_current(&self, error_code: u32, reason: &[u8]) {
        if let Some(pool) = self.lock_pool().as_ref() {
            pool.close_abrupt_current(error_code, reason);
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl H3SharedPoolInner {
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn acquire_with_cancellations(
        &self,
        requirement: PacketParent,
        request_cancellation: Option<crate::xhttp_request_cancellation::XhttpRequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> Result<H3PacketParentLease, PacketPreflightFailure> {
        let mut pool = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pool) = pool.as_mut() else {
            return Err(PacketPreflightFailure::Unavailable);
        };
        pool.acquire_with_cancellations(requirement, request_cancellation, outer_deadline)
    }
}

#[cfg(feature = "experimental-h3")]
impl PacketParentPool for H3SharedPool {
    type Lease = H3PacketParentLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        self.acquire_with_cancellations(requirement, None, None)
    }
}

/// endpoint 级的 H3 池注册表（与 `VlessH1ParentPoolRegistry` 同构）：上传
/// 池由 XMUX factory 注册,下载池由会话注册;shutdown 有界并发执行终局序列并
/// 聚合观测/关闭/残留计数。
#[cfg(feature = "experimental-h3")]
pub struct H3PoolRegistry {
    state: std::sync::Mutex<H3PoolRegistryState>,
}

#[cfg(feature = "experimental-h3")]
struct H3PoolRegistryState {
    closed: bool,
    observed: usize,
    pools: Vec<H3SharedPool>,
}

#[cfg(feature = "experimental-h3")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H3PoolRegistryCloseReport {
    pub observed: usize,
    pub closed: usize,
    pub failed: usize,
}

#[cfg(feature = "experimental-h3")]
const MAX_POOL_CLOSE_WORKERS: usize = 32;

/// Independent islands may block on their own QUIC timers concurrently. Each
/// item retains an outcome until every scoped worker has joined; a worker
/// failure cannot turn unvisited pools into successful closes.
#[cfg(feature = "experimental-h3")]
fn close_pool_group<T: Sync>(
    pools: &[T],
    worker_limit: usize,
    close: impl Fn(&T) -> bool + Sync,
) -> (usize, usize) {
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    const CLOSED: u8 = 2;
    const FAILED: u8 = 3;
    let workers = pools.len().min(worker_limit).min(MAX_POOL_CLOSE_WORKERS);
    let outcomes: Vec<_> = (0..pools.len()).map(|_| AtomicU8::new(0)).collect();
    let next = AtomicUsize::new(workers);
    let close_one = |index: usize| {
        let (Some(outcome), Some(pool)) = (outcomes.get(index), pools.get(index)) else {
            return;
        };
        outcome.store(1, Ordering::Release);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| close(pool)));
        outcome.store(
            if matches!(result, Ok(true)) {
                CLOSED
            } else {
                FAILED
            },
            Ordering::Release,
        );
    };
    std::thread::scope(|scope| {
        let mut tasks = Vec::with_capacity(workers);
        for (initial, outcome) in outcomes.iter().enumerate().take(workers) {
            let close_one = &close_one;
            let next = &next;
            match std::thread::Builder::new()
                .name(format!("h3-pool-close-{initial}"))
                .spawn_scoped(scope, move || {
                    close_one(initial);
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= pools.len() {
                            break;
                        }
                        close_one(index);
                    }
                }) {
                Ok(task) => tasks.push((initial, task)),
                Err(_) => outcome.store(FAILED, Ordering::Release),
            }
        }
        for (initial, task) in tasks {
            if task.join().is_err()
                && let Some(outcome) = outcomes.get(initial)
            {
                outcome.store(FAILED, Ordering::Release);
            }
        }
    });
    for (pool, outcome) in pools.iter().zip(outcomes.iter()) {
        if outcome.load(Ordering::Acquire) != CLOSED {
            // Recover any still-owned slot after spawn/panic failure. A slot
            // already taken by shutdown is a no-op; the failure stays sticky.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| close(pool)));
            outcome.store(FAILED, Ordering::Release);
        }
    }
    let closed = outcomes
        .iter()
        .filter(|outcome| outcome.load(Ordering::Acquire) == CLOSED)
        .count();
    (closed, pools.len() - closed)
}

#[cfg(feature = "experimental-h3")]
impl Default for H3PoolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "experimental-h3")]
impl H3PoolRegistry {
    #[cfg(any(test, feature = "test-support"))]
    pub fn counts_for_test(&self) -> Vec<Arc<LiveCounts>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .pools
            .iter()
            .filter_map(|shared| {
                shared
                    .lock_pool()
                    .as_ref()
                    .map(|pool| Arc::clone(pool.counts()))
            })
            .collect()
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(H3PoolRegistryState {
                closed: false,
                observed: 0,
                pools: Vec::new(),
            }),
        }
    }

    pub fn register(&self, pool: &H3SharedPool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            // endpoint admission 正常会挡住此竞态;注册表边界保持防御,迟来
            // 的池在 XMUX manager 持有前即终局（与 H1 先例同构）。
            drop(state);
            if let Some(pool) = pool.take() {
                let _ = pool.shutdown();
            }
            return;
        }
        state.observed = state.observed.saturating_add(1);
        state.pools.push(Arc::clone(pool));
    }

    pub fn close(&self) -> H3PoolRegistryCloseReport {
        self.close_with_deadline(Instant::now() + NORMAL_SHUTDOWN_BUDGET)
    }

    pub fn close_with_deadline(
        &self,
        normal_deadline: Instant,
    ) -> H3PoolRegistryCloseReport {
        let (observed, pools) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            (state.observed, std::mem::take(&mut state.pools))
        };
        let (closed, failed) = close_pool_group(&pools, MAX_POOL_CLOSE_WORKERS, |shared| {
            shared
                .take()
                .is_none_or(|pool| pool.shutdown_with_deadline(normal_deadline).is_ok())
        });
        H3PoolRegistryCloseReport {
            observed,
            closed,
            failed,
        }
    }

    /// 立即以 QUIC 层关闭全部注册池的当前 parent（进程级互操作 harness
    /// 的物理 parent 丢失仿真）。
    pub fn close_abrupt_all(&self, error_code: u32, reason: &[u8]) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for pool in &state.pools {
            pool.close_abrupt_current(error_code, reason);
        }
    }
}

#[cfg(all(test, feature = "experimental-h3"))]
#[path = "unit_tests/inline/xhttp_h3_client_tests.rs"]
mod tests;

#[cfg(all(test, feature = "experimental-h3"))]
#[path = "unit_tests/inline/xhttp_h3_client_pool_tests.rs"]
mod pool_tests;

#[cfg(all(test, not(feature = "experimental-h3")))]
#[path = "unit_tests/inline/xhttp_h3_client_off_state_tests.rs"]
mod off_state_tests;
