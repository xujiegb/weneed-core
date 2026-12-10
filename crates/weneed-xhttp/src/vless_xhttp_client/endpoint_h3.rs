// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AddressPlan, Arc, CancellationToken, Condvar, DomainStrategyPlan, Duration,
    EstablishedVlessXhttpClientSession, H2RequestCancellation, H2XmuxManager,
    H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession, Instant, IpAddr,
    Mutex, OutboundHandlerPlan, OutboundProtocolPlan, PacketDelivery, PacketPayloadCommit,
    PacketRequestTemplate, PacketUpSelection, PacketVlessReader, PacketVlessSession,
    PacketVlessTransport, RealityPlan, RoutingDestination, SendThroughAddressPlan, SocketAddr,
    StreamNetwork, StreamSecurityPlan, SystemPacketRequestRandom,
    UploadReadyVlessXhttpClientSession, VlessEstablishmentContext, VlessOutboundRuntime,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientSessionError,
    VlessXhttpPacketAckCapability, VlessXhttpSessionControl, VlessXhttpSessionLease,
    VlessXhttpSessionRegistry, VlessXhttpTransport, XhttpMode, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate, XmuxPlan, fmt, io, resolve_fetch_headers,
};
#[cfg(feature = "experimental-h3")]
use super::{
    H3ClientEndpointPlan, H3PacketParentPool, H3PoolRegistry, H3ReliableDownlinkReader,
    H3SharedPool, H3SharedPoolInner,
};
use super::endpoint_h1_establishment::materialize_stream_template;
use super::plan_h1_headers::{effective_packet_payload_bytes, unsupported};
use super::session_control::{PacketVlessOperation, drive_packet_payload};

// ===================================================================
//
// 组合形态与 H1/H2 endpoint 同构：XMUX manager 按拓扑创建共享 H3 池（每池
// 一个 current_thread 岛,至多一条在役 QUIC 连接）;每个逻辑会话的上行
// （packet-up）经 `H2XmuxPacketUpSession<H3SharedPool>` 记账,下行（reliable
// downlink）取一条专属 H3 连接（专属岛——上传与下行从不共享连接,因为每
// 岛同一时刻只有一个 `block_on` 驱动者;Go 的 H3 XMUX automatic 拓扑
// `maxConnections = 2` 正是上行/下行分流的常态）。L1 状态机一行不改。
// ===================================================================

/// H3 客户端 endpoint 策略：客户端 UDP 绑定地址与 reliable 下行头超时。
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH3ClientEndpointPolicy {
    pub(super) bind: SocketAddr,
    pub(super) header_timeout: Duration,
}

#[cfg(feature = "experimental-h3")]
impl VlessXhttpH3ClientEndpointPolicy {
    /// 构造策略。
    ///
    /// # Errors
    ///
    /// `header_timeout` 为零时返回 `ZeroDuration`。
    pub fn new(
        bind: SocketAddr,
        header_timeout: Duration,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        if header_timeout.is_zero() {
            return Err(VlessXhttpClientEndpointBuildError::ZeroDuration {
                field: "header_timeout",
            });
        }
        Ok(Self {
            bind,
            header_timeout,
        })
    }

    /// 客户端 UDP 绑定地址。
    #[must_use]
    pub const fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// reliable 下行头超时。
    #[must_use]
    pub const fn header_timeout(&self) -> Duration {
        self.header_timeout
    }
}

/// 无副作用的 H3 VLESS/XHTTP 客户端 endpoint 计划。
#[cfg(feature = "experimental-h3")]
#[derive(Clone)]
pub struct VlessXhttpH3ClientEndpointPlan {
    pub(super) tag: Box<str>,
    pub(super) server_address: AddressPlan,
    pub(super) server_port: u16,
    pub(super) source: Option<IpAddr>,
    pub(super) authority: Box<str>,
    pub(super) server_name: Box<str>,
    pub(super) vless: VlessOutboundRuntime,
    pub(super) upload: Arc<PacketRequestTemplate>,
    pub(super) download: XhttpStreamRequestTemplate,
    pub(super) max_payload_bytes: usize,
    pub(super) xmux: XmuxPlan,
    pub(super) policy: VlessXhttpH3ClientEndpointPolicy,
}

#[cfg(feature = "experimental-h3")]
impl fmt::Debug for VlessXhttpH3ClientEndpointPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpH3ClientEndpointPlan")
            .field("tag", &self.tag)
            .field("server_address", &"[redacted]")
            .field("source", &self.source.map(|_| "[configured]"))
            .field("authority", &"[redacted]")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "experimental-h3")]
impl VlessXhttpH3ClientEndpointPlan {
    /// 编译一个确切的 VLESS/XHTTP-H3 endpoint（security=tls + h3 ALPN 能力
    /// + packet-up 模式）;不创建 DNS、线程、socket 或 QUIC 连接。
    ///
    /// # Errors
    ///
    /// 拒绝非 VLESS/非 XHTTP/非 packet-up/非 h3 能力的配置、无效 VLESS 运
    /// 行时或请求计划。
    pub fn from_outbound(
        outbound: &OutboundHandlerPlan,
        policy: VlessXhttpH3ClientEndpointPolicy,
    ) -> Result<Self, VlessXhttpClientEndpointBuildError> {
        if outbound.target_strategy() != DomainStrategyPlan::AsIs {
            return Err(unsupported("targetStrategy"));
        }
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("mux"));
        }
        let source = match outbound.send_through() {
            None => None,
            Some(send_through) if send_through.prefix().is_some() => {
                return Err(unsupported("sendThrough.prefix"));
            }
            Some(send_through) => match send_through.address() {
                SendThroughAddressPlan::Ip(address) => Some(*address),
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => {
                    return Err(unsupported("sendThrough"));
                }
            },
        };

        let OutboundProtocolPlan::Vless(vless_plan) = outbound.protocol() else {
            return Err(VlessXhttpClientEndpointBuildError::WrongProtocol);
        };
        let stream = outbound
            .stream()
            .ok_or(VlessXhttpClientEndpointBuildError::MissingStream)?;
        if stream.address().is_some() {
            return Err(unsupported("streamSettings.address"));
        }
        if stream.port().is_some() {
            return Err(unsupported("streamSettings.port"));
        }
        if stream.network() != StreamNetwork::Xhttp {
            return Err(unsupported("streamSettings.network"));
        }
        let xhttp = stream
            .xhttp()
            .ok_or_else(|| unsupported("streamSettings.xhttpSettings"))?
            .clone();
        if xhttp.mode() != XhttpMode::PacketUp {
            return Err(unsupported("streamSettings.xhttpSettings.mode for H3"));
        }
        let tls = match stream.security() {
            StreamSecurityPlan::Tls(plan) => plan.clone(),
            StreamSecurityPlan::None => {
                return Err(unsupported("streamSettings.security for H3 (tls required)"));
            }
            StreamSecurityPlan::Reality(RealityPlan::Server(_)) => {
                return Err(VlessXhttpClientEndpointBuildError::RealityServerRole);
            }
            StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
                return Err(unsupported("streamSettings.security reality for H3"));
            }
        };
        if !tls.has_h3_capability() {
            return Err(unsupported("tlsSettings.alpn without the h3 capability"));
        }
        let skeleton = tls
            .into_h3_outbound()
            .map_err(|_| unsupported("tlsSettings for H3"))?;
        let vless = VlessOutboundRuntime::from_plan(vless_plan)?;
        let h3_plan = H3ClientEndpointPlan::from_h3_outbound(&skeleton, &xhttp, vless_plan)?;
        let headers = resolve_fetch_headers(&xhttp)?;
        let endpoint = h3_plan.endpoint().clone();
        let upload = Arc::new(PacketRequestTemplate::from_xhttp(
            &xhttp,
            PacketUpSelection::Explicit,
            endpoint.clone(),
            headers.clone(),
        )?);
        let download = XhttpStreamRequestTemplate::from_xhttp(
            &xhttp,
            XhttpStreamRequestKind::PacketDown,
            endpoint,
            headers,
        )?;
        let max_payload_bytes = effective_packet_payload_bytes(&xhttp)?;

        Ok(Self {
            tag: outbound.tag().to_owned().into_boxed_str(),
            server_address: vless_plan.address().clone(),
            server_port: vless_plan.port(),
            source,
            authority: h3_plan.authority().into(),
            server_name: h3_plan.server_name().into(),
            vless,
            upload,
            download,
            max_payload_bytes,
            xmux: xhttp.xmux().clone(),
            policy,
        })
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn server_address(&self) -> &AddressPlan {
        &self.server_address
    }

    #[must_use]
    pub const fn server_port(&self) -> u16 {
        self.server_port
    }

    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// QUIC TLS 名称验证使用的服务器名。
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    #[must_use]
    pub const fn policy(&self) -> VlessXhttpH3ClientEndpointPolicy {
        self.policy
    }

    /// 以调用方解析的物理地址与预验证信任材料建立惰性 endpoint。连接、
    /// 线程与 UDP socket 都在第一个逻辑会话准入前不创建。
    ///
    /// # Errors
    ///
    /// 物理端口/字面地址与配置不符、H3 TLS 配置无效或 XMUX 拓扑采样失败
    /// 时返回 typed 错误。
    pub fn spawn(
        self,
        physical_address: SocketAddr,
        roots: rustls::RootCertStore,
    ) -> Result<VlessXhttpH3ClientEndpoint, VlessXhttpClientEndpointBuildError> {
        if physical_address.port() != self.server_port {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch);
        }
        if let AddressPlan::Ip(configured) = &self.server_address
            && configured != &physical_address.ip()
        {
            return Err(VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch);
        }
        let client_config = weneed_h3_transport::tls::client_config(roots).map_err(|_| {
            VlessXhttpClientEndpointBuildError::UnsupportedFeature {
                feature: "H3 TLS configuration",
            }
        })?;
        let cancellation = CancellationToken::new();
        let parent_pools = Arc::new(H3PoolRegistry::new());
        let factory = H3PoolFactory {
            server: physical_address,
            server_name: self.server_name.clone(),
            client_config,
            bind: self.policy.bind(),
            cancellation: cancellation.clone(),
            registry: Arc::clone(&parent_pools),
        };
        let manager =
            H2XmuxManager::new(&self.xmux, SystemPacketRequestRandom::new(), move || {
                factory.create()
            })?;
        Ok(VlessXhttpH3ClientEndpoint {
            policy: self.policy,
            vless: self.vless,
            upload: self.upload,
            download: self.download,
            max_payload_bytes: self.max_payload_bytes,
            manager,
            parent_pools,
            sessions: Arc::new(VlessXhttpSessionRegistry::default()),
            cancellation,
            lifecycle: H3EndpointLifecycleCell::new(),
        })
    }
}

/// H3 池工厂：上传池（XMUX manager 按需创建）与下行池（每会话专属）共
/// 用;每个池在注册表登记,endpoint shutdown 逐一执行终局序列。
#[cfg(feature = "experimental-h3")]
#[derive(Clone)]
pub(super) struct H3PoolFactory {
    pub(super) server: SocketAddr,
    pub(super) server_name: Box<str>,
    pub(super) client_config: weneed_h3_transport::quinn::ClientConfig,
    pub(super) bind: SocketAddr,
    pub(super) cancellation: CancellationToken,
    pub(super) registry: Arc<H3PoolRegistry>,
}

#[cfg(feature = "experimental-h3")]
impl H3PoolFactory {
    pub(super) fn create(&self) -> H3SharedPool {
        let pool = H3SharedPoolInner::new(H3PacketParentPool::new(
            self.server,
            self.server_name.clone(),
            self.client_config.clone(),
            self.bind,
            self.cancellation.clone(),
        ));
        self.registry.register(&pool);
        pool
    }
}

/// H3 VLESS/XHTTP 客户端 endpoint 的终局报告。
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH3ClientEndpointReport {
    pub(super) sessions_aborted: usize,
    pub(super) parent_pools_observed: usize,
    pub(super) parent_pools_closed: usize,
    pub(super) parent_pools_failed: usize,
    pub(super) packet_ack_capability: VlessXhttpPacketAckCapability,
}

#[cfg(feature = "experimental-h3")]
impl VlessXhttpH3ClientEndpointReport {
    #[must_use]
    pub const fn sessions_aborted(&self) -> usize {
        self.sessions_aborted
    }

    #[must_use]
    pub const fn parent_pools_observed(&self) -> usize {
        self.parent_pools_observed
    }

    #[must_use]
    pub const fn parent_pools_closed(&self) -> usize {
        self.parent_pools_closed
    }

    #[must_use]
    pub const fn parent_pools_failed(&self) -> usize {
        self.parent_pools_failed
    }

    #[must_use]
    pub const fn packet_ack_capability(&self) -> VlessXhttpPacketAckCapability {
        self.packet_ack_capability
    }
}

/// H3 VLESS/XHTTP 客户端 endpoint。
#[cfg(feature = "experimental-h3")]
pub struct VlessXhttpH3ClientEndpoint {
    pub(super) policy: VlessXhttpH3ClientEndpointPolicy,
    pub(super) vless: VlessOutboundRuntime,
    pub(super) upload: Arc<PacketRequestTemplate>,
    pub(super) download: XhttpStreamRequestTemplate,
    pub(super) max_payload_bytes: usize,
    pub manager: H2XmuxManager<H3SharedPool>,
    pub parent_pools: Arc<H3PoolRegistry>,
    pub(super) sessions: Arc<VlessXhttpSessionRegistry>,
    pub(super) cancellation: CancellationToken,
    pub(super) lifecycle: H3EndpointLifecycleCell,
}

#[cfg(feature = "experimental-h3")]
pub(super) enum H3EndpointLifecycle {
    Running,
    ShuttingDown,
    Stopped(Arc<VlessXhttpH3ClientEndpointReport>),
}

#[cfg(feature = "experimental-h3")]
pub(super) struct H3EndpointLifecycleCell {
    pub(super) state: Mutex<H3EndpointLifecycle>,
    pub(super) changed: Condvar,
}

#[cfg(feature = "experimental-h3")]
impl H3EndpointLifecycleCell {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(H3EndpointLifecycle::Running),
            changed: Condvar::new(),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(
            &*self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            H3EndpointLifecycle::Running
        )
    }
}

#[cfg(feature = "experimental-h3")]
impl VlessXhttpH3ClientEndpoint {
    #[must_use]
    pub const fn policy(&self) -> VlessXhttpH3ClientEndpointPolicy {
        self.policy
    }

    /// 立即以 QUIC 层关闭全部物化池的当前 parent（进程级互操作 harness
    pub fn close_connections_abrupt(&self, error_code: u32, reason: &[u8]) {
        self.parent_pools.close_abrupt_all(error_code, reason);
    }

    pub(super) fn register_session(
        &self,
        control: Arc<VlessXhttpSessionControl>,
    ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError> {
        let lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(&*lifecycle, H3EndpointLifecycle::Running) {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        let lease = self.sessions.register(control)?;
        drop(lifecycle);
        Ok(lease)
    }

    /// 建立一条 VLESS over H3 packet-up/reliable-downlink 会话。已提交请求
    /// 不在此重放;packet 重试资格由 packet 状态机持有。
    ///
    /// # Errors
    ///
    /// 返回稳定的目标脱敏取消、deadline、传输、VLESS 或内部状态类别。
    pub fn establish(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<EstablishedVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.begin(destination, deadline, request_cancellation)?
            .wait_response()
    }

    /// Commits one request and returns independent upload and gated download.
    ///
    /// # Errors
    ///
    /// Returns a terminal setup error; physical retries belong to packet-up.
    pub fn begin(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.check_establishment_context(deadline, request_cancellation)?;
        let mut random = SystemPacketRequestRandom::new();
        let session = {
            // 与 H1 先例一致：只把无副作用的 XMUX/pool 准入放进生命周期
            // 转换;准入后的网络工作可被 shutdown 取消而不漏掉迟来的池。
            let lifecycle = self
                .lifecycle
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(&*lifecycle, H3EndpointLifecycle::Running)
                || self.cancellation.is_cancelled()
                || request_cancellation.is_cancelled()
            {
                return Err(VlessXhttpClientSessionError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(VlessXhttpClientSessionError::DeadlineExceeded);
            }
            let session = self
                .manager
                .admit(Arc::clone(&self.upload), &mut random)
                .map_err(|_| self.contextual_internal_error(deadline, request_cancellation))?;
            drop(lifecycle);
            Arc::new(session)
        };
        let download_request =
            materialize_stream_template(&self.download, session.session_id(), &mut random)
                .map_err(|_| self.contextual_internal_error(deadline, request_cancellation))?;
        let local_cancellation = CancellationToken::new();
        let reader = H3ReliableDownlinkReader::open_for_xmux_session_with_context(
            &session,
            download_request,
            self.cancellation.clone(),
            request_cancellation.clone(),
            local_cancellation.clone(),
            self.policy.header_timeout(),
            deadline,
        )
        .map_err(|error| self.contextual_transport_error(&error, deadline, request_cancellation))?;
        let session: Arc<dyn PacketVlessSession> = Arc::new(H3PacketVlessSession { session });
        let transport = VlessXhttpTransport::Packet(Box::new(PacketVlessTransport {
            reader: Some(Box::new(reader)),
            session,
            cancellation: local_cancellation,
            request_cancellation: request_cancellation.clone(),
            max_payload_bytes: self.max_payload_bytes,
            establishment_deadline: deadline,
            transferred: false,
        }));
        VlessEstablishmentContext {
            #[cfg(feature = "experimental-h1-async-client")]
            source_observer: None,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            h2_ack_qualification: None,
            vless: &self.vless,
            destination,
            deadline,
            endpoint_cancellation: &self.cancellation,
            request_cancellation,
        }
        .begin(
            transport,
            || self.check_establishment_context(deadline, request_cancellation),
            |control| self.register_session(control),
        )
    }

    pub(super) fn check_establishment_context(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<(), VlessXhttpClientSessionError> {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || !self.lifecycle.is_running()
        {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(VlessXhttpClientSessionError::DeadlineExceeded);
        }
        Ok(())
    }

    pub(super) fn contextual_internal_error(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled() || request_cancellation.is_cancelled() {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Internal
        }
    }

    pub(super) fn contextual_transport_error(
        &self,
        error: &io::Error,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || error.kind() == io::ErrorKind::Interrupted
        {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline || error.kind() == io::ErrorKind::TimedOut {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Transport
        }
    }

    /// 取消逻辑会话、关闭全部物化 H3 池,并向所有并发调用方发布同一份
    /// 不可变终局报告。
    #[must_use]
    pub fn shutdown(&self) -> Arc<VlessXhttpH3ClientEndpointReport> {
        self.shutdown_with_deadline(
            Instant::now() + weneed_h3_transport::endpoint::NORMAL_SHUTDOWN_BUDGET,
        )
    }

    /// Cancels sessions and closes all pools under one caller-owned absolute
    /// normal deadline. Later callers observe the first immutable report.
    #[must_use]
    pub fn shutdown_with_deadline(
        &self,
        normal_deadline: Instant,
    ) -> Arc<VlessXhttpH3ClientEndpointReport> {
        {
            let mut lifecycle = self
                .lifecycle
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                match &*lifecycle {
                    H3EndpointLifecycle::Running => {
                        *lifecycle = H3EndpointLifecycle::ShuttingDown;
                        break;
                    }
                    H3EndpointLifecycle::ShuttingDown => {
                        lifecycle = self
                            .lifecycle
                            .changed
                            .wait(lifecycle)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    H3EndpointLifecycle::Stopped(report) => return Arc::clone(report),
                }
            }
        }

        let sessions = self.sessions.collect_live();
        for session in &sessions {
            session.abort();
        }
        let packet_ack_capability = self.manager.peer_capability().into();
        self.cancellation.cancel();
        let close = self.parent_pools.close_with_deadline(normal_deadline);
        let report = Arc::new(VlessXhttpH3ClientEndpointReport {
            sessions_aborted: sessions.len(),
            parent_pools_observed: close.observed,
            parent_pools_closed: close.closed,
            parent_pools_failed: close.failed,
            packet_ack_capability,
        });
        let mut lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = H3EndpointLifecycle::Stopped(Arc::clone(&report));
        self.lifecycle.changed.notify_all();
        report
    }
}

#[cfg(feature = "experimental-h3")]
impl Drop for VlessXhttpH3ClientEndpoint {
    fn drop(&mut self) {
        if tokio::runtime::Handle::try_current().is_ok() {
            // 析构可能落在异步执行线程上（panic unwind 或跨任务移交）：池
            // 终局含受控 `block_on`,禁止在运行时线程内执行;移交一次性
            // 线程并合流（H3 岛独立于任何外部运行时,无等待回路）。
            let _ = std::thread::scope(|scope| scope.spawn(|| self.shutdown()).join());
        } else {
            let _ = self.shutdown();
        }
    }
}

/// H3 逻辑会话的 packet 上传面（与 `H1PacketVlessSession` 同构）。
#[cfg(feature = "experimental-h3")]
pub(super) struct H3PacketVlessSession {
    pub(super) session: Arc<H2XmuxPacketUpSession<H3SharedPool>>,
}

#[cfg(feature = "experimental-h3")]
impl PacketVlessSession for H3PacketVlessSession {
    fn is_open(&self) -> bool {
        self.session.status().phase() == crate::xhttp_packet_session::PacketUpSessionPhase::Open
    }

    fn write_payload(
        &self,
        input: &[u8],
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit> {
        drive_packet_payload(
            self.session.as_ref(),
            None,
            input,
            request_cancellation,
            outer_deadline,
        )
    }

    fn close(&self) {
        self.session.close();
    }
}

#[cfg(feature = "experimental-h3")]
impl PacketVlessOperation for H2XmuxPacketUpOperation<H3SharedPool> {
    fn drive(
        self,
        random: &mut SystemPacketRequestRandom,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        self.drive_planned_with_cancellations(random, request_cancellation, outer_deadline)
    }
}

#[cfg(feature = "experimental-h3")]
impl PacketVlessReader for H3ReliableDownlinkReader {
    fn finish_establishment(&self) {
        H3ReliableDownlinkReader::finish_establishment(self);
    }

    fn close(&mut self) -> io::Result<()> {
        H3ReliableDownlinkReader::close(self)
    }
}

