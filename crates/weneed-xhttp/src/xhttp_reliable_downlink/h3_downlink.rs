// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACCEPT_ENCODING, Arc, CANCELLATION_POLL_INTERVAL, CancellationToken, DownlinkOpenError,
    Duration, H2XmuxPacketUpSession, HeaderValue, Instant, Mutex, PacketParent,
    RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, Read, Request, XhttpRequestCancellation, io,
    map_preflight, open_error,
};
#[cfg(any(test, feature = "test-support"))]
use super::{H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget};
use super::core_reader::ReliableDownlinkReader;
use super::transports::{
    ControlRequest, DownlinkHttpResponse, DownlinkHttpTransport, DownlinkLifetimeOwner,
    PendingDownlinkResponse, SystemDownlinkClock,
};
#[cfg(feature = "experimental-h3")]
use super::transports::ControlResponseCompletion;

/// reliable 下行读步进预算：每次 `block_on` 等待 DATA 的有界窗口;窗口
/// 之间释放驱动互斥并复查取消,使 ACK-only/Close 控制请求能与长生命周期
/// 下行读在同一下载岛上交错。
#[cfg(feature = "experimental-h3")]
pub(super) const H3_DOWNLINK_READ_STEP: Duration = Duration::from_secs(1);

/// A bounded snapshot of finite H3 reliable-downlink control operations.
/// HTTP completion and exact ACK acceptance are independent facts. Only the
/// latest ACK, failed ACK, and Close reports are retained; counters retain
/// earlier outcomes.
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct H3ControlResponseDiagnostics {
    /// Highest exact ACK accepted by the current client's ACK controller.
    pub confirmed_ack_offset: Option<u64>,
    /// Exact echo header that justified confirmation; legacy HTTP success
    /// cannot populate either this source or the confirmed offset.
    pub confirmed_ack_source: Option<&'static str>,
    /// ACK-only responses whose body and FIN were completely consumed.
    pub ack_responses_completed: u64,
    /// ACK-only operations that failed before full HTTP completion.
    pub ack_responses_failed: u64,
    /// Latest ACK-only HTTP result, including failures before HEADERS.
    pub last_ack: Option<H3ControlResponseReport>,
    /// Latest failed ACK-only operation, retained across later successes.
    pub last_ack_failure: Option<H3ControlResponseReport>,
    /// Close notification HTTP result; None means no notification was observed.
    pub close: Option<H3ControlResponseReport>,
}

/// HTTP completion evidence for one finite H3 control operation.
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H3ControlResponseReport {
    /// ACK offset carried by the control request (zero for an empty Close).
    pub requested_offset: u64,
    /// Received status, or None if the operation failed before HEADERS.
    pub http_status: Option<u16>,
    /// Success requires body EOF and trailers/FIN consumption.
    pub completion: Result<(), io::ErrorKind>,
    /// Original drain error, or the classified pre-HEADERS failure. The latest
    /// error is bounded to 1024 UTF-8 bytes. No headers are copied into the report.
    pub error_detail: Option<String>,
}

/// Blocking reliable XHTTP stream-down reader over a dedicated H3 parent
/// pool。
///
/// 每个逻辑会话的下行取一条专属 H3 连接（专属岛）——上传与下行从不共享
/// 一条 QUIC 连接,因为每个 `current_thread` 岛同一时刻只有一个
/// `block_on` 驱动者;server 侧按 session 元数据关联,与连接拓扑无关
/// （Go 的 H3 XMUX automatic 拓扑 `maxConnections = 2` 正是上行/下行分流
/// 的常态）。resume/控制请求经同一池的 `Fresh`/`Existing` 语义复用或
/// 重建该连接。
#[cfg(feature = "experimental-h3")]
pub struct H3ReliableDownlinkReader {
    pub(super) inner: Option<ReliableDownlinkReader>,
    pub(super) pool: Option<crate::xhttp_h3_client::H3SharedPool>,
    pub(super) _xmux_lifetime: Option<Box<dyn DownlinkLifetimeOwner>>,
    pub(super) context: Option<H3DownlinkReadContext>,
    pub(super) control_diagnostics: Arc<Mutex<H3ControlResponseDiagnostics>>,
}

#[cfg(feature = "experimental-h3")]
#[derive(Clone)]
pub(super) struct H3DownlinkReadContext {
    pub(super) deadline: Arc<Mutex<Option<Instant>>>,
    pub(super) tokens: [CancellationToken; 3],
}

#[cfg(feature = "experimental-h3")]
impl H3DownlinkReadContext {
    pub(super) fn deadline(&self) -> Option<Instant> {
        *self
            .deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if self
            .deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.tokens[2].cancel();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "H3 VLESS response deadline expired",
            ));
        }
        if self.tokens.iter().any(CancellationToken::is_cancelled) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "H3 VLESS response was cancelled",
            ));
        }
        Ok(())
    }

    pub(super) async fn cancelled(&self) {
        tokio::select! {
            () = self.tokens[0].cancelled() => {},
            () = self.tokens[1].cancelled() => {},
            () = self.tokens[2].cancelled() => {},
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl H3ReliableDownlinkReader {
    /// 在会话自身的 XMUX parent 池上打开 reliable 下行（与 H1 的
    /// `open_for_xmux_session_with_context` 同构）：下行与上传共享一条
    /// QUIC 连接。请求记账/延续由 `begin_reliable_admission_request` 持有,
    /// 与上传侧的 XMUX 预算语义一致。
    ///
    /// # Errors
    ///
    /// XMUX 准入、非 GET/非绝对请求、pool admission、已提交传输、响应状
    /// 态、取消或 reliable 协议失败时返回错误。
    pub fn open_for_xmux_session_with_context(
        session: &H2XmuxPacketUpSession<crate::xhttp_h3_client::H3SharedPool>,
        request: Request<()>,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> io::Result<Self> {
        let (xmux_request, xmux_continuation) = session
            .begin_reliable_admission_request()
            .map_err(|error| {
                io::Error::other(format!("XMUX downlink admission failed: {error}"))
            })?;
        let context = H3DownlinkReadContext {
            deadline: Arc::new(Mutex::new(Some(establishment_deadline))),
            tokens: [
                endpoint_cancellation.clone(),
                request_cancellation.clone(),
                local_cancellation.clone(),
            ],
        };
        let cancellation = XhttpRequestCancellation::from_tokens([
            endpoint_cancellation.clone(),
            request_cancellation.clone(),
            local_cancellation,
        ]);
        let close_cancellation =
            XhttpRequestCancellation::from_tokens([endpoint_cancellation, request_cancellation]);
        let control_diagnostics = Arc::new(Mutex::new(H3ControlResponseDiagnostics::default()));
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(XmuxH3DownlinkTransport {
            pool: xmux_request.pool_handle(),
            cancellation: cancellation.clone(),
            close_cancellation,
            header_timeout,
            context: context.clone(),
            control_diagnostics: Arc::clone(&control_diagnostics),
        });
        let inner = ReliableDownlinkReader::open_with_ack_limiter(
            transport,
            request,
            cancellation,
            Arc::new(SystemDownlinkClock::new()),
            session.ack_slow_probe_limiter(),
            &session.ack_worker_budget(),
        )?;
        Ok(Self {
            inner: Some(inner),
            pool: None,
            _xmux_lifetime: Some(Box::new((xmux_request, xmux_continuation))),
            context: Some(context),
            control_diagnostics,
        })
    }

    /// 在专属 H3 池（已注册的共享池形态）上打开一条 reliable 下行 GET。
    ///
    /// `request` 必须已包含会话放置、路径、查询、padding 与普通 fetch 头;
    /// `Accept-Encoding: identity` 在缺失时注入。
    /// `cancellation` 为 endpoint/request/local 组合;Close 控制请求使用不
    /// 含 local 的组合,使本地 teardown 仍能送达 Close。
    ///
    /// # Errors
    ///
    /// 非 GET/非绝对请求、pool admission、已提交传输、响应状态、取消或
    /// reliable 协议失败时返回错误。
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_with_pool(
        pool: crate::xhttp_h3_client::H3SharedPool,
        request: Request<()>,
        cancellation: XhttpRequestCancellation,
        close_cancellation: XhttpRequestCancellation,
        header_timeout: Duration,
        slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>,
        worker_budget: &Arc<H2XmuxAckWorkerBudget>,
    ) -> io::Result<Self> {
        let control_diagnostics = Arc::new(Mutex::new(H3ControlResponseDiagnostics::default()));
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(H3DownlinkTransport {
            pool: Arc::clone(&pool),
            cancellation: cancellation.clone(),
            close_cancellation,
            header_timeout,
            control_diagnostics: Arc::clone(&control_diagnostics),
        });
        let inner = ReliableDownlinkReader::open_with_ack_limiter(
            transport,
            request,
            cancellation,
            Arc::new(SystemDownlinkClock::new()),
            slow_limiter,
            worker_budget,
        )?;
        Ok(Self {
            inner: Some(inner),
            pool: Some(pool),
            _xmux_lifetime: None,
            context: None,
            control_diagnostics,
        })
    }

    /// Reads finite HTTP control results without changing ACK/retry state.
    /// The snapshot remains available after local close. A successful local
    /// close does not imply that its best-effort HTTP notification completed.
    #[must_use]
    pub fn control_response_diagnostics(&self) -> H3ControlResponseDiagnostics {
        self.control_diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Clears the absolute budget only after the VLESS response is validated.
    pub fn finish_establishment(&self) {
        if let Some(context) = &self.context {
            *context
                .deadline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }

    /// 关闭 reader 并对专属池执行终局序列（先状态机 Close,再池终局,
    /// 保证流守卫先于池五零断言释放）。
    /// The best-effort HTTP notification result is retained separately in
    /// [`Self::control_response_diagnostics`].
    ///
    /// # Errors
    ///
    /// reliable 状态机关闭失败时返回其错误;池终局失败只影响生命周期
    /// 遥测,不改变返回值（与 H1 reader 的关闭语义一致）。
    pub fn close(&mut self) -> io::Result<()> {
        let result = match self.inner.take() {
            Some(mut inner) => {
                let result = inner.close();
                drop(inner);
                result
            }
            None => Ok(()),
        };
        self.shutdown_pool();
        result
    }

    pub(super) fn shutdown_pool(&mut self) {
        if let Some(shared) = &self.pool
            && let Some(pool) = shared.take()
        {
            let _ = pool.shutdown();
        }
    }

    /// 立即以 QUIC 层关闭当前下行 parent（测试的物理 parent 丢失仿真）。
    #[cfg(any(test, feature = "test-support"))]
    pub fn close_abrupt_for_test(&self, error_code: u32, reason: &[u8]) {
        if let Some(shared) = &self.pool {
            shared.close_abrupt_current(error_code, reason);
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl Read for H3ReliableDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H3 reliable downlink is closed",
            ));
        };
        inner.read(output)
    }
}

#[cfg(feature = "experimental-h3")]
impl Drop for H3ReliableDownlinkReader {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// H3 下行传输：专属池 + 取消组合 + 头超时的 `DownlinkHttpTransport`
/// 形态。`stage` 在锁内同步完成到头（`try_wait` 永不做 I/O,与
/// §4 的既有锁纪律一致）。
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h3"))]
pub(super) struct H3DownlinkTransport {
    pub(super) pool: crate::xhttp_h3_client::H3SharedPool,
    pub(super) cancellation: XhttpRequestCancellation,
    pub(super) close_cancellation: XhttpRequestCancellation,
    pub(super) header_timeout: Duration,
    pub(super) control_diagnostics: Arc<Mutex<H3ControlResponseDiagnostics>>,
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h3"))]
impl H3DownlinkTransport {
    pub(super) fn cancellation_for(&self, request: &Request<()>) -> XhttpRequestCancellation {
        if request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        {
            self.close_cancellation.clone()
        } else {
            self.cancellation.clone()
        }
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h3"))]
impl DownlinkHttpTransport for H3DownlinkTransport {
    fn control_diagnostics(&self) -> Option<Arc<Mutex<H3ControlResponseDiagnostics>>> {
        Some(Arc::clone(&self.control_diagnostics))
    }

    fn stage(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        let control = h3_control_request(&request);
        observe_h3_control_stage(&self.control_diagnostics, control, || {
            let cancellation = self.cancellation_for(&request);
            let (lease, request_guard) = {
                let mut pool = self.pool.lock_pool();
                let Some(pool) = pool.as_mut() else {
                    return Err(DownlinkOpenError::ConnectionLost);
                };
                acquire_downlink_lease(
                    pool,
                    requirement,
                    &cancellation,
                    header_timeout.min(self.header_timeout),
                    None,
                )?
            };
            open_downlink_stream(
                lease,
                request_guard,
                request,
                cancellation,
                header_timeout.min(self.header_timeout),
                None,
            )
        })
    }
}

/// 从池中获取下行 lease（带请求守卫与取消/deadline 约束）。
#[cfg(feature = "experimental-h3")]
pub(super) fn acquire_downlink_lease(
    pool: &mut crate::xhttp_h3_client::H3PacketParentPool,
    requirement: PacketParent,
    cancellation: &XhttpRequestCancellation,
    header_timeout: Duration,
    outer_deadline: Option<Instant>,
) -> Result<
    (
        crate::xhttp_h3_client::H3PacketParentLease,
        weneed_h3_transport::task_runtime::LiveGuard,
    ),
    DownlinkOpenError,
> {
    let Some(mut deadline) = Instant::now().checked_add(header_timeout) else {
        return Err(DownlinkOpenError::LocalConstruction);
    };
    if let Some(outer) = outer_deadline {
        deadline = deadline.min(outer);
    }
    let request_guard = weneed_h3_transport::task_runtime::LiveCounts::guard(&pool.counts().requests);
    let lease = pool
        .acquire_with_cancellations(requirement, Some(cancellation.clone()), Some(deadline))
        .map_err(map_preflight)?;
    Ok((lease, request_guard))
}

/// Streaming GET returns at HEADERS. Finite ACK-only/Close operations also
/// consume their response under the same absolute deadline, retaining HEADERS
/// even if the subsequent body/FIN step fails.
#[cfg(feature = "experimental-h3")]
pub(super) fn open_downlink_stream(
    lease: crate::xhttp_h3_client::H3PacketParentLease,
    request_guard: weneed_h3_transport::task_runtime::LiveGuard,
    mut request: Request<()>,
    cancellation: XhttpRequestCancellation,
    header_timeout: Duration,
    context: Option<H3DownlinkReadContext>,
) -> Result<H3ReadyDownlinkResponse, DownlinkOpenError> {
    let finite_control = h3_control_request(&request).is_some();
    if !request.headers().contains_key(ACCEPT_ENCODING) {
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    let Some(mut deadline) = Instant::now().checked_add(header_timeout) else {
        return Err(DownlinkOpenError::LocalConstruction);
    };
    if let Some(outer) = context.as_ref().and_then(H3DownlinkReadContext::deadline) {
        deadline = deadline.min(outer);
    }
    let (island, drive, connection, mut send_request) = lease.into_stream_parts();
    let head = async move {
        let mut stream = send_request.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        Ok::<_, crate::xhttp_h3_client::H3StepFailure>((stream, response))
    };
    let cancelled = {
        let cancellation = cancellation.clone();
        move || cancellation.is_cancelled()
    };
    let step = crate::xhttp_h3_client::await_h3_step(deadline, &cancelled, &connection, head);
    let (stream, response) = crate::xhttp_h3_client::drive_block_on(&island, &drive, step)
        .map_err(|outcome| map_h3_open_outcome(&outcome))?;
    let mut reader = H3DownlinkBodyReader {
        island,
        drive,
        connection,
        stream,
        cancellation,
        _request_guard: request_guard,
        buffered: None,
        eof: false,
        context,
    };
    let control_completion = finite_control.then(|| reader.complete_control_response(deadline));
    Ok(H3ReadyDownlinkResponse {
        response: Some(DownlinkHttpResponse {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: Box::new(reader),
            control_completion,
        }),
    })
}

/// XMUX 会话共享池上的 H3 下行传输（与 `XmuxH1DownlinkTransport` 同构）：
/// 下行复用会话自身的 XMUX parent 池——上传与下行共享一条 QUIC 连接,
/// 各 `block_on` 窗口经驱动互斥序列化（上传窗口有界,下行读以 1 秒步进
/// 释放锁窗口,互不饿死）。
#[cfg(feature = "experimental-h3")]
pub(super) struct XmuxH3DownlinkTransport {
    pub(super) pool: crate::xhttp_xmux::H2XmuxPoolHandle<crate::xhttp_h3_client::H3SharedPool>,
    pub(super) cancellation: XhttpRequestCancellation,
    pub(super) close_cancellation: XhttpRequestCancellation,
    pub(super) header_timeout: Duration,
    pub(super) context: H3DownlinkReadContext,
    pub(super) control_diagnostics: Arc<Mutex<H3ControlResponseDiagnostics>>,
}

#[cfg(feature = "experimental-h3")]
impl XmuxH3DownlinkTransport {
    pub(super) fn cancellation_for(&self, request: &Request<()>) -> XhttpRequestCancellation {
        if request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        {
            self.close_cancellation.clone()
        } else {
            self.cancellation.clone()
        }
    }
}

#[cfg(feature = "experimental-h3")]
impl DownlinkHttpTransport for XmuxH3DownlinkTransport {
    fn control_diagnostics(&self) -> Option<Arc<Mutex<H3ControlResponseDiagnostics>>> {
        Some(Arc::clone(&self.control_diagnostics))
    }

    fn stage(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        let control = h3_control_request(&request);
        observe_h3_control_stage(&self.control_diagnostics, control, || {
            let cancellation = self.cancellation_for(&request);
            let header_timeout = header_timeout.min(self.header_timeout);
            let context = (!request
                .headers()
                .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME))
            .then(|| self.context.clone());
            let outer_deadline = context.as_ref().and_then(H3DownlinkReadContext::deadline);
            let (lease, request_guard) = self
                .pool
                .with_pool(|shared| {
                    let mut slot = shared.lock_pool();
                    let Some(pool) = slot.as_mut() else {
                        return Err(DownlinkOpenError::ConnectionLost);
                    };
                    acquire_downlink_lease(
                        pool,
                        requirement,
                        &cancellation,
                        header_timeout,
                        outer_deadline,
                    )
                })
                .map_err(|_| DownlinkOpenError::LocalConstruction)??;
            open_downlink_stream(
                lease,
                request_guard,
                request,
                cancellation,
                header_timeout,
                context,
            )
        })
    }
}

#[cfg(feature = "experimental-h3")]
pub(super) fn h3_control_request(request: &Request<()>) -> Option<ControlRequest> {
    let close = request
        .headers()
        .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME);
    let ack_only = request
        .headers()
        .contains_key(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME);
    if !close && !ack_only {
        return None;
    }
    // These headers come from DownlinkRequestTemplate's canonical builder.
    let offset = request
        .headers()
        .get(RELIABLE_DOWNLINK_ACK_HEADER_NAME)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    Some(if close {
        ControlRequest::Close(offset)
    } else {
        ControlRequest::AckOnly(offset)
    })
}

#[cfg(feature = "experimental-h3")]
pub(super) fn observe_h3_control_stage(
    diagnostics: &Mutex<H3ControlResponseDiagnostics>,
    control: Option<ControlRequest>,
    stage: impl FnOnce() -> Result<H3ReadyDownlinkResponse, DownlinkOpenError>,
) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
    let result = stage();
    if let Some(ControlRequest::AckOnly(offset) | ControlRequest::Close(offset)) = control {
        let (status, completion) = match &result {
            Ok(ready) => match &ready.response {
                Some(response) => (
                    Some(response.status),
                    response.control_completion.clone().unwrap_or_else(|| {
                        ControlResponseCompletion::failure(
                            DownlinkOpenError::LocalConstruction,
                            "H3 finite response completion was not observed",
                        )
                    }),
                ),
                None => (
                    None,
                    ControlResponseCompletion::failure(
                        DownlinkOpenError::LocalConstruction,
                        "H3 control response HEADERS were not retained",
                    ),
                ),
            },
            Err(error) => (
                None,
                ControlResponseCompletion::failure(
                    *error,
                    format!("H3 control failed before HEADERS: {error:?}"),
                ),
            ),
        };
        let report = H3ControlResponseReport {
            requested_offset: offset,
            http_status: status,
            completion: completion.outcome.map_err(|error| open_error(error).kind()),
            error_detail: completion.error_detail,
        };
        let mut diagnostics = diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(control, Some(ControlRequest::Close(_))) {
            diagnostics.close = Some(report);
        } else {
            if report.completion.is_ok() {
                diagnostics.ack_responses_completed =
                    diagnostics.ack_responses_completed.saturating_add(1);
            } else {
                diagnostics.ack_responses_failed =
                    diagnostics.ack_responses_failed.saturating_add(1);
                diagnostics.last_ack_failure = Some(report.clone());
            }
            diagnostics.last_ack = Some(report);
        }
    }
    result.map(|response| Box::new(response) as Box<dyn PendingDownlinkResponse>)
}

/// H3 HEADERS and any finite completion were consumed during stage;
/// `wait/try_wait` only transfer their retained evidence and perform no I/O.
#[cfg(feature = "experimental-h3")]
pub(super) struct H3ReadyDownlinkResponse {
    pub(super) response: Option<DownlinkHttpResponse>,
}

#[cfg(feature = "experimental-h3")]
impl PendingDownlinkResponse for H3ReadyDownlinkResponse {
    fn wait(mut self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError> {
        self.response
            .take()
            .ok_or(DownlinkOpenError::LocalConstruction)
    }

    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError> {
        Ok(self.response.take())
    }
}

/// H3 下行响应体：把长生命周期 GET 流的 DATA 帧映射为阻塞 `Read`。
/// 每次 `block_on` 等待有界（[`H3_DOWNLINK_READ_STEP`]）,窗口之间复查
/// 取消并释放驱动互斥,使控制请求得以交错。
#[cfg(feature = "experimental-h3")]
pub(super) struct H3DownlinkBodyReader {
    pub(super) island: Arc<tokio::runtime::Runtime>,
    pub(super) drive: Arc<crate::xhttp_h3_client::H3DriveLock>,
    pub(super) connection: weneed_h3_transport::quinn::Connection,
    pub(super) stream: weneed_h3_transport::h3::client::RequestStream<
        weneed_h3_transport::h3_quinn::BidiStream<bytes::Bytes>,
        bytes::Bytes,
    >,
    pub(super) cancellation: XhttpRequestCancellation,
    // RAII 请求计数守卫：随 reader 析构释放,释放先于池终局（close 顺序
    // 保证）。
    pub(super) _request_guard: weneed_h3_transport::task_runtime::LiveGuard,
    pub(super) buffered: Option<bytes::Bytes>,
    pub(super) eof: bool,
    pub(super) context: Option<H3DownlinkReadContext>,
}

#[cfg(feature = "experimental-h3")]
impl H3DownlinkBodyReader {
    pub(super) fn complete_control_response(&mut self, deadline: Instant) -> ControlResponseCompletion {
        use bytes::Buf as _;

        let connection = &self.connection;
        let stream = &mut self.stream;
        let drain =
            async {
                let mut received = 0usize;
                while let Some(chunk) = stream.recv_data().await.map_err(|error| {
                    ControlResponseCompletion::stream_failure(connection, &error)
                })? {
                    received = received.saturating_add(chunk.remaining());
                    if received > crate::xhttp_h3_client::H3_RESPONSE_BODY_DRAIN_CAP {
                        return Err(ControlResponseCompletion::failure(
                            DownlinkOpenError::Transport,
                            "H3 control response body exceeded the existing drain cap",
                        ));
                    }
                }
                if stream
                    .recv_trailers()
                    .await
                    .map_err(|error| ControlResponseCompletion::stream_failure(connection, &error))?
                    .is_some()
                {
                    return Err(ControlResponseCompletion::failure(
                        DownlinkOpenError::Transport,
                        "H3 control response contained unexpected trailers",
                    ));
                }
                Ok(())
            };
        let cancellation = &self.cancellation;
        let wait = async {
            if Instant::now() >= deadline {
                return ControlResponseCompletion::failure(
                    DownlinkOpenError::TimedOut,
                    "H3 control response deadline expired before body/FIN completion",
                );
            }
            tokio::select! {
                biased;
                () = async {
                    while !cancellation.is_cancelled() {
                        tokio::time::sleep(CANCELLATION_POLL_INTERVAL).await;
                    }
                } => ControlResponseCompletion::failure(
                    DownlinkOpenError::Cancelled,
                    "H3 control response was cancelled before body/FIN completion",
                ),
                result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), drain) => {
                    match result {
                        Ok(Ok(())) => ControlResponseCompletion { outcome: Ok(()), error_detail: None },
                        Ok(Err(failure)) => failure,
                        Err(error) => ControlResponseCompletion::failure(
                            DownlinkOpenError::TimedOut,
                            format!("H3 control response body/FIN: {error}"),
                        ),
                    }
                }
            }
        };
        let completion = crate::xhttp_h3_client::drive_block_on(&self.island, &self.drive, wait);
        self.eof = completion.outcome.is_ok();
        completion
    }

    pub(super) fn copy_buffered(&mut self, output: &mut [u8]) -> Option<usize> {
        use bytes::Buf as _;
        let buffered = self.buffered.as_mut()?;
        let count = buffered.remaining().min(output.len());
        output
            .get_mut(..count)?
            .copy_from_slice(buffered.chunk().get(..count)?);
        buffered.advance(count);
        if !buffered.has_remaining() {
            self.buffered = None;
        }
        Some(count)
    }
}

#[cfg(feature = "experimental-h3")]
impl Read for H3DownlinkBodyReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(context) = &self.context {
            context.check()?;
        }
        if let Some(count) = self.copy_buffered(output) {
            return Ok(count);
        }
        if self.eof {
            return Ok(0);
        }
        loop {
            if let Some(context) = &self.context {
                context.check()?;
            }
            if self.cancellation.is_cancelled() {
                self.eof = true;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "H3 reliable downlink read was cancelled",
                ));
            }
            let deadline = self
                .context
                .as_ref()
                .and_then(H3DownlinkReadContext::deadline)
                .map_or(Instant::now() + H3_DOWNLINK_READ_STEP, |deadline| {
                    deadline.min(Instant::now() + H3_DOWNLINK_READ_STEP)
                });
            let step = async {
                // recv_data is poll_fn over stream-owned state: abandoning an
                // unready receive leaves every frame prefix in RequestStream.
                tokio::select! {
                    biased;
                    result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), self.stream.recv_data()) => Some(result),
                    () = async {
                        match &self.context {
                            Some(context) => context.cancelled().await,
                            None => std::future::pending().await,
                        }
                    } => None,
                    () = self.drive.active_operation_waiting() => None,
                }
            };
            let guard = self.drive.lock_read();
            let result = self.island.block_on(step);
            drop(guard);
            let Some(Ok(result)) = result else {
                continue;
            };
            match result {
                Ok(Some(mut chunk)) => {
                    use bytes::Buf as _;
                    self.buffered = Some(chunk.copy_to_bytes(chunk.remaining()));
                    let Some(count) = self.copy_buffered(output) else {
                        continue;
                    };
                    return Ok(count);
                }
                Ok(None) => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(_) => {
                    self.eof = true;
                    return Err(if self.connection.close_reason().is_some() {
                        io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "H3 reliable downlink connection was lost",
                        )
                    } else {
                        io::Error::other("H3 reliable downlink stream failed")
                    });
                }
            }
        }
    }
}

/// H3 打开阶段结果的 `DownlinkOpenError` 映射（与 H1/H2 的
/// `map_*_streaming_open` 同构）。
#[cfg(feature = "experimental-h3")]
pub(super) fn map_h3_open_outcome(
    outcome: &crate::xhttp_packet_request::PacketCommittedOutcome,
) -> DownlinkOpenError {
    use weneed_transport_core::{AmbiguousPacketFailure, PacketTerminalFailure};

    match outcome {
        crate::xhttp_packet_request::PacketCommittedOutcome::Response { .. } => {
            DownlinkOpenError::LocalConstruction
        }
        crate::xhttp_packet_request::PacketCommittedOutcome::Terminal(
            PacketTerminalFailure::Cancelled,
        ) => DownlinkOpenError::Cancelled,
        crate::xhttp_packet_request::PacketCommittedOutcome::Terminal(
            PacketTerminalFailure::LocalConstruction,
        ) => DownlinkOpenError::LocalConstruction,
        crate::xhttp_packet_request::PacketCommittedOutcome::Ambiguous(
            AmbiguousPacketFailure::WriteOrResponseTimeout,
        ) => DownlinkOpenError::TimedOut,
        crate::xhttp_packet_request::PacketCommittedOutcome::Ambiguous(
            AmbiguousPacketFailure::ConnectionLost,
        ) => DownlinkOpenError::ConnectionLost,
        crate::xhttp_packet_request::PacketCommittedOutcome::Ambiguous(
            AmbiguousPacketFailure::Transport,
        ) => DownlinkOpenError::Transport,
    }
}

