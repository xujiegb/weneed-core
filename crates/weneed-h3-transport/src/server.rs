// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 服务端：连接接受、请求处理与优雅 shutdown。

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

use crate::{
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, bounded},
    error::{H3Error, protocol_violation},
    task_runtime::{LiveCounts, LiveGuard},
    tls::ensure_h3_alpn,
};

/// 一条存活的服务端 H3 连接（QUIC 连接 + H3 会话状态）。
pub struct H3ServerConnection {
    h3: h3::server::Connection<h3_quinn::Connection, Bytes>,
    quic: quinn::Connection,
    remote_address: SocketAddr,
    connection_guard: LiveGuard,
    requests: Arc<RequestDrain>,
}

/// Per-connection ownership, including a resolver awaiting a partial head.
/// The consuming shutdown is its sole waiter; it never accepts another request.
#[derive(Default)]
struct RequestDrain {
    live: AtomicUsize,
    empty: Notify,
}

impl RequestDrain {
    fn acquire(self: &Arc<Self>) -> RequestCompletion {
        self.live.fetch_add(1, Ordering::AcqRel);
        RequestCompletion(Arc::clone(self))
    }

    async fn wait(&self) {
        loop {
            let empty = self.empty.notified();
            if self.live.load(Ordering::Acquire) == 0 {
                return;
            }
            // notify_one retains a permit if the last request exits between
            // the count check and this poll. There is only one shutdown waiter.
            empty.await;
        }
    }
}

struct RequestCompletion(Arc<RequestDrain>);

impl Drop for RequestCompletion {
    fn drop(&mut self) {
        if self.0.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.empty.notify_one();
        }
    }
}

/// One admission phase, emitted before and after the original bounded step.
#[derive(Debug)]
pub struct H3AdmissionProgress {
    /// Transport phase: `incoming`, `quic_handshake`, `alpn`, or `h3_setup`.
    pub stage: &'static str,
    /// Address becomes available after an Incoming is acquired.
    pub remote_address: Option<SocketAddr>,
    /// Stable QUIC identity becomes available after a successful handshake.
    pub connection_id: Option<usize>,
    /// None starts the phase; an error retains its original typed Debug text.
    pub result: Option<Result<(), String>>,
}

async fn admission_step<F, T>(
    stage: &'static str,
    remote_address: Option<SocketAddr>,
    connection_id: Option<usize>,
    observe: &mut impl FnMut(H3AdmissionProgress),
    future: F,
) -> Result<T, H3Error>
where
    F: std::future::Future<Output = Result<T, H3Error>>,
{
    observe(H3AdmissionProgress {
        stage,
        remote_address,
        connection_id,
        result: None,
    });
    let result = future.await;
    observe(H3AdmissionProgress {
        stage,
        remote_address,
        connection_id,
        result: Some(
            result
                .as_ref()
                .map(|_| ())
                .map_err(|error| format!("{error:?}")),
        ),
    });
    result
}

async fn bounded_admission_step<F: std::future::Future>(
    step: &'static str,
    host_deadline: Option<Instant>,
    future: F,
) -> Result<F::Output, H3Error> {
    let now = Instant::now();
    let step_deadline = now + STEP_TIMEOUT;
    let deadline = host_deadline.map_or(step_deadline, |host| step_deadline.min(host));
    if deadline <= now {
        return Err(H3Error::Timeout(step));
    }
    timeout_at(deadline, future)
        .await
        .map_err(|_| H3Error::Timeout(step))
}

impl H3ServerConnection {
    /// 接受一条 QUIC 连接并完成 H3 初始化。
    ///
    /// # Errors
    ///
    /// 接受/握手/H3 初始化失败、endpoint 提前关闭或 ALPN 不为 `h3` 时返回
    /// 对应错误。
    pub async fn accept(
        owner: &H3EndpointOwner,
        counts: &Arc<LiveCounts>,
    ) -> Result<Self, H3Error> {
        Self::accept_observed(owner, counts, |_| {}).await
    }

    /// The same serial admission with read-only phase/error observations.
    ///
    /// # Errors
    ///
    /// Returns the same admission, handshake, ALPN, and setup errors as `accept`.
    pub async fn accept_observed(
        owner: &H3EndpointOwner,
        counts: &Arc<LiveCounts>,
        mut observe: impl FnMut(H3AdmissionProgress),
    ) -> Result<Self, H3Error> {
        let incoming = admission_step("incoming", None, None, &mut observe, async {
            bounded("server connection admission", owner.endpoint().accept())
                .await?
                .ok_or_else(|| protocol_violation("server endpoint closed before admission"))
        })
        .await?;
        Self::accept_incoming_observed(incoming, counts, observe).await
    }

    /// Completes an already-owned Incoming using the original handshake and
    /// HTTP/3 setup budgets. Callers may run multiple owned establishments.
    ///
    /// # Errors
    ///
    /// Returns the same handshake, ALPN, and setup errors as `accept`.
    pub async fn accept_incoming_observed(
        incoming: quinn::Incoming,
        counts: &Arc<LiveCounts>,
        observe: impl FnMut(H3AdmissionProgress),
    ) -> Result<Self, H3Error> {
        Self::accept_incoming_with_header_limit(incoming, counts, None, observe).await
    }

    /// Accepts an incoming connection with an optional HTTP field-section limit.
    ///
    /// # Errors
    ///
    /// Preserves the handshake, ALPN, and HTTP/3 setup errors.
    pub async fn accept_incoming_with_header_limit(
        incoming: quinn::Incoming,
        counts: &Arc<LiveCounts>,
        header_limit: Option<u64>,
        observe: impl FnMut(H3AdmissionProgress),
    ) -> Result<Self, H3Error> {
        Self::accept_incoming_with_limits(incoming, counts, header_limit, None, observe).await
    }

    /// Accept an owned Incoming with an optional HTTP field-section limit and
    /// one host budget shared by the QUIC handshake and local HTTP/3 setup.
    /// Each step also keeps its original ten-second protection.
    ///
    /// # Errors
    ///
    /// Preserves the handshake, ALPN, and HTTP/3 setup errors, including the
    /// phase in which either timeout expires.
    pub async fn accept_incoming_with_limits(
        incoming: quinn::Incoming,
        counts: &Arc<LiveCounts>,
        header_limit: Option<u64>,
        establishment_timeout: Option<Duration>,
        observe: impl FnMut(H3AdmissionProgress),
    ) -> Result<Self, H3Error> {
        let remote_address = incoming.remote_address();
        let handshake = incoming.accept().map_err(H3Error::Connection)?;
        Self::accept_connecting_with_limits(
            handshake,
            remote_address,
            counts,
            header_limit,
            establishment_timeout,
            observe,
        )
        .await
    }

    /// Accept a `quinn::Connecting` already bound to a per-connection server TLS config.
    ///
    /// # Errors
    ///
    /// Returns an error if the QUIC handshake, `h3` ALPN verification, HTTP/3 setup,
    /// or admission deadline fails.
    pub async fn accept_connecting_with_limits(
        handshake: quinn::Connecting,
        remote_address: std::net::SocketAddr,
        counts: &Arc<LiveCounts>,
        header_limit: Option<u64>,
        establishment_timeout: Option<Duration>,
        mut observe: impl FnMut(H3AdmissionProgress),
    ) -> Result<Self, H3Error> {
        let host_deadline =
            establishment_timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let connection = admission_step(
            "quic_handshake",
            Some(remote_address),
            None,
            &mut observe,
            async {
                Ok(bounded_admission_step("server QUIC handshake", host_deadline, handshake)
                    .await??)
            },
        )
        .await?;
        let connection_guard = LiveCounts::guard(&counts.connections);
        let remote_address = connection.remote_address();
        let connection_id = Some(connection.stable_id());
        admission_step(
            "alpn",
            Some(remote_address),
            connection_id,
            &mut observe,
            async { ensure_h3_alpn(&connection) },
        )
        .await?;
        let h3 = Box::pin(admission_step(
            "h3_setup",
            Some(remote_address),
            connection_id,
            &mut observe,
            async {
                let mut builder = h3::server::builder();
                if let Some(limit) = header_limit {
                    builder.max_field_section_size(limit);
                }
                Ok(bounded_admission_step(
                    "server HTTP/3 setup",
                    host_deadline,
                    builder.build(h3_quinn::Connection::new(connection.clone())),
                )
                .await??)
            },
        ))
        .await?;
        Ok(Self {
            h3,
            quic: connection,
            remote_address,
            connection_guard,
            requests: Arc::new(RequestDrain::default()),
        })
    }

    /// 对端地址（互惠断言用）。
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.remote_address
    }

    /// 底层 QUIC 连接句柄（连接级管理操作——例如进程级互操作 harness 的
    /// 物理 parent 丢失仿真）。
    #[must_use]
    pub fn quic_handle(&self) -> quinn::Connection {
        self.quic.clone()
    }

    /// 立即以 QUIC 层关闭连接（跳过 H3 优雅关闭;故障注入与物理丢失仿真用）。
    pub fn close_abrupt(&self, error_code: u32, reason: &[u8]) {
        self.quic.close(error_code.into(), reason);
    }

    /// 接受并解析一个请求。
    ///
    /// # Errors
    ///
    /// 接受/解析失败或在任何请求前收到 GOAWAY 时返回错误。
    pub async fn recv_request(&mut self, counts: &Arc<LiveCounts>) -> Result<H3Request, H3Error> {
        self.recv_request_observed(counts, || {}).await
    }

    /// Observes an admitted stream before its full header arrives. The request
    /// guard includes header resolution as well as application work.
    ///
    /// # Errors
    ///
    /// Returns the same admission or resolution error as `recv_request`.
    pub async fn recv_request_observed(
        &mut self,
        counts: &Arc<LiveCounts>,
        admitted: impl FnOnce(),
    ) -> Result<H3Request, H3Error> {
        let resolver = bounded("server request admission", self.h3.accept())
            .await??
            .ok_or_else(|| protocol_violation("server received GOAWAY before a request"))?;
        let request_guard = LiveCounts::guard(&counts.requests);
        let completion = self.requests.acquire();
        admitted();
        let (request, stream) =
            bounded("server request resolution", resolver.resolve_request()).await??;
        let (send, recv) = stream.split();
        Ok(H3Request {
            request,
            admitted_peer: self.quic.remote_address(),
            send: H3ResponseWriter {
                stream: send,
                quic: self.quic.clone(),
                reset_on_drop: true,
                finish_phase: H3ResponseFinishPhase::NotStarted,
            },
            recv: H3RequestBody { stream: recv },
            _request_guard: request_guard,
            _completion: completion,
        })
    }

    /// 本端优雅 shutdown：发送 GOAWAY → 等待已拥有请求退出 → 本地主动
    /// 关闭。响应 finish 等待 QUIC 确认或对端明确的正常连接关闭；取消的
    /// 响应显式 reset。正常对端关闭不作为流数据已确认的证据。
    /// endpoint 所有者继续负责真实 Close 截止、`wait_idle` 和驱动合流。
    ///
    /// # Errors
    ///
    /// GOAWAY/请求合流失败或超时，以及对端的非正常连接错误，保持原错误。
    pub async fn shutdown(mut self) -> Result<(), H3Error> {
        match bounded("server HTTP/3 shutdown", self.h3.shutdown(0)).await? {
            Ok(()) => {}
            Err(error) if error.is_h3_no_error() => {}
            Err(error) => return Err(error.into()),
        }
        bounded("server request completion", self.requests.wait()).await?;
        // A repeated GOAWAY can be a cached no-op. Preserve an already observed
        // abnormal QUIC close even if that no-op did not touch the socket.
        if let Some(reason) = self.quic.close_reason()
            && !matches!(
                &reason,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value()
            )
        {
            return Err(reason.into());
        }
        // H3's Drop sends H3_NO_ERROR. The peer need not send GOAWAY or initiate
        // QUIC close for our own stop to complete. No live request remains here.
        drop(self.h3);
        drop(self.connection_guard);
        Ok(())
    }

    /// 只发送 GOAWAY（不等待对端关闭）;已接受流继续由各自的请求任务
    /// drain（阶段 3 服务端终局序列的第一步）。
    ///
    /// # Errors
    ///
    /// GOAWAY 发送失败或超时时返回错误。
    pub async fn send_goaway(&mut self) -> Result<(), H3Error> {
        bounded("server HTTP/3 GOAWAY", self.h3.shutdown(0)).await??;
        Ok(())
    }
}

/// 一个已解析的服务端请求（请求头 + 双向流 + 请求计数守卫）。
pub struct H3Request {
    request: http::Request<()>,
    admitted_peer: SocketAddr,
    send: H3ResponseWriter,
    recv: H3RequestBody,
    _request_guard: LiveGuard,
    _completion: RequestCompletion,
}

/// The receive half of an accepted HTTP/3 request.
pub struct H3RequestBody {
    stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
}

/// The response half of an accepted HTTP/3 request.
pub struct H3ResponseWriter {
    stream: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    quic: quinn::Connection,
    reset_on_drop: bool,
    finish_phase: H3ResponseFinishPhase,
}

/// Last reached response-finish phase. This is an observation, not an ACK claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H3ResponseFinishPhase {
    /// Response finish has not started.
    NotStarted,
    /// HTTP/3 framing and FIN submission have not yet succeeded.
    SubmittingFin,
    /// FIN submission succeeded; acknowledgement, STOP or connection end is pending.
    WaitingForTransportCompletion,
    /// The live QUIC connection reported the stream acknowledged.
    Acknowledged,
    /// The peer ended the connection normally; no ACK is inferred from this.
    PeerClosedNormally,
}

enum ResponseEnd {
    Acknowledged,
    PeerClosedNormally,
}

impl Drop for H3ResponseWriter {
    fn drop(&mut self) {
        if self.reset_on_drop {
            // A cancelled/error response must not turn SendStream's implicit
            // FIN-on-drop into apparent successful delivery during local stop.
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

impl H3Request {
    /// Stable request stream identity within this QUIC connection.
    #[must_use]
    pub fn stream_id(&self) -> u64 {
        self.send.stream.send_id().into_inner()
    }

    /// Returns the last finish phase, including after its bounded future fails.
    #[must_use]
    pub const fn response_finish_phase(&self) -> H3ResponseFinishPhase {
        self.send.finish_phase
    }

    /// 借用解析出的请求头。
    #[must_use]
    pub fn request(&self) -> &http::Request<()> {
        &self.request
    }

    /// The peer address at HTTP request admission, fixed across later migration.
    #[must_use]
    pub const fn admitted_peer(&self) -> SocketAddr {
        self.admitted_peer
    }

    /// Observes peer `STOP_SENDING` or connection termination without borrowing
    /// the request, so an idle application channel cannot hide cancellation.
    pub fn stopped(&self) -> h3::quic::SendStreamStoppedFuture {
        self.send.stopped()
    }

    /// Borrows the two directions independently, keeping the request guard
    /// until both have finished.
    pub fn split_io(&mut self) -> (&mut H3RequestBody, &mut H3ResponseWriter) {
        (&mut self.recv, &mut self.send)
    }

    /// 聚合读取请求体; trailers 存在即协议违例。
    ///
    /// # Errors
    ///
    /// DATA/trailers 读取失败或出现非空 trailers 时返回错误。
    pub async fn recv_full_body(&mut self) -> Result<Vec<u8>, H3Error> {
        let mut body = Vec::new();
        loop {
            let chunk = bounded("server request DATA", self.recv.stream.recv_data()).await??;
            let Some(chunk) = chunk else { break };
            append_buf(&mut body, chunk);
        }
        let trailers = bounded("server request trailers", self.recv.stream.recv_trailers()).await??;
        if trailers.is_some() {
            return Err(protocol_violation("server received unexpected trailers"));
        }
        Ok(body)
    }

    /// 发送响应并完成流（双向完成）。
    ///
    /// # Errors
    ///
    /// HEADERS/DATA/结束任一步失败或超时时返回错误。
    pub async fn respond(
        mut self,
        response: http::Response<()>,
        body: Bytes,
    ) -> Result<(), H3Error> {
        self.send_response_head(response).await?;
        self.send_data(body).await?;
        self.finish().await?;
        Ok(())
    }

    /// 只发送响应头（长生命周期流式响应的第一步;阶段 3 reliable 下行）。
    ///
    /// # Errors
    ///
    /// HEADERS 发送失败或超时时返回错误。
    pub async fn send_response_head(
        &mut self,
        response: http::Response<()>,
    ) -> Result<(), H3Error> {
        self.send.send_response_head(response).await
    }

    /// Sends one response DATA frame.
    ///
    /// # Errors
    ///
    /// Returns the original send error or step timeout.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), H3Error> {
        self.send.send_data(data).await
    }

    /// Submits response FIN and waits for the owned QUIC completion.
    ///
    /// # Errors
    ///
    /// Returns the original FIN or completion error.
    pub async fn finish(&mut self) -> Result<(), H3Error> {
        self.send.finish().await
    }

    /// Hands the response FIN and buffered output to the QUIC connection.
    ///
    /// # Errors
    ///
    /// Returns a framing, transport or timeout error if submission fails.
    pub async fn submit_response_fin(&mut self) -> Result<(), H3Error> {
        self.send.finish_phase = H3ResponseFinishPhase::SubmittingFin;
        bounded("server response FIN submission", self.send.stream.finish()).await??;
        self.send.finish_phase = H3ResponseFinishPhase::WaitingForTransportCompletion;
        self.send.reset_on_drop = false;
        Ok(())
    }

    /// Delays publication of a real response completion in transport tests.
    ///
    /// # Errors
    ///
    /// Returns the original FIN or completion error, including a gate timeout.
    #[doc(hidden)]
    pub async fn finish_with_completion_gate_for_test<F, Fut>(&mut self, gate: F) -> Result<(), H3Error>
    where
        F: FnOnce(H3ResponseFinishPhase) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        self.send.finish_with_completion_gate_for_test(gate).await
    }

    /// Reads a bounded step of a finite request body.
    ///
    /// # Errors
    ///
    /// Returns the original receive error or step timeout.
    pub async fn stream_recv_chunk(&mut self) -> Result<Option<Bytes>, H3Error> {
        bounded("server request DATA", self.recv.recv_chunk()).await?
    }

    /// Drains a finite rejected request and verifies the absence of trailers.
    ///
    /// # Errors
    ///
    /// Returns the original receive error, step timeout or unexpected trailers.
    pub async fn drain_remaining(&mut self) -> Result<(), H3Error> {
        while bounded("server request DATA drain", self.recv.stream.recv_data()).await??.is_some() {}
        bounded("server request trailers", self.recv.end()).await?
    }
}

impl H3RequestBody {
    /// Receives a DATA chunk under the caller's lifetime and cancellation policy.
    ///
    /// # Errors
    ///
    /// Returns the original HTTP/3 receive error.
    pub async fn recv_chunk(&mut self) -> Result<Option<Bytes>, H3Error> {
        let chunk = self.stream.recv_data().await?;
        Ok(chunk.map(|mut data| data.copy_to_bytes(data.remaining())))
    }

    /// Completes the receive direction after DATA EOF.
    ///
    /// # Errors
    ///
    /// Returns the original HTTP/3 error or an unexpected-trailers error.
    pub async fn end(&mut self) -> Result<(), H3Error> {
        if self.stream.recv_trailers().await?.is_some() {
            return Err(protocol_violation("server received unexpected trailers"));
        }
        Ok(())
    }

    /// Stops the peer's remaining upload without resetting the response.
    pub fn stop(&mut self) {
        self.stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
}

impl H3ResponseWriter {
    /// Observes peer `STOP_SENDING` or QUIC completion.
    pub fn stopped(&self) -> h3::quic::SendStreamStoppedFuture {
        self.stream.stopped()
    }

    /// Sends response headers before either body is complete.
    ///
    /// # Errors
    ///
    /// Returns the original send error or step timeout.
    pub async fn send_response_head(
        &mut self,
        response: http::Response<()>,
    ) -> Result<(), H3Error> {
        bounded(
            "server response HEADERS",
            self.stream.send_response(response),
        )
        .await??;
        Ok(())
    }

    /// 发送一个 DATA 帧（流式响应体）。
    ///
    /// # Errors
    ///
    /// DATA 发送失败或超时时返回错误。
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), H3Error> {
        bounded("server response DATA", self.stream.send_data(data)).await??;
        Ok(())
    }

    /// 提交响应 FIN 并等待 QUIC 确认全部流数据，共用原 finish 步骤预算。
    /// 对端明确 `H3_NO_ERROR` 关闭也是正常终态，但不是 ACK 证据；ACK 本身
    /// 也不代表对端应用已处理。请求守卫仍随 `H3Request` 析构释放。
    ///
    /// # Errors
    ///
    /// FIN、发送确认失败或超时均返回错误；STOP 保留对端取消的类型与代码。
    pub async fn finish(&mut self) -> Result<(), H3Error> {
        self.finish_with_completion_gate_for_test(|_| std::future::ready(()))
            .await
    }

    /// Test seam which can delay publication of a real transport completion.
    ///
    /// The gate cannot supply or replace a completion result. FIN submission,
    /// the owned QUIC notification, error classification and the original
    /// ten-second budget all remain real. Production callers use `finish`.
    ///
    /// # Errors
    ///
    /// Preserves all finish errors, including expiration while the gate waits.
    #[doc(hidden)]
    async fn finish_with_completion_gate_for_test<F, Fut>(
        &mut self,
        gate: F,
    ) -> Result<(), H3Error>
    where
        F: FnOnce(H3ResponseFinishPhase) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        self.finish_phase = H3ResponseFinishPhase::SubmittingFin;
        let stopped = self.stream.stopped();
        let response_end = bounded("server response finish", async {
            if let Err(error) = self.stream.finish().await {
                // The public H3 predicate includes STOP with code 0x100. Only
                // the owned QUIC notification can establish a normal connection
                // close; every other finish error keeps its original type.
                if error.is_h3_no_error()
                    && matches!(
                        stopped.await,
                        Err(h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                            connection_error:
                                h3::quic::ConnectionErrorIncoming::ApplicationClose { error_code },
                        }) if error_code == h3::error::Code::H3_NO_ERROR.value()
                    )
                {
                    return Ok(ResponseEnd::PeerClosedNormally);
                }
                return Err(error.into());
            }
            self.finish_phase = H3ResponseFinishPhase::WaitingForTransportCompletion;
            let response_end = match stopped.await {
                // A close packet can acknowledge this stream before carrying
                // CONNECTION_CLOSE. Preserve a connection error observed with
                // completion; None alone must not erase that terminal cause.
                Ok(None) => match self.quic.close_reason() {
                    None => Ok(ResponseEnd::Acknowledged),
                    Some(quinn::ConnectionError::ApplicationClosed(close))
                        if close.error_code.into_inner()
                            == h3::error::Code::H3_NO_ERROR.value() =>
                    {
                        Ok(ResponseEnd::PeerClosedNormally)
                    }
                    Some(error) => Err(error.into()),
                },
                Ok(Some(error_code)) => Err(H3Error::H3SendCompletion(
                    h3::quic::StreamErrorIncoming::StreamTerminated { error_code },
                )),
                Err(h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error:
                        h3::quic::ConnectionErrorIncoming::ApplicationClose { error_code },
                }) if error_code == h3::error::Code::H3_NO_ERROR.value() => {
                    Ok(ResponseEnd::PeerClosedNormally)
                }
                Err(error) => Err(H3Error::H3SendCompletion(error)),
            }?;
            let observed = match response_end {
                ResponseEnd::Acknowledged => H3ResponseFinishPhase::Acknowledged,
                ResponseEnd::PeerClosedNormally => H3ResponseFinishPhase::PeerClosedNormally,
            };
            gate(observed).await;
            Ok::<ResponseEnd, H3Error>(response_end)
        })
        .await??;
        self.finish_phase = match response_end {
            ResponseEnd::Acknowledged => H3ResponseFinishPhase::Acknowledged,
            ResponseEnd::PeerClosedNormally => H3ResponseFinishPhase::PeerClosedNormally,
        };
        self.reset_on_drop = false;
        Ok(())
    }

}

fn append_buf(output: &mut Vec<u8>, mut input: impl Buf) {
    while input.has_remaining() {
        let bytes = input.chunk();
        output.extend_from_slice(bytes);
        let consumed = bytes.len();
        input.advance(consumed);
    }
}
