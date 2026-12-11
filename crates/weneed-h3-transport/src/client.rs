// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 客户端：连接建立、请求交换与优雅关闭。

use std::{future::poll_fn, net::SocketAddr, sync::Arc, time::Instant};

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, StatusCode};
use tokio::task::JoinHandle;

use crate::{
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, bounded, join_task_within},
    error::{H3Error, protocol_violation},
    task_runtime::{LiveCounts, LiveGuard},
    tls::ensure_h3_alpn,
};

/// Initializes HTTP/3 on an authenticated QUIC connection. Drive the returned
/// connection until it closes while request handles are in use.
///
/// # Errors
/// Returns an error for a different ALPN or failed HTTP/3 initialization.
pub async fn start_http3(
    connection: &quinn::Connection,
) -> Result<
    (
        h3::client::Connection<h3_quinn::Connection, Bytes>,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    ),
    H3Error,
> {
    ensure_h3_alpn(connection)?;
    Ok(bounded(
        "client HTTP/3 setup",
        h3::client::new(h3_quinn::Connection::new(connection.clone())),
    )
    .await??)
}

/// 一次完整 H3 响应（状态、头、聚合体; trailers 存在即协议违例,见
/// [`recv_full_body`]）。
#[derive(Debug)]
pub struct H3Response {
    /// 响应状态码。
    pub status: StatusCode,
    /// 响应头。
    pub headers: HeaderMap,
    /// 聚合响应体字节。
    pub body: Vec<u8>,
}

/// 一条存活的客户端 H3 连接（QUIC 连接 + H3 控制驱动任务）。
pub struct H3ClientConnection {
    connection: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: JoinHandle<Result<(), H3Error>>,
    connection_guard: LiveGuard,
}

impl H3ClientConnection {
    /// 建立 QUIC 连接并完成 H3 初始化;驱动任务随即在所有权计数下运行。
    ///
    /// # Errors
    ///
    /// 连接/握手/H3 初始化失败或 ALPN 不为 `h3` 时返回对应错误。
    pub async fn connect(
        owner: &H3EndpointOwner,
        server: SocketAddr,
        server_name: &str,
        counts: &Arc<LiveCounts>,
    ) -> Result<Self, H3Error> {
        let connection = bounded(
            "client QUIC connect",
            owner.endpoint().connect(server, server_name)?.into_future(),
        )
        .await??;
        let connection_guard = LiveCounts::guard(&counts.connections);
        let (mut driver, send_request) = start_http3(&connection).await?;

        let driver_task_guard = LiveCounts::guard(&counts.tasks);
        let driver_task: JoinHandle<Result<(), H3Error>> = tokio::spawn(async move {
            let _task_guard = driver_task_guard;
            let close = poll_fn(|context| driver.poll_close(context)).await;
            if close.is_h3_no_error() {
                Ok(())
            } else {
                Err(H3Error::H3Connection(close))
            }
        });

        Ok(Self {
            connection,
            send_request,
            driver_task,
            connection_guard,
        })
    }

    /// 对端地址（互惠断言用）。
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// 连接关闭原因（任一端已关闭即 `Some`）;`None` 表示 parent 仍健康。
    /// 阶段 3 的 packet parent 池以此为复用判据。
    #[must_use]
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.connection.close_reason()
    }

    /// 借用底层 QUIC 连接（parent 身份/健康断言用）。
    #[must_use]
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }

    /// 克隆请求发送句柄（每条 parent lease 一份,独立 `&mut` 使用）。
    #[must_use]
    pub fn send_request_handle(&self) -> h3::client::SendRequest<h3_quinn::OpenStreams, Bytes> {
        self.send_request.clone()
    }

    /// 立即以 QUIC 层关闭连接（跳过 H3 优雅关闭;故障注入与物理丢失仿真用）。
    pub fn close_abrupt(&self, error_code: u32, reason: &[u8]) {
        self.connection.close(error_code.into(), reason);
    }

    /// 发送一个 POST 请求并读取完整响应（双向流都完成）。
    ///
    /// # Errors
    ///
    /// HEADERS/DATA/结束/响应任一步失败或超时时返回对应错误。
    pub async fn post(
        &mut self,
        request: Request<()>,
        body: Bytes,
        counts: &Arc<LiveCounts>,
    ) -> Result<H3Response, H3Error> {
        let _request_guard = LiveCounts::guard(&counts.requests);
        let mut stream = bounded(
            "client request HEADERS",
            self.send_request.send_request(request),
        )
        .await??;
        bounded("client request DATA", stream.send_data(body)).await??;
        bounded("client request finish", stream.finish()).await??;

        let response = bounded("client response HEADERS", stream.recv_response()).await??;
        let body = recv_full_body(&mut stream).await?;
        drop(stream);
        Ok(H3Response {
            status: response.status(),
            headers: response.headers().clone(),
            body,
        })
    }

    /// 优雅关闭：脱手 `SendRequest`（触发 H3 GOAWAY/关闭）→ 合流驱动任务 →
    /// 释放连接守卫。
    ///
    /// # Errors
    ///
    /// 驱动任务合流失败时返回错误。
    pub async fn close(self) -> Result<(), H3Error> {
        self.close_until(Instant::now() + STEP_TIMEOUT).await
    }

    /// Joins the H3 driver within both its original step budget and a shared
    /// absolute endpoint deadline. Timed-out work is aborted and joined.
    ///
    /// # Errors
    ///
    /// Returns the driver error even after connection and guard ownership is released.
    pub async fn close_until(self, deadline: Instant) -> Result<(), H3Error> {
        let Self {
            connection,
            send_request,
            driver_task,
            connection_guard,
        } = self;
        drop(send_request);
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(STEP_TIMEOUT);
        let result = join_task_within("client HTTP/3 driver", driver_task, budget).await;
        drop(connection);
        drop(connection_guard);
        result
    }
}

/// 聚合读取客户端响应流的全部 DATA; trailers 存在即协议违例。
///
/// # Errors
///
/// DATA/trailers 读取失败或出现非空 trailers 时返回错误。
pub async fn recv_full_body<S>(
    stream: &mut h3::client::RequestStream<S, Bytes>,
) -> Result<Vec<u8>, H3Error>
where
    S: h3::quic::RecvStream,
{
    let mut body = Vec::new();
    loop {
        let chunk = bounded("stream DATA", stream.recv_data()).await??;
        let Some(chunk) = chunk else { break };
        append_buf(&mut body, chunk);
    }
    let trailers = bounded("stream trailers", stream.recv_trailers()).await??;
    if trailers.is_some() {
        return Err(protocol_violation("unexpected trailers"));
    }
    Ok(body)
}

fn append_buf(output: &mut Vec<u8>, mut input: impl Buf) {
    while input.has_remaining() {
        let bytes = input.chunk();
        output.extend_from_slice(bytes);
        let consumed = bytes.len();
        input.advance(consumed);
    }
}
