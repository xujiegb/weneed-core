// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! QUIC endpoint 所有权：构造、终局排干与立即 rebind 判据。
//!
//! 每个 endpoint 与一个 [`TrackedRuntime`]、一组 [`LiveCounts`] 绑定构造;
//! 关闭序列固定为 `wait_idle` → 脱手 endpoint → `drain` 驱动任务 → 调用方
//! 执行立即 rebind 与快照归零断言。禁止任何形式的裸 `tokio::spawn` 脱手任务。

use std::{
    future::IntoFuture,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    task::JoinHandle,
    time::{timeout, timeout_at},
};

use crate::{
    error::{H3Error, protocol_violation},
    task_runtime::{LiveCounts, LiveGuard, TrackedRuntime},
};

/// 单个异步步骤（连接、握手、请求、关闭、join）的统一预算,沿用 bakeoff
/// 的 10 秒步进口径。
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Engineering normal-close budget, leaving the existing process supervisor
/// room for explicit failure cleanup. This is not a QUIC protocol upper bound.
pub const NORMAL_SHUTDOWN_BUDGET: Duration = Duration::from_secs(150);

/// Freezes one wait-idle deadline from a verified closed connection's actual
/// Close timer. Missing coverage must be represented by `None`, which preserves
/// the ordinary step allowance. Runtime drain retains its own ten-second slot.
#[must_use]
pub fn protocol_drain_deadline(
    close_deadline: Option<Instant>,
    normal_deadline: Instant,
) -> Instant {
    let latest = normal_deadline
        .checked_sub(crate::task_runtime::TASK_DRAIN_TIMEOUT)
        .unwrap_or_else(Instant::now);
    protocol_idle_deadline(close_deadline, latest)
}

/// Bounds the protocol idle wait by a deadline which already excludes the
/// caller's task-drain reserve.
#[must_use]
pub fn protocol_idle_deadline(close_deadline: Option<Instant>, latest: Instant) -> Instant {
    let now = Instant::now();
    let ordinary = now + STEP_TIMEOUT;
    let advised = close_deadline
        .and_then(|deadline| deadline.checked_add(STEP_TIMEOUT))
        .map_or(ordinary, |deadline| deadline.max(ordinary));
    advised.min(latest)
}

/// 用统一预算包裹一个异步步骤;超时归为 [`H3Error::Timeout`]。
///
/// # Errors
///
/// 步骤超过 [`STEP_TIMEOUT`] 时返回 `H3Error::Timeout(step)`。
pub async fn bounded<F: IntoFuture>(step: &'static str, future: F) -> Result<F::Output, H3Error> {
    timeout(STEP_TIMEOUT, future.into_future())
        .await
        .map_err(|_| H3Error::Timeout(step))
}

/// 合流一个返回 `Result` 的驱动任务;超时先 abort 再合流,绝不脱手。任务自身
/// 的错误原样成为返回值,调用方只需一层 `?`。
///
/// # Errors
///
/// 任务 panic/被取消、join 超时或任务本身返回错误时失败。
pub async fn join_task<T>(
    step: &'static str,
    task: JoinHandle<Result<T, H3Error>>,
) -> Result<T, H3Error> {
    join_task_within(step, task, STEP_TIMEOUT).await
}

/// [`join_task`] 的显式预算形态（用于内部等待预算长于 [`STEP_TIMEOUT`] 的
/// 任务,例如先等一个 10 秒步进超时再归零的服务端任务）。
///
/// # Errors
///
/// 任务 panic/被取消、join 超时或任务本身返回错误时失败。
pub async fn join_task_within<T>(
    step: &'static str,
    mut task: JoinHandle<Result<T, H3Error>>,
    budget: Duration,
) -> Result<T, H3Error> {
    if let Ok(result) = timeout(budget, &mut task).await {
        return result.map_err(|error| {
            protocol_violation(format!("{step} panicked or was cancelled: {error}"))
        })?;
    }
    task.abort();
    let _ = task.await;
    Err(H3Error::Timeout(step))
}

/// endpoint + 所有权运行时 + 活跃计数的绑定体。
///
/// 构造即登记 endpoint 守卫（服务端另登记 listener 守卫）;析构路径必须经过
/// [`H3EndpointOwner::close_and_drain`],否则五类计数无法归零。
pub struct H3EndpointOwner {
    endpoint: quinn::Endpoint,
    runtime: Arc<TrackedRuntime>,
    endpoint_guard: LiveGuard,
    listener_guard: Option<LiveGuard>,
}

impl H3EndpointOwner {
    /// 构造客户端 endpoint（调用方绑定的 UDP socket + 所有权运行时）。
    ///
    /// # Errors
    ///
    /// UDP 绑定或 endpoint 构造失败时返回 IO 错误。
    pub fn client(
        bind: SocketAddr,
        client_config: quinn::ClientConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(bind)?;
        let runtime_handle: Arc<dyn quinn::Runtime> = runtime.clone();
        let endpoint_config = if client_config.is_chrome_parrot() {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let mut endpoint = quinn::Endpoint::new(
            endpoint_config,
            None,
            socket,
            runtime_handle,
        )?;
        endpoint.set_default_client_config(client_config);
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: None,
        })
    }

    /// 构造服务端 endpoint（附带 listener 计数守卫）。
    ///
    /// # Errors
    ///
    /// UDP 绑定或 endpoint 构造失败时返回 IO 错误。
    pub fn server(
        bind: SocketAddr,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(bind)?;
        Self::server_with_socket(socket, server_config, counts, runtime)
    }

    /// Takes ownership of a preconfigured UDP socket and the usual server guards.
    /// Socket capacity may be configured before Quinn registers it with the runtime.
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as `server`.
    pub fn server_with_socket(
        socket: UdpSocket,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = runtime.clone();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: Some(LiveCounts::guard(&counts.listeners)),
        })
    }

    /// Takes ownership of a preconfigured client abstract UDP socket and [`quinn::EndpointConfig`].
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as [`Self::client`].
    pub fn client_with_abstract_socket(
        endpoint_config: quinn::EndpointConfig,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = Arc::<TrackedRuntime>::clone(runtime);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: None,
        })
    }

    /// Takes ownership of a preconfigured server abstract UDP socket and [`quinn::EndpointConfig`].
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as [`Self::server`].
    pub fn server_with_abstract_socket(
        endpoint_config: quinn::EndpointConfig,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = Arc::<TrackedRuntime>::clone(runtime);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config),
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: Some(LiveCounts::guard(&counts.listeners)),
        })
    }

    /// 借用内部 endpoint（连接发起/接受用）。
    #[must_use]
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// 读取本地地址。
    ///
    /// # Errors
    ///
    /// endpoint 已关闭时返回 IO 错误。
    pub fn local_addr(&self) -> Result<SocketAddr, H3Error> {
        Ok(self.endpoint.local_addr()?)
    }

    /// 终局序列：`wait_idle` → 脱手 endpoint 与守卫 → 排干驱动任务。
    ///
    /// 返回原本地地址,供调用方紧接着执行 [`immediate_rebind`]。本方法返回后,
    /// 除调用方自有的连接/请求守卫外,任务计数必须已经归零;五类计数全零的
    /// 断言与 rebind 判据由调用方在此之后显式执行。
    ///
    /// # Errors
    ///
    /// `wait_idle` 超时或驱动任务排干失败时返回错误。
    pub async fn close_and_drain(self) -> Result<SocketAddr, H3Error> {
        self.close_and_drain_observed(|_, _, _| {}).await
    }

    /// The same terminal sequence with start/completion observations retained
    /// by the caller even when a phase fails. `None` marks a phase start.
    ///
    /// # Errors
    ///
    /// Returns the same idle or tracked-runtime failure as `close_and_drain`.
    pub async fn close_and_drain_observed(
        self,
        observe: impl FnMut(&'static str, Option<(Duration, bool)>, usize),
    ) -> Result<SocketAddr, H3Error> {
        self.close_and_drain_until(Instant::now() + STEP_TIMEOUT, observe)
            .await
    }

    /// Uses a caller-frozen absolute idle deadline, then joins tracked drivers.
    /// An idle timeout still returns failure after explicit owned cleanup.
    ///
    /// # Errors
    ///
    /// Reports idle and/or tracked-runtime cleanup failures without hiding either.
    pub async fn close_and_drain_until(
        self,
        idle_deadline: Instant,
        mut observe: impl FnMut(&'static str, Option<(Duration, bool)>, usize),
    ) -> Result<SocketAddr, H3Error> {
        let local_address = self.endpoint.local_addr()?;
        observe("wait_idle", None, self.endpoint.open_connections());
        let started = Instant::now();
        let idle = timeout_at(
            tokio::time::Instant::from_std(idle_deadline),
            self.endpoint.wait_idle(),
        )
        .await
        .map_err(|_| H3Error::Timeout("endpoint wait_idle"));
        observe(
            "wait_idle",
            Some((started.elapsed(), idle.is_ok())),
            self.endpoint.open_connections(),
        );
        if idle.is_err() {
            // wait_idle itself does not close a live connection. This is an
            // explicitly failed cleanup path, never a successful graceful close.
            observe(
                "forced_endpoint_close",
                None,
                self.endpoint.open_connections(),
            );
            let started = Instant::now();
            self.endpoint
                .close(0x100_u32.into(), b"endpoint drain timeout");
            observe(
                "forced_endpoint_close",
                Some((started.elapsed(), true)),
                self.endpoint.open_connections(),
            );
        }
        drop(self.endpoint);
        drop(self.endpoint_guard);
        drop(self.listener_guard);
        observe("runtime_drain", None, 0);
        let started = Instant::now();
        let drained = self.runtime.drain().await;
        observe(
            "runtime_drain",
            Some((started.elapsed(), drained.is_ok())),
            0,
        );
        match (idle, drained) {
            (Err(primary), Err(cleanup)) => {
                return Err(H3Error::TerminalCleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(cleanup.into()),
                });
            }
            (Err(error), Ok(())) => return Err(error),
            (Ok(()), Err(error)) => return Err(error.into()),
            (Ok(()), Ok(())) => {}
        }
        Ok(local_address)
    }
}

/// 立即 rebind 判据:在同一地址上执行恰好一次 `UdpSocket::bind`,不带任何
/// 睡眠、让渡、重试、退避或备用地址——驱动任务真正脱手 socket 的证明。
///
/// # Errors
///
/// 绑定失败（例如 Windows 10048）即所有权未归零的证据,返回 IO 错误。
pub fn immediate_rebind(local_address: SocketAddr) -> Result<(), H3Error> {
    let rebind = UdpSocket::bind(local_address)?;
    drop(rebind);
    Ok(())
}
