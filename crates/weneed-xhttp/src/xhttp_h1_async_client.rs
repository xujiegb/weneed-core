// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native socket execution for the experimental H1 client. The enclosing
//! module owns the shared H1 policy, pool state, wire codec and error mapping.
#[cfg(feature = "experimental-h1-async-client")]
use crate::h1_client_diagnostics::PlatformNetworkH1DiagnosticsExt as _;

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_async_client_tests.rs"]
mod tests;

use super::exchange_types::{
    H1PreparedPacketRequest, h1_response_headers, prepare_packet_request,
    prepare_streaming_request, streaming_body_error,
};
use super::pool::{H1PhysicalConnection, H1PoolState, abort_connections};
use super::wire_io::{H1CommittedFailure, packet_ack, phase_deadline};
use super::{
    Arc, CancellationToken, Duration, H1AckQualificationEventKind, H1AckQualificationRequest,
    H1BodyFraming, H1ChunkDecoder, H1ClientFailureKind, H1CodecError, H1HeadDecode,
    H1PacketPoolLifecycle, H1PacketPoolPolicy, H1PacketPoolShutdownReport, H1PacketPoolSnapshot,
    H1ResponseHead, H1StreamingOpenError, IO_CHUNK_BYTES, Instant, IpAddr,
    MAX_INFORMATIONAL_RESPONSES, Mutex, MutexGuard, PacketCommittedOutcome, PacketHttpRequest,
    PacketParent, PacketPreflightFailure, PlatformNetwork, PlatformNetworkError,
    PlatformNetworkPurpose, Request, SocketAddr, Weak, XhttpRequestCancellation,
    decode_h1_response_head, io,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream as AsyncTcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncH1RequestRole {
    Packet,
    Downlink,
    Ack,
    Resume,
    Close,
}

impl AsyncH1RequestRole {
    const fn diagnostic_name(self) -> &'static str {
        match self {
            Self::Packet => "Packet",
            Self::Downlink => "Downlink",
            Self::Ack => "Ack",
            Self::Resume => "Resume",
            Self::Close => "Close",
        }
    }
    const fn index(self) -> usize {
        match self {
            Self::Packet => 0,
            Self::Downlink => 1,
            Self::Ack => 2,
            Self::Resume => 3,
            Self::Close => 4,
        }
    }
}

/// Explicit request identity; it travels with the lease across worker threads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncH1RequestIdentity {
    pub diagnostic: Option<Arc<crate::h1_client_diagnostics::H1EstablishmentContext>>,
    pub session: u64,
    pub operation: u64,
    pub attempt: u8,
    pub role: AsyncH1RequestRole,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AsyncH1RoleCounts {
    pub connects: u64,
    pub connect_errors: u64,
    pub connect_cancellations: u64,
    pub requests: u64,
    pub responses: u64,
}

#[derive(Clone)]
pub struct AsyncH1Pool {
    inner: Arc<AsyncH1PoolInner>,
}

/// Observation must not extend an XMUX-retired pool's physical lifetime.
#[derive(Clone)]
pub struct AsyncH1PoolWeak {
    inner: Weak<AsyncH1PoolInner>,
}

impl AsyncH1PoolWeak {
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.inner.strong_count() > 0
    }

    #[must_use]
    pub fn upgrade(&self) -> Option<AsyncH1Pool> {
        self.inner.upgrade().map(|inner| AsyncH1Pool { inner })
    }
}

pub type AsyncH1PoolObserver =
    Arc<dyn Fn(H1PacketPoolSnapshot, [AsyncH1RoleCounts; 5]) + Send + Sync>;

struct AsyncH1PoolInner {
    diagnostic_id: u64,
    state: Mutex<H1PoolState<AsyncSocket>>,
    roles: Mutex<[AsyncH1RoleCounts; 5]>,
    policy: H1PacketPoolPolicy,
    address: SocketAddr,
    source: Option<IpAddr>,
    platform: PlatformNetwork,
    endpoint: CancellationToken,
    cancellation: CancellationToken,
    slots: Arc<Semaphore>,
    changed: Notify,
    observer: Option<AsyncH1PoolObserver>,
}

struct AsyncSocket {
    stream: crate::anti_dpi::MaybeAntiDpiTcpStream,
    cancellation: CancellationToken,
}

impl AsyncH1PoolInner {
    fn observe_request_failure(
        &self,
        identity: &AsyncH1RequestIdentity,
        connection: Option<&H1PhysicalConnection<AsyncSocket>>,
        cancellation: &XhttpRequestCancellation,
        deadline: Option<Instant>,
        stage: &'static str,
        error: &impl std::fmt::Debug,
    ) {
        let Some(sink) = self.platform.h1_diagnostics() else {
            return;
        };
        let (cause_debug, cause_truncated) =
            crate::h1_client_diagnostics::establishment_cause(error);
        sink.record(crate::H1ClientDiagnosticEvent::RequestFailure(
            crate::h1_client_diagnostics::H1RequestFailureDiagnostic {
                at: Instant::now(),
                context: identity.diagnostic.as_deref().copied(),
                session: identity.session,
                operation: identity.operation,
                attempt: identity.attempt,
                role: identity.role.diagnostic_name(),
                pool: self.diagnostic_id,
                physical_connection: connection.map(|c| c.id),
                physical_generation: connection.map(|c| c.generation),
                physical_born: connection.map(|c| c.born),
                physical_last_used: connection.map(|c| c.last_used),
                physical_local: connection.and_then(|c| c.stream.stream.local_addr().ok()),
                physical_peer: connection.and_then(|c| c.stream.stream.peer_addr().ok()),
                physical_cancelled: connection.map(|c| c.stream.cancellation.is_cancelled()),
                physical_lifetime_deadline: connection
                    .and_then(|c| c.born.checked_add(self.policy.max_lifetime())),
                response_buffered_bytes: connection.map_or(0, |c| c.read_buffer.len()),
                stage,
                cause_debug,
                cause_truncated,
                deadline,
                request_cancellation: cancellation.diagnostic_state(),
                endpoint_cancelled: self.endpoint.is_cancelled(),
                pool_cancelled: self.cancellation.is_cancelled(),
            },
        ));
    }
    fn state(&self) -> MutexGuard<'_, H1PoolState<AsyncSocket>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn role(&self, role: AsyncH1RequestRole, update: impl FnOnce(&mut AsyncH1RoleCounts)) {
        let mut roles = self
            .roles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = roles.get_mut(role.index()) {
            update(slot);
        }
    }

    fn failure(&self, kind: H1ClientFailureKind) {
        let mut state = self.state();
        state.metrics.last_failure = Some(kind);
        match kind {
            H1ClientFailureKind::Cancelled => state.metrics.cancellations += 1,
            H1ClientFailureKind::Deadline => state.metrics.deadline_expiries += 1,
            H1ClientFailureKind::Framing(_) => state.metrics.framing_failures += 1,
            H1ClientFailureKind::EarlyClose => state.metrics.early_closes += 1,
            _ => {}
        }
    }
}

impl AsyncH1Pool {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new(
        address: SocketAddr,
        source: Option<IpAddr>,
        platform: PlatformNetwork,
        policy: H1PacketPoolPolicy,
        endpoint: CancellationToken,
    ) -> Self {
        Self::new_observed(address, source, platform, policy, endpoint, None)
    }

    #[must_use]
    pub fn new_observed(
        address: SocketAddr,
        source: Option<IpAddr>,
        platform: PlatformNetwork,
        policy: H1PacketPoolPolicy,
        endpoint: CancellationToken,
        observer: Option<AsyncH1PoolObserver>,
    ) -> Self {
        Self {
            inner: Arc::new(AsyncH1PoolInner {
                diagnostic_id: platform
                    .h1_diagnostics()
                    .map_or(0, |sink| sink.next_identity()),
                state: Mutex::new(H1PoolState::new()),
                roles: Mutex::new([AsyncH1RoleCounts::default(); 5]),
                policy,
                address,
                source,
                platform,
                endpoint,
                cancellation: CancellationToken::new(),
                slots: Arc::new(Semaphore::new(policy.connection_limit())),
                changed: Notify::new(),
                observer,
            }),
        }
    }

    #[must_use]
    pub fn downgrade(&self) -> AsyncH1PoolWeak {
        AsyncH1PoolWeak {
            inner: Arc::downgrade(&self.inner),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> H1PacketPoolSnapshot {
        self.inner
            .state()
            .snapshot(self.inner.policy.connection_limit())
    }

    pub fn role_counts(&self) -> [AsyncH1RoleCounts; 5] {
        *self
            .inner
            .roles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep admission, reuse and connect guard transitions together"
    )]
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub async fn acquire(
        &self,
        requirement: PacketParent,
        request_cancellation: XhttpRequestCancellation,
        outer_deadline: Option<Instant>,
        identity: AsyncH1RequestIdentity,
    ) -> Result<AsyncH1Lease, PacketPreflightFailure> {
        let cancellation = request_cancellation
            .with_authorities([self.inner.endpoint.clone(), self.inner.cancellation.clone()]);
        let deadline = phase_deadline(self.inner.policy.acquire_timeout(), outer_deadline)
            .ok_or(PacketPreflightFailure::LocalConstruction)?;
        let queued = AsyncQueued::new(Arc::clone(&self.inner));
        let permit = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(PacketPreflightFailure::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(PacketPreflightFailure::Unavailable),
            result = Arc::clone(&self.inner.slots).acquire_owned() => {
                result.map_err(|_| PacketPreflightFailure::Unavailable)
            }
        };
        drop(queued);
        let permit = match permit {
            Ok(permit) => permit,
            Err(error) => {
                self.inner.state().metrics.preflight_failures += 1;
                self.inner.failure(if cancellation.is_cancelled() {
                    H1ClientFailureKind::Cancelled
                } else if Instant::now() >= deadline {
                    H1ClientFailureKind::Deadline
                } else {
                    H1ClientFailureKind::PoolClosed
                });
                return Err(error);
            }
        };

        // FIFO applies to idle reuse and semaphore admission. A reservation
        // is held until the lease returns; idle + leased + connecting <= cap.
        let (connection, generation, retired) = {
            let mut state = self.inner.state();
            if cancellation.is_cancelled() {
                return Err(PacketPreflightFailure::Cancelled);
            }
            if state.lifecycle != H1PacketPoolLifecycle::Active {
                return Err(PacketPreflightFailure::Unavailable);
            }
            let retired = state.prune_idle_with(Instant::now(), self.inner.policy, |_| false);
            let connection = if requirement == PacketParent::Existing {
                state.idle.pop_front()
            } else {
                None
            };
            let mut retired = retired;
            if requirement == PacketParent::Fresh
                && state.occupied_slots() >= self.inner.policy.connection_limit()
                && let Some(connection) = state.idle.pop_front()
            {
                retired.push(connection);
            }
            state.metrics.retirements += retired.len() as u64;
            state.closing += retired.len();
            if connection.is_some() {
                state.metrics.reuses += 1;
            } else {
                state.connecting += 1;
            }
            (connection, state.generation, retired)
        };
        let closing_count = retired.len();
        drop(retired);
        self.inner.state().closing -= closing_count;
        let mut reservation = None;
        let connection = if let Some(connection) = connection {
            connection
        } else {
            reservation = Some(AsyncConnectReservation {
                inner: Arc::clone(&self.inner),
                role: identity.role,
                completed: false,
                registered: false,
            });
            self.inner.role(identity.role, |role| role.connects += 1);
            let anti_dpi = self.inner.platform.effective_tcp_anti_dpi(false, None, None);
            let stream = self
                .inner
                .platform
                .connect_tcp_platform_native(
                    PlatformNetworkPurpose::FreedomTcp,
                    self.inner.address,
                    self.inner.source,
                    deadline,
                    &cancellation,
                    crate::platform_network::NativeH1ConnectIdentity {
                        session: identity.session,
                        operation: identity.operation,
                        attempt: identity.attempt,
                        role: match identity.role {
                            AsyncH1RequestRole::Packet => {
                                crate::platform_network::NativeH1ConnectRole::Packet
                            }
                            AsyncH1RequestRole::Downlink => {
                                crate::platform_network::NativeH1ConnectRole::Downlink
                            }
                            AsyncH1RequestRole::Ack => {
                                crate::platform_network::NativeH1ConnectRole::Ack
                            }
                            AsyncH1RequestRole::Resume => {
                                crate::platform_network::NativeH1ConnectRole::Resume
                            }
                            AsyncH1RequestRole::Close => {
                                crate::platform_network::NativeH1ConnectRole::Close
                            }
                        },
                    },
                    anti_dpi.is_some(),
                )
                .await;
            if let Some(reservation) = &mut reservation {
                reservation.completed = true;
            }
            let stream = match stream {
                Ok(stream) => stream,
                Err(error) => {
                    self.inner.observe_request_failure(
                        &identity,
                        None,
                        &cancellation,
                        Some(deadline),
                        "physical_connect",
                        &error,
                    );
                    self.inner.state().metrics.connect_failures += 1;
                    self.inner.role(identity.role, |role| {
                        role.connect_errors += 1;
                        role.connect_cancellations +=
                            u64::from(error == PlatformNetworkError::Cancelled);
                    });
                    self.inner.failure(match error {
                        PlatformNetworkError::Cancelled => H1ClientFailureKind::Cancelled,
                        PlatformNetworkError::DeadlineExceeded => H1ClientFailureKind::Deadline,
                        _ => H1ClientFailureKind::Connect,
                    });
                    return Err(if error == PlatformNetworkError::Cancelled {
                        PacketPreflightFailure::Cancelled
                    } else {
                        PacketPreflightFailure::Unavailable
                    });
                }
            };
            let mut state = self.inner.state();
            state.metrics.connects += 1;
            let id = state.next_connection;
            state.next_connection = id
                .checked_add(1)
                .ok_or(PacketPreflightFailure::LocalConstruction)?;
            let physical_cancellation = CancellationToken::new();
            let abort_token = physical_cancellation.clone();
            H1PhysicalConnection {
                id,
                generation,
                stream: AsyncSocket {
                    stream: crate::anti_dpi::MaybeAntiDpiTcpStream::wrap_platform(
                        stream,
                        anti_dpi,
                    ),
                    cancellation: physical_cancellation,
                },
                abort: Arc::new(move || abort_token.cancel()),
                born: Instant::now(),
                last_used: Instant::now(),
                read_buffer: Vec::new(),
            }
        };
        let mut state = self.inner.state();
        if cancellation.is_cancelled()
            || state.lifecycle != H1PacketPoolLifecycle::Active
            || generation != state.generation
        {
            return Err(if cancellation.is_cancelled() {
                PacketPreflightFailure::Cancelled
            } else {
                PacketPreflightFailure::Unavailable
            });
        }
        state
            .leased
            .insert(connection.id, Arc::clone(&connection.abort));
        if let Some(reservation) = &mut reservation {
            state.connecting -= 1;
            reservation.registered = true;
        }
        drop(state);
        let cancellation = cancellation.with_authorities([connection.stream.cancellation.clone()]);
        Ok(AsyncH1Lease {
            inner: Arc::clone(&self.inner),
            connection: Some(connection),
            permit: Some(permit),
            cancellation,
            outer_deadline,
            identity,
            reusable: true,
            request_active: false,
            qualification: None,
            #[cfg(any(test, feature = "test-support"))]
            write_wait_observation: None,
        })
    }

    /// # Errors
    ///
    /// Returns `H1StreamingOpenError` if validation, state transition, or transport execution fails.
    pub async fn open_stream(
        &self,
        parent: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        cancellation: XhttpRequestCancellation,
        outer_deadline: Option<Instant>,
        identity: AsyncH1RequestIdentity,
    ) -> Result<AsyncH1Response, H1StreamingOpenError> {
        let prepared =
            prepare_streaming_request(&request, header_timeout, self.inner.policy.codec())
                .map_err(|error| {
                    self.inner.observe_request_failure(
                        &identity,
                        None,
                        &cancellation,
                        outer_deadline,
                        "prepare_streaming_request",
                        &error,
                    );
                    H1StreamingOpenError::LocalConstruction
                })?;
        let acquire_observation = self
            .inner
            .platform
            .h1_diagnostics()
            .map(|_| (identity.clone(), cancellation.clone()));
        let mut lease = self
            .acquire(parent, cancellation, outer_deadline, identity)
            .await
            .map_err(|error| {
                if let Some((identity, cancellation)) = &acquire_observation {
                    self.inner.observe_request_failure(
                        identity,
                        None,
                        cancellation,
                        outer_deadline,
                        "acquire",
                        &error,
                    );
                }
                preflight_open_error(error)
            })?;
        lease.qualification = prepared.qualification.clone();
        lease.begin_request();
        let deadline = phase_deadline(header_timeout, outer_deadline)
            .ok_or(H1StreamingOpenError::LocalConstruction)?;
        let execution = async {
            lease
                .write(prepared.encoded.bytes(), deadline)
                .await
                .inspect_err(|error| {
                    lease.inner.observe_request_failure(
                        &lease.identity,
                        lease.connection.as_ref(),
                        &lease.cancellation,
                        Some(deadline),
                        "request_write",
                        error,
                    );
                })?;
            lease
                .response_head(&prepared.method, deadline)
                .await
                .inspect_err(|error| {
                    lease.inner.observe_request_failure(
                        &lease.identity,
                        lease.connection.as_ref(),
                        &lease.cancellation,
                        Some(deadline),
                        "response_head",
                        error,
                    );
                })
        }
        .await;
        let head = match execution {
            Ok(head) => head,
            Err(error) => {
                lease.inner.failure(error.kind());
                return Err(committed_open_error(&error));
            }
        };
        lease.response_received();
        let headers = h1_response_headers(&head).map_err(|_| H1StreamingOpenError::Transport)?;
        let deadline = lease
            .connection
            .as_ref()
            .and_then(|connection| {
                connection
                    .born
                    .checked_add(self.inner.policy.max_lifetime())
            })
            .ok_or(H1StreamingOpenError::LocalConstruction)?;
        Ok(AsyncH1Response {
            status: head.status(),
            headers,
            body: AsyncH1Body::new(
                lease,
                &head,
                prepared.encoded.connection_close(),
                deadline,
                true,
            ),
        })
    }

    pub fn begin_draining(&self) {
        let idle = {
            let mut state = self.inner.state();
            if state.lifecycle != H1PacketPoolLifecycle::Active {
                return;
            }
            state.lifecycle = H1PacketPoolLifecycle::Draining;
            state.generation = state.generation.saturating_add(1);
            let idle = state.idle.drain(..).collect::<Vec<_>>();
            state.closing += idle.len();
            state.metrics.retirements += idle.len() as u64;
            idle
        };
        self.inner.slots.close();
        let count = idle.len();
        drop(idle);
        let mut state = self.inner.state();
        state.closing -= count;
        state.maybe_close_drained();
        drop(state);
        self.inner.changed.notify_waiters();
    }

    pub fn cancel(&self) {
        self.begin_draining();
        self.inner.cancellation.cancel();
    }

    pub async fn shutdown(&self) -> H1PacketPoolShutdownReport {
        let started = Instant::now();
        self.begin_draining();
        let deadline = started + self.inner.policy.drain_timeout();
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let snapshot = self.snapshot();
            if snapshot.lifecycle() == H1PacketPoolLifecycle::Closed
                && snapshot.queued_waiters() == 0
            {
                self.inner.cancellation.cancel();
                return H1PacketPoolShutdownReport {
                    snapshot,
                    duration: started.elapsed(),
                    report_threshold_exceeded: started.elapsed()
                        >= self.inner.policy.shutdown_report_threshold(),
                };
            }
            if self.inner.cancellation.is_cancelled() {
                changed.await;
            } else {
                tokio::select! {
                    () = &mut changed => {},
                    () = self.inner.endpoint.cancelled() => self.inner.cancellation.cancel(),
                    () = tokio::time::sleep_until(deadline.into()) => self.inner.cancellation.cancel(),
                }
            }
        }
    }
}

impl Drop for AsyncH1PoolInner {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.slots.close();
        let (idle, active) = {
            let state = self
                .state
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.lifecycle = H1PacketPoolLifecycle::Draining;
            let idle = state.idle.drain(..).collect::<Vec<_>>();
            state.closing += idle.len();
            state.metrics.retirements += idle.len() as u64;
            let active = state.leased.values().cloned().collect::<Vec<_>>();
            (idle, active)
        };
        let idle_count = idle.len();
        // Close the owned idle sockets before publishing their terminal facts.
        // Leases/connect reservations retain Inner, so active is normally empty
        // at final Drop; still issue physical aborts without fabricating zeros.
        abort_connections(idle);
        for abort in active {
            abort.abort();
        }
        let snapshot = {
            let state = self
                .state
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closing -= idle_count;
            state.maybe_close_drained();
            state.snapshot(self.policy.connection_limit())
        };
        let roles = *self
            .roles
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // There is no pool mutex guard or state borrow across the callback.
        // Taking the observer also makes its single final invocation explicit.
        if let Some(observer) = self.observer.take() {
            observer(snapshot, roles);
        }
    }
}

struct AsyncQueued(Arc<AsyncH1PoolInner>);
impl AsyncQueued {
    fn new(inner: Arc<AsyncH1PoolInner>) -> Self {
        inner.state().queued_waiters += 1;
        Self(inner)
    }
}
impl Drop for AsyncQueued {
    fn drop(&mut self) {
        self.0.state().queued_waiters -= 1;
        self.0.changed.notify_waiters();
    }
}

struct AsyncConnectReservation {
    inner: Arc<AsyncH1PoolInner>,
    role: AsyncH1RequestRole,
    completed: bool,
    registered: bool,
}
impl Drop for AsyncConnectReservation {
    fn drop(&mut self) {
        if self.registered {
            return;
        }
        let mut state = self.inner.state();
        state.connecting -= 1;
        if !self.completed {
            state.metrics.connect_failures += 1;
            state.metrics.cancellations += 1;
            self.inner.role(self.role, |role| {
                role.connect_errors += 1;
                role.connect_cancellations += 1;
            });
        }
        state.maybe_close_drained();
        drop(state);
        self.inner.changed.notify_waiters();
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default)]
struct NativeWriteWaitObservation {
    pending: Option<Instant>,
    pending_offset: Option<usize>,
    deadline_selected: Option<Instant>,
    deadline_offset: Option<usize>,
}

#[cfg(any(test, feature = "test-support"))]
async fn observe_native_write_pending<F: std::future::Future>(
    future: F,
    observation: Option<&Mutex<NativeWriteWaitObservation>>,
    offset: usize,
) -> F::Output {
    tokio::pin!(future);
    std::future::poll_fn(|context| {
        let result = std::future::Future::poll(future.as_mut(), context);
        if result.is_pending()
            && let Some(observation) = observation
        {
            let mut observation = observation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            observation.pending.get_or_insert_with(Instant::now);
            observation.pending_offset.get_or_insert(offset);
        }
        result
    })
    .await
}

pub struct AsyncH1Lease {
    inner: Arc<AsyncH1PoolInner>,
    connection: Option<H1PhysicalConnection<AsyncSocket>>,
    permit: Option<OwnedSemaphorePermit>,
    cancellation: XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
    identity: AsyncH1RequestIdentity,
    reusable: bool,
    request_active: bool,
    qualification: Option<H1AckQualificationRequest>,
    #[cfg(any(test, feature = "test-support"))]
    write_wait_observation: Option<Arc<Mutex<NativeWriteWaitObservation>>>,
}

impl AsyncH1Lease {
    fn begin_request(&mut self) {
        self.reusable = false;
        self.request_active = true;
        let mut state = self.inner.state();
        state.live_requests += 1;
        state.metrics.requests += 1;
        drop(state);
        self.inner
            .role(self.identity.role, |role| role.requests += 1);
        if let Some(qualification) = &self.qualification {
            qualification.event(
                H1AckQualificationEventKind::HttpExecutionBegin,
                Instant::now(),
                None,
                &format!(
                    "native_HTTP_operation={}; role={:?}",
                    self.identity.operation, self.identity.role
                ),
            );
        }
    }

    fn response_received(&self) {
        self.inner.state().metrics.responses += 1;
        self.inner
            .role(self.identity.role, |role| role.responses += 1);
        if let Some(qualification) = &self.qualification {
            qualification.event(
                H1AckQualificationEventKind::ResponseReady,
                Instant::now(),
                None,
                "HTTP_head_available",
            );
        }
    }

    fn check(&self, deadline: Instant) -> Result<(), H1CommittedFailure> {
        if self.cancellation.is_cancelled() {
            return Err(H1CommittedFailure::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(H1CommittedFailure::Deadline);
        }
        Ok(())
    }

    async fn write(&mut self, bytes: &[u8], deadline: Instant) -> Result<(), H1CommittedFailure> {
        let mut written = 0;
        while let Some(remaining) = bytes.get(written..)
            && !remaining.is_empty()
        {
            self.check(deadline)?;
            let connection = self
                .connection
                .as_mut()
                .ok_or(H1CommittedFailure::EarlyClose)?;
            let write = connection.stream.stream.write(remaining);
            #[cfg(any(test, feature = "test-support"))]
            let write = observe_native_write_pending(
                write,
                self.write_wait_observation.as_deref(),
                written,
            );
            let count = tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(H1CommittedFailure::Cancelled),
                () = tokio::time::sleep_until(deadline.into()) => {
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(observation) = &self.write_wait_observation {
                        let mut observation = observation
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        observation.deadline_selected = Some(Instant::now());
                        observation.deadline_offset = Some(written);
                    }
                    return Err(H1CommittedFailure::Deadline);
                },
                result = write => result.map_err(H1CommittedFailure::Io)?,
            };
            if count == 0 {
                return Err(H1CommittedFailure::EarlyClose);
            }
            if written == 0
                && let Some(qualification) = &self.qualification
            {
                qualification.event(
                    H1AckQualificationEventKind::FirstWriteCompleted,
                    Instant::now(),
                    Some(count),
                    "native_HTTP_writer",
                );
            }
            written += count;
            self.inner.state().metrics.bytes_written += count as u64;
        }
        self.check(deadline)?;
        let connection = self
            .connection
            .as_mut()
            .ok_or(H1CommittedFailure::EarlyClose)?;
        let flushed = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => Err(H1CommittedFailure::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(H1CommittedFailure::Deadline),
            result = connection.stream.stream.flush() => result.map_err(H1CommittedFailure::Io),
        };
        if flushed.is_ok()
            && let Some(qualification) = &self.qualification
        {
            qualification.event(
                H1AckQualificationEventKind::FlushCompleted,
                Instant::now(),
                Some(written),
                "native_HTTP_writer",
            );
        }
        flushed
    }

    async fn read_more(&mut self, deadline: Instant) -> Result<usize, H1CommittedFailure> {
        self.check(deadline)?;
        let connection = self
            .connection
            .as_mut()
            .ok_or(H1CommittedFailure::EarlyClose)?;
        let mut scratch = [0_u8; IO_CHUNK_BYTES];
        let count = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => return Err(H1CommittedFailure::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => return Err(H1CommittedFailure::Deadline),
            result = connection.stream.stream.read(&mut scratch) => result.map_err(H1CommittedFailure::Io)?,
        };
        // There is no await between socket consumption and persistent storage.
        if let Some(chunk) = scratch.get(..count) {
            connection.read_buffer.extend_from_slice(chunk);
        }
        self.inner.state().metrics.bytes_read += count as u64;
        Ok(count)
    }

    async fn response_head(
        &mut self,
        method: &str,
        deadline: Instant,
    ) -> Result<H1ResponseHead, H1CommittedFailure> {
        let mut informational = 0;
        loop {
            self.check(deadline)?;
            let connection = self
                .connection
                .as_mut()
                .ok_or(H1CommittedFailure::EarlyClose)?;
            match decode_h1_response_head(
                &connection.read_buffer,
                method,
                self.inner.policy.codec(),
            )
            .map_err(H1CommittedFailure::Framing)?
            {
                H1HeadDecode::Complete { head, consumed } => {
                    connection.read_buffer.drain(..consumed);
                    if (100..200).contains(&head.status()) {
                        informational += 1;
                        if informational > MAX_INFORMATIONAL_RESPONSES {
                            return Err(H1CommittedFailure::Framing(H1CodecError::InvalidStatus));
                        }
                    } else {
                        return Ok(head);
                    }
                }
                H1HeadDecode::Incomplete => {
                    if self.read_more(deadline).await? == 0 {
                        return Err(H1CommittedFailure::EarlyClose);
                    }
                }
            }
        }
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_packet(
        self,
        request: PacketHttpRequest,
    ) -> Result<AsyncH1PacketExchange, PacketPreflightFailure> {
        if self.cancellation.is_cancelled() {
            self.inner.state().metrics.preflight_failures += 1;
            self.inner.failure(H1ClientFailureKind::Cancelled);
            return Err(PacketPreflightFailure::Cancelled);
        }
        if self
            .outer_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.inner.state().metrics.preflight_failures += 1;
            self.inner.failure(H1ClientFailureKind::Deadline);
            return Err(PacketPreflightFailure::Unavailable);
        }
        let prepared = match prepare_packet_request(&request, self.inner.policy.codec()) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.inner.state().metrics.preflight_failures += 1;
                self.inner.failure(H1ClientFailureKind::Framing(error));
                return Err(PacketPreflightFailure::LocalConstruction);
            }
        };
        drop(request);
        Ok(AsyncH1PacketExchange {
            lease: self,
            prepared,
        })
    }

    async fn commit_prepared(
        mut self,
        prepared: H1PreparedPacketRequest,
    ) -> PacketCommittedOutcome {
        self.begin_request();
        let result = async {
            let deadline = phase_deadline(prepared.write_timeout, self.outer_deadline)
                .ok_or(H1CommittedFailure::Deadline)?;
            self.write(prepared.encoded.bytes(), deadline).await?;
            let deadline = phase_deadline(prepared.response_timeout, self.outer_deadline)
                .ok_or(H1CommittedFailure::Deadline)?;
            let head = self.response_head(&prepared.method, deadline).await?;
            Ok::<_, H1CommittedFailure>((head, deadline))
        }
        .await;
        let (head, deadline) = match result {
            Ok(value) => value,
            Err(error) => {
                self.inner.failure(error.kind());
                let outcome = error.outcome();
                if matches!(outcome, PacketCommittedOutcome::Ambiguous(_)) {
                    self.inner.state().metrics.committed_ambiguities += 1;
                }
                return outcome;
            }
        };
        self.response_received();
        let outcome = PacketCommittedOutcome::Response {
            status: head.status(),
            ack: packet_ack(&head),
        };
        let mut body = AsyncH1Body::new(
            self,
            &head,
            prepared.encoded.connection_close(),
            deadline,
            false,
        );
        let mut scratch = [0_u8; IO_CHUNK_BYTES];
        // The synchronous contract accepts the exact response ACK even if
        // draining later fails; that failure retires the physical parent.
        loop {
            match body.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        outcome
    }
}

pub struct AsyncH1PacketExchange {
    lease: AsyncH1Lease,
    prepared: H1PreparedPacketRequest,
}

impl AsyncH1PacketExchange {
    pub fn commit(self) -> impl std::future::Future<Output = PacketCommittedOutcome> {
        self.lease.commit_prepared(self.prepared)
    }
}

impl Drop for AsyncH1Lease {
    fn drop(&mut self) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        let mut state = self.inner.state();
        state.leased.remove(&connection.id);
        if self.request_active {
            state.live_requests -= 1;
        }
        let reuse = self.reusable
            && connection.stream.stream.connected_tcp_stream().is_some()
            && !self.inner.endpoint.is_cancelled()
            && !self.inner.cancellation.is_cancelled()
            && !connection.stream.cancellation.is_cancelled()
            && connection.read_buffer.is_empty()
            && state.lifecycle == H1PacketPoolLifecycle::Active
            && state.generation == connection.generation
            && connection.born.elapsed() < self.inner.policy.max_lifetime();
        if reuse {
            connection.last_used = Instant::now();
            state.idle.push_back(connection);
        } else {
            state.closing += 1;
            state.metrics.retirements += 1;
            drop(state);
            drop(connection);
            state = self.inner.state();
            state.closing -= 1;
        }
        state.maybe_close_drained();
        drop(state);
        drop(self.permit.take());
        self.inner.changed.notify_waiters();
    }
}

pub type AsyncH1Response = crate::xhttp_native_response::NativeHttpResponse<AsyncH1Body>;

pub struct AsyncH1Body {
    lease: Option<AsyncH1Lease>,
    framing: H1BodyFraming,
    remaining: usize,
    decoder: Option<H1ChunkDecoder>,
    decoded: Vec<u8>,
    offset: usize,
    keep_alive: bool,
    deadline: Instant,
    streaming: bool,
    // HTTP payload actually delivered to the caller, for every framing mode.
    // Chunk wire bytes and decoded-but-buffered payload are separate layers.
    body_bytes: usize,
    body_wire_received: usize,
    last_read_started: Option<Instant>,
    last_read_returned: Option<Instant>,
    last_read_bytes: Option<usize>,
    request_before_read: crate::H1DiagnosticCancellation,
}

#[cfg(feature = "experimental-h1-async-client")]
impl crate::xhttp_native_response::NativeResponseBody for AsyncH1Body {
    fn finish_establishment(&mut self) {
        AsyncH1Body::finish_establishment(self);
    }
    fn ensure_read_ready(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send {
        AsyncH1Body::ensure_read_ready(self)
    }
    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        AsyncH1Body::consume_ready(self, output)
    }
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        AsyncH1Body::read(self, output)
    }
}

impl AsyncH1Body {
    fn new(
        lease: AsyncH1Lease,
        head: &H1ResponseHead,
        request_close: bool,
        deadline: Instant,
        streaming: bool,
    ) -> Self {
        let limits = lease.inner.policy.codec();
        let body_wire_received = lease
            .connection
            .as_ref()
            .map_or(0, |connection| connection.read_buffer.len());
        Self {
            lease: Some(lease),
            framing: head.framing(),
            remaining: match head.framing() {
                H1BodyFraming::ContentLength(length) => length,
                _ => 0,
            },
            decoder: (head.framing() == H1BodyFraming::Chunked).then(|| {
                if streaming {
                    H1ChunkDecoder::new_streaming(limits)
                } else {
                    H1ChunkDecoder::new(limits)
                }
            }),
            decoded: Vec::new(),
            offset: 0,
            keep_alive: head.keep_alive()
                && !request_close
                && head.framing() != H1BodyFraming::CloseDelimited,
            deadline,
            streaming,
            body_bytes: 0,
            body_wire_received,
            last_read_started: None,
            last_read_returned: None,
            last_read_bytes: None,
            request_before_read: crate::H1DiagnosticCancellation::default(),
        }
    }

    fn finish(&mut self, clean: bool) {
        if let Some(mut lease) = self.lease.take() {
            lease.reusable = clean
                && self.keep_alive
                && lease
                    .connection
                    .as_ref()
                    .is_some_and(|connection| connection.read_buffer.is_empty());
        }
    }

    #[allow(
        clippy::unused_self,
        reason = "Preserve the common body hook without resetting physical lifetime"
    )]
    pub fn finish_establishment(&mut self) {
        // As in the synchronous H1 streaming body, the response head ends
        // the transport establishment deadline. The VLESS read gate owns its
        // separate response-prefix deadline; this body keeps max lifetime.
    }

    fn read_error(&mut self, error: H1CommittedFailure) -> io::Error {
        if let Some(lease) = &self.lease {
            if let Some(sink) = lease.inner.platform.h1_diagnostics() {
                let at = Instant::now();
                let connection = lease.connection.as_ref();
                let snapshot = lease
                    .inner
                    .state()
                    .snapshot(lease.inner.policy.connection_limit());
                let (io_kind, raw_os_error) = match &error {
                    H1CommittedFailure::Io(error) => (Some(error.kind()), error.raw_os_error()),
                    _ => (None, None),
                };
                sink.record(crate::H1ClientDiagnosticEvent::BodyFailure(Box::new(
                    crate::H1BodyFailureDiagnostic {
                        context: lease.identity.diagnostic.as_deref().copied(),
                        at,
                        session: lease.identity.session,
                        operation: lease.identity.operation,
                        attempt: lease.identity.attempt,
                        role: match lease.identity.role {
                            AsyncH1RequestRole::Packet => "Packet",
                            AsyncH1RequestRole::Downlink => "Downlink",
                            AsyncH1RequestRole::Ack => "Ack",
                            AsyncH1RequestRole::Resume => "Resume",
                            AsyncH1RequestRole::Close => "Close",
                        },
                        pool: lease.inner.diagnostic_id,
                        physical_connection: connection.map(|connection| connection.id),
                        physical_generation: connection.map(|connection| connection.generation),
                        physical_born: connection.map(|connection| connection.born),
                        physical_last_used: connection.map(|connection| connection.last_used),
                        physical_local: connection
                            .and_then(|connection| connection.stream.stream.local_addr().ok()),
                        physical_peer: connection
                            .and_then(|connection| connection.stream.stream.peer_addr().ok()),
                        deadline: self.deadline,
                        outer_deadline: lease.outer_deadline,
                        deadline_expired: at >= self.deadline,
                        maximum_lifetime_ns: lease.inner.policy.max_lifetime().as_nanos(),
                        kind: error.kind(),
                        io_kind,
                        raw_os_error,
                        framing: match self.framing {
                            H1BodyFraming::None => "None",
                            H1BodyFraming::ContentLength(_) => "ContentLength",
                            H1BodyFraming::Chunked => "Chunked",
                            H1BodyFraming::CloseDelimited => "CloseDelimited",
                        },
                        decoder_complete: self.decoder.as_ref().map(H1ChunkDecoder::is_complete),
                        decoder_state: self
                            .decoder
                            .as_ref()
                            .map(|decoder| decoder.diagnostic_state().0),
                        chunk_bytes_remaining: self
                            .decoder
                            .as_ref()
                            .and_then(|decoder| decoder.diagnostic_state().1),
                        streaming: self.streaming,
                        body_wire_received: self.body_wire_received,
                        body_decoded: self
                            .decoder
                            .as_ref()
                            .map_or(self.body_bytes, H1ChunkDecoder::decoded_bytes),
                        body_delivered: self.body_bytes,
                        decoded_buffer_remaining: self.decoded.len().saturating_sub(self.offset),
                        wire_buffer_remaining: connection
                            .map_or(0, |connection| connection.read_buffer.len()),
                        content_length_remaining: self.remaining,
                        last_read_started: self.last_read_started,
                        last_read_returned: self.last_read_returned,
                        last_read_bytes: self.last_read_bytes,
                        request_before_read: self.request_before_read,
                        request_at_failure: lease.cancellation.diagnostic_state(),
                        cancellation: crate::h1_client_diagnostics::H1BodyCancellationState {
                            endpoint_cancelled: lease.inner.endpoint.is_cancelled(),
                            pool_cancelled: lease.inner.cancellation.is_cancelled(),
                            physical_cancelled: connection
                                .map(|connection| connection.stream.cancellation.is_cancelled()),
                        },
                        live_connections: snapshot.live_connections(),
                        live_requests: snapshot.live_requests(),
                        queued_waiters: snapshot.queued_waiters(),
                    },
                )));
            }
            // This is a direct phase observation, not a subtraction from the
            // original deadline counter. Streaming bodies use born+maxlife;
            // finite Packet responses and other I/O deadlines do not qualify.
            if self.streaming
                && matches!(error, H1CommittedFailure::Deadline)
                && lease.connection.as_ref().and_then(|connection| {
                    connection
                        .born
                        .checked_add(lease.inner.policy.max_lifetime())
                }) == Some(self.deadline)
            {
                lease.inner.state().metrics.stream_lifetime_expiries += 1;
            }
            lease.inner.failure(error.kind());
        }
        self.finish(false);
        streaming_body_error(error)
    }

    /// Receive/decode using the existing buffers, without copying to an
    /// application buffer or consuming ready payload bytes.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ensure_read_ready(&mut self) -> io::Result<()> {
        let result = self.ensure_read_ready_inner().await;
        result.map_err(|error| self.read_error(error))
    }

    async fn ensure_read_ready_inner(&mut self) -> Result<(), H1CommittedFailure> {
        while !self.prepare_buffered()? {
            let lease = self.lease.as_mut().ok_or(H1CommittedFailure::EarlyClose)?;
            let observed = lease.inner.platform.h1_diagnostics().is_some();
            if observed {
                self.last_read_started = Some(Instant::now());
                self.last_read_returned = None;
                self.last_read_bytes = None;
                self.request_before_read = lease.cancellation.diagnostic_state();
            }
            let result = lease.read_more(self.deadline).await;
            if observed {
                self.last_read_returned = Some(Instant::now());
                self.last_read_bytes = result.as_ref().ok().copied();
            }
            let count = result?;
            self.body_wire_received = self.body_wire_received.saturating_add(count);
            if count == 0 {
                if self.framing == H1BodyFraming::CloseDelimited {
                    self.finish(true);
                    return Ok(());
                }
                return Err(H1CommittedFailure::EarlyClose);
            }
        }
        Ok(())
    }

    /// Nonblocking delivery from already received bytes. None means socket
    /// input is still required; Some(0) is completed HTTP framing.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        if output.is_empty() {
            return Ok(Some(0));
        }
        let result = self.consume_ready_inner(output);
        result.map_err(|error| self.read_error(error))
    }

    fn consume_ready_inner(
        &mut self,
        output: &mut [u8],
    ) -> Result<Option<usize>, H1CommittedFailure> {
        if !self.prepare_buffered()? {
            return Ok(None);
        }
        let Some(lease) = self.lease.as_mut() else {
            return Ok(Some(0));
        };
        if let Some(available) = self.decoded.get(self.offset..)
            && !available.is_empty()
        {
            let count = output.len().min(available.len());
            if let (Some(dst), Some(src)) = (output.get_mut(..count), available.get(..count)) {
                dst.copy_from_slice(src);
            }
            self.offset += count;
            self.body_bytes = self.body_bytes.saturating_add(count);
            if self.offset == self.decoded.len() {
                self.decoded.clear();
                self.offset = 0;
            }
            return Ok(Some(count));
        }
        let connection = lease
            .connection
            .as_mut()
            .ok_or(H1CommittedFailure::EarlyClose)?;
        let available = if self.framing == H1BodyFraming::CloseDelimited {
            connection.read_buffer.len()
        } else {
            connection.read_buffer.len().min(self.remaining)
        };
        let count = available.min(output.len());
        self.body_bytes = self.body_bytes.saturating_add(count);
        if !self.streaming && self.body_bytes > lease.inner.policy.codec().max_body_bytes() {
            return Err(H1CommittedFailure::Framing(H1CodecError::BodyTooLarge));
        }
        if let (Some(dst), Some(src)) = (
            output.get_mut(..count),
            connection.read_buffer.get(..count),
        ) {
            dst.copy_from_slice(src);
        }
        connection.read_buffer.drain(..count);
        self.remaining = self.remaining.saturating_sub(count);
        Ok(Some(count))
    }

    /// Existing internal async callers share the same readiness and delivery
    /// implementation; no extra queue or payload buffer is introduced.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(count) = self.consume_ready(output)? {
                return Ok(count);
            }
            self.ensure_read_ready().await?;
        }
    }

    /// Process only already-buffered HTTP framing. True means data or EOF is
    /// ready; false means `ensure_read_ready` must receive more socket bytes.
    fn prepare_buffered(&mut self) -> Result<bool, H1CommittedFailure> {
        loop {
            let Some(lease) = self.lease.as_mut() else {
                return Ok(true);
            };
            // Match H1StreamingResponseBody: already-buffered stream bytes
            // remain deliverable. The physical lifetime bounds further socket
            // I/O, where read_more checks it before reading. Finite Packet
            // response bodies retain their existing response deadline checks.
            if !self.streaming {
                lease.check(self.deadline)?;
            }
            if self.offset < self.decoded.len() {
                return Ok(true);
            }
            let connection = lease
                .connection
                .as_mut()
                .ok_or(H1CommittedFailure::EarlyClose)?;
            match self.framing {
                H1BodyFraming::None => {
                    self.finish(true);
                    return Ok(true);
                }
                H1BodyFraming::ContentLength(_) if self.remaining == 0 => {
                    if !connection.read_buffer.is_empty() {
                        return Err(H1CommittedFailure::Framing(
                            H1CodecError::BodyLengthMismatch,
                        ));
                    }
                    self.finish(true);
                    return Ok(true);
                }
                H1BodyFraming::ContentLength(_) | H1BodyFraming::CloseDelimited => {
                    if !connection.read_buffer.is_empty() {
                        return Ok(true);
                    }
                }
                H1BodyFraming::Chunked => {
                    let decoder = self
                        .decoder
                        .as_mut()
                        .ok_or(H1CommittedFailure::EarlyClose)?;
                    if decoder.is_complete() {
                        if !connection.read_buffer.is_empty() {
                            return Err(H1CommittedFailure::Framing(
                                H1CodecError::BodyLengthMismatch,
                            ));
                        }
                        self.finish(true);
                        return Ok(true);
                    }
                    if !connection.read_buffer.is_empty() {
                        let progress = decoder
                            .decode(&connection.read_buffer, &mut self.decoded)
                            .map_err(H1CommittedFailure::Framing)?;
                        connection.read_buffer.drain(..progress.consumed());
                        continue;
                    }
                }
            }
            return Ok(false);
        }
    }
}

fn preflight_open_error(error: PacketPreflightFailure) -> H1StreamingOpenError {
    match error {
        PacketPreflightFailure::Cancelled => H1StreamingOpenError::Cancelled,
        PacketPreflightFailure::LocalConstruction => H1StreamingOpenError::LocalConstruction,
        PacketPreflightFailure::Unavailable => H1StreamingOpenError::ConnectionLost,
    }
}

fn committed_open_error(error: &H1CommittedFailure) -> H1StreamingOpenError {
    match error {
        H1CommittedFailure::Cancelled => H1StreamingOpenError::Cancelled,
        H1CommittedFailure::Deadline => H1StreamingOpenError::TimedOut,
        H1CommittedFailure::EarlyClose => H1StreamingOpenError::ConnectionLost,
        H1CommittedFailure::Io(_) | H1CommittedFailure::Framing(_) => {
            H1StreamingOpenError::Transport
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_h1_async_client_ownership_tests.rs"]
mod ownership_tests;
