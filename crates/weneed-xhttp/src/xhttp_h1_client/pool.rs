// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACQUIRE_CANCELLATION_POLL, Arc, AssertUnwindSafe, BTreeMap, CancellationToken, Condvar,
    Duration, H1ClientFailureKind, H1ConnectError, H1ConnectionAbort, H1ConnectionIo,
    H1PacketConnector, H1PacketParentLease, H1PacketPoolLifecycle, H1PacketPoolPolicy,
    H1PacketPoolShutdownReport, H1PacketPoolSnapshot, H1PendingStreamingResponse, Instant,
    Mutex, MutexGuard, PacketCommittedOutcome, PacketParent, PacketParentPool,
    PacketPreflightFailure, PacketTerminalFailure, Request, VecDeque, Weak,
    XhttpRequestCancellation, fmt, panic, with_linked_cancellation,
};
use super::exchange_types::prepare_streaming_request;
use super::wire_io::{H1ActiveRequest, context_is_cancelled, phase_deadline, remaining};

/// Cloneable, bounded, synchronous H1 packet parent pool. It creates no
/// background task or OS thread.
pub struct H1PacketParentPool<C>
where
    C: H1PacketConnector,
{
    pub(super) inner: Arc<H1PoolInner<C>>,
}

/// Non-owning observation handle for endpoint-wide shutdown accounting.
///
/// Keeping this handle does not extend a retired XMUX parent's lifetime, so
/// an otherwise-unowned H1 pool can release its idle physical connections
/// immediately instead of waiting for the endpoint's final shutdown.
pub struct H1PacketParentPoolWeak<C>
where
    C: H1PacketConnector,
{
    pub(super) inner: Weak<H1PoolInner<C>>,
}

impl<C> Clone for H1PacketParentPoolWeak<C>
where
    C: H1PacketConnector,
{
    fn clone(&self) -> Self {
        Self {
            inner: Weak::clone(&self.inner),
        }
    }
}

impl<C> H1PacketParentPoolWeak<C>
where
    C: H1PacketConnector,
{
    #[must_use]
    pub fn upgrade(&self) -> Option<H1PacketParentPool<C>> {
        self.inner
            .upgrade()
            .map(|inner| H1PacketParentPool { inner })
    }
}

impl<C> Clone for H1PacketParentPool<C>
where
    C: H1PacketConnector,
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C> H1PacketParentPool<C>
where
    C: H1PacketConnector,
{
    #[must_use]
    pub fn new(connector: C, cancellation: CancellationToken, policy: H1PacketPoolPolicy) -> Self {
        Self {
            inner: Arc::new(H1PoolInner {
                connector,
                endpoint_cancellation: cancellation,
                pool_cancellation: CancellationToken::new(),
                policy,
                state: Mutex::new(H1PoolState::new()),
                changed: Condvar::new(),
            }),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> H1PacketPoolSnapshot {
        self.inner.snapshot()
    }

    #[must_use]
    pub fn downgrade(&self) -> H1PacketParentPoolWeak<C> {
        H1PacketParentPoolWeak {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Acquires one parent under a logical-request cancellation token and an
    /// optional absolute outer deadline. Neither authority is allowed to
    /// cancel unrelated leases in the same pool.
    ///
    /// # Errors
    ///
    /// Returns a typed preflight failure before any HTTP request byte is
    /// written.
    pub fn acquire_with_context(
        &self,
        requirement: PacketParent,
        request_cancellation: CancellationToken,
        outer_deadline: Option<Instant>,
    ) -> Result<H1PacketParentLease<C>, PacketPreflightFailure> {
        H1PoolInner::acquire(
            &self.inner,
            requirement,
            Some(XhttpRequestCancellation::single(request_cancellation)),
            outer_deadline,
        )
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn acquire_with_cancellations(
        &self,
        requirement: PacketParent,
        request_cancellation: XhttpRequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<H1PacketParentLease<C>, PacketPreflightFailure> {
        H1PoolInner::acquire(
            &self.inner,
            requirement,
            Some(request_cancellation),
            outer_deadline,
        )
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_streaming_request(
        &self,
        requirement: PacketParent,
        request: &Request<()>,
        request_cancellation: CancellationToken,
        header_timeout: Duration,
    ) -> Result<H1PendingStreamingResponse<C>, PacketPreflightFailure> {
        self.stage_streaming_request_with_cancellations(
            requirement,
            request,
            XhttpRequestCancellation::single(request_cancellation),
            header_timeout,
            None,
        )
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_streaming_request_with_cancellations(
        &self,
        requirement: PacketParent,
        request: &Request<()>,
        request_cancellation: XhttpRequestCancellation,
        header_timeout: Duration,
        outer_deadline: Option<Instant>,
    ) -> Result<H1PendingStreamingResponse<C>, PacketPreflightFailure> {
        if header_timeout.is_zero() {
            self.inner
                .record_preflight_failure(H1ClientFailureKind::Deadline);
            return Err(PacketPreflightFailure::LocalConstruction);
        }
        let lease = H1PoolInner::acquire(
            &self.inner,
            requirement,
            Some(request_cancellation),
            outer_deadline,
        )?;
        let prepared =
            match prepare_streaming_request(request, header_timeout, self.inner.policy.codec) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.inner
                        .record_preflight_failure(H1ClientFailureKind::Framing(error));
                    return Err(PacketPreflightFailure::LocalConstruction);
                }
            };
        Ok(H1PendingStreamingResponse {
            lease: Some(lease),
            prepared,
        })
    }

    /// Stops admission, advances the generation, and closes idle connections.
    /// Already leased work may finish within its existing request budgets.
    pub fn begin_draining(&self) {
        self.inner.begin_draining();
    }

    /// Stops admission, interrupts every leased connection, and waits until
    /// connecting calls and leases reach zero. Existing leases receive the
    /// configured graceful drain budget before cancellation and abort. Crossing
    /// the reporting threshold is recorded but never authorizes detachment.
    #[must_use]
    pub fn shutdown(&self) -> H1PacketPoolShutdownReport {
        self.inner.shutdown()
    }
}

impl<C> fmt::Debug for H1PacketParentPool<C>
where
    C: H1PacketConnector,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H1PacketParentPool")
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl<C> PacketParentPool for H1PacketParentPool<C>
where
    C: H1PacketConnector,
{
    type Lease = H1PacketParentLease<C>;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        H1PoolInner::acquire(&self.inner, requirement, None, None)
    }
}

pub(super) struct H1PoolInner<C>
where
    C: H1PacketConnector,
{
    pub(super) connector: C,
    pub(super) endpoint_cancellation: CancellationToken,
    pub(super) pool_cancellation: CancellationToken,
    pub(super) policy: H1PacketPoolPolicy,
    pub(super) state: Mutex<H1PoolState<C::Stream>>,
    pub(super) changed: Condvar,
}

pub(super) struct H1ConnectReservation<C>
where
    C: H1PacketConnector,
{
    pub(super) inner: Arc<H1PoolInner<C>>,
    pub(super) active: bool,
}

impl<C> H1ConnectReservation<C>
where
    C: H1PacketConnector,
{
    pub(super) fn new(inner: &Arc<H1PoolInner<C>>) -> Self {
        Self {
            inner: Arc::clone(inner),
            active: true,
        }
    }

    pub(super) fn complete(&mut self, state: &mut H1PoolState<C::Stream>) {
        if !self.active {
            return;
        }
        self.active = false;
        state.connecting = state.connecting.saturating_sub(1);
        state.maybe_close_drained();
        self.inner.changed.notify_all();
    }
}

impl<C> Drop for H1ConnectReservation<C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut state = self.inner.lock_state();
        state.connecting = state.connecting.saturating_sub(1);
        state.maybe_close_drained();
        drop(state);
        self.inner.changed.notify_all();
    }
}

pub(super) struct H1ClosingGuard<'a, C>
where
    C: H1PacketConnector,
{
    pub(super) inner: &'a H1PoolInner<C>,
    pub(super) count: usize,
}

impl<'a, C> H1ClosingGuard<'a, C>
where
    C: H1PacketConnector,
{
    pub(super) fn register(
        inner: &'a H1PoolInner<C>,
        state: &mut H1PoolState<C::Stream>,
        count: usize,
    ) -> Self {
        state.closing = state.closing.saturating_add(count);
        Self { inner, count }
    }
}

impl<C> Drop for H1ClosingGuard<'_, C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        let mut state = self.inner.lock_state();
        state.closing = state.closing.saturating_sub(self.count);
        state.maybe_close_drained();
        drop(state);
        self.inner.changed.notify_all();
    }
}

pub(super) fn close_with_guard<C, F>(closing: H1ClosingGuard<'_, C>, close: F)
where
    C: H1PacketConnector,
    F: FnOnce(),
{
    let result = panic::catch_unwind(AssertUnwindSafe(close));
    drop(closing);
    if let Err(payload) = result {
        panic::resume_unwind(payload);
    }
}

pub(super) struct H1PoolState<S> {
    pub(super) lifecycle: H1PacketPoolLifecycle,
    pub(super) generation: u64,
    pub(super) next_connection: u64,
    pub(super) idle: VecDeque<H1PhysicalConnection<S>>,
    pub(super) leased: BTreeMap<u64, Arc<dyn H1ConnectionAbort>>,
    pub(super) closing: usize,
    pub(super) connecting: usize,
    pub(super) queued_waiters: usize,
    pub(super) live_requests: usize,
    pub(super) metrics: H1PoolMetrics,
}

impl<S> H1PoolState<S> {
    pub(super) fn prune_idle_with(
        &mut self,
        now: Instant,
        policy: H1PacketPoolPolicy,
        is_stale: impl Fn(&S) -> bool,
    ) -> Vec<H1PhysicalConnection<S>> {
        let mut retired = Vec::new();
        let mut index = 0_usize;
        while index < self.idle.len() {
            let expired = self.idle.get(index).is_some_and(|connection| {
                now.saturating_duration_since(connection.last_used) >= policy.idle_timeout
                    || now.saturating_duration_since(connection.born) >= policy.max_lifetime
                    || is_stale(&connection.stream)
            });
            if expired {
                if let Some(connection) = self.idle.remove(index) {
                    retired.push(connection);
                }
            } else {
                index += 1;
            }
        }
        retired
    }

    pub(super) fn snapshot(&self, connection_limit: usize) -> H1PacketPoolSnapshot {
        H1PacketPoolSnapshot {
            lifecycle: self.lifecycle,
            generation: self.generation,
            connection_limit,
            live_pools: usize::from(self.lifecycle != H1PacketPoolLifecycle::Closed),
            live_connections: self.established_connections(),
            idle_connections: self.idle.len(),
            leased_connections: self.leased.len(),
            closing_connections: self.closing,
            connecting: self.connecting,
            queued_waiters: self.queued_waiters,
            live_requests: self.live_requests,
            connects: self.metrics.connects,
            connect_failures: self.metrics.connect_failures,
            reuses: self.metrics.reuses,
            requests: self.metrics.requests,
            responses: self.metrics.responses,
            preflight_failures: self.metrics.preflight_failures,
            committed_ambiguities: self.metrics.committed_ambiguities,
            cancellations: self.metrics.cancellations,
            deadline_expiries: self.metrics.deadline_expiries,
            stream_lifetime_expiries: self.metrics.stream_lifetime_expiries,
            framing_failures: self.metrics.framing_failures,
            early_closes: self.metrics.early_closes,
            retirements: self.metrics.retirements,
            saturation_rejections: self.metrics.saturation_rejections,
            bytes_written: self.metrics.bytes_written,
            bytes_read: self.metrics.bytes_read,
            last_failure: self.metrics.last_failure,
        }
    }

    pub(super) fn new() -> Self {
        Self {
            lifecycle: H1PacketPoolLifecycle::Active,
            generation: 1,
            next_connection: 1,
            idle: VecDeque::new(),
            leased: BTreeMap::new(),
            closing: 0,
            connecting: 0,
            queued_waiters: 0,
            live_requests: 0,
            metrics: H1PoolMetrics::default(),
        }
    }

    pub(super) fn established_connections(&self) -> usize {
        self.idle
            .len()
            .saturating_add(self.leased.len())
            .saturating_add(self.closing)
    }

    pub(super) fn occupied_slots(&self) -> usize {
        self.established_connections()
            .saturating_add(self.connecting)
    }

    pub(super) fn maybe_close_drained(&mut self) {
        if self.lifecycle == H1PacketPoolLifecycle::Draining
            && self.idle.is_empty()
            && self.leased.is_empty()
            && self.closing == 0
            && self.connecting == 0
            && self.live_requests == 0
        {
            self.lifecycle = H1PacketPoolLifecycle::Closed;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct H1PoolMetrics {
    pub(super) connects: u64,
    pub(super) connect_failures: u64,
    pub(super) reuses: u64,
    pub(super) requests: u64,
    pub(super) responses: u64,
    pub(super) preflight_failures: u64,
    pub(super) committed_ambiguities: u64,
    pub(super) cancellations: u64,
    pub(super) deadline_expiries: u64,
    pub(super) stream_lifetime_expiries: u64,
    pub(super) framing_failures: u64,
    pub(super) early_closes: u64,
    pub(super) retirements: u64,
    pub(super) saturation_rejections: u64,
    pub(super) bytes_written: u64,
    pub(super) bytes_read: u64,
    pub(super) last_failure: Option<H1ClientFailureKind>,
}

pub(super) struct H1PhysicalConnection<S> {
    pub(super) id: u64,
    pub(super) generation: u64,
    pub(super) stream: S,
    pub(super) abort: Arc<dyn H1ConnectionAbort>,
    pub(super) born: Instant,
    pub(super) last_used: Instant,
    pub(super) read_buffer: Vec<u8>,
}

impl<S> fmt::Debug for H1PhysicalConnection<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H1PhysicalConnection")
            .field("id", &self.id)
            .field("generation", &self.generation)
            .field("born", &self.born)
            .field("last_used", &self.last_used)
            .field("buffered_bytes", &self.read_buffer.len())
            .finish_non_exhaustive()
    }
}

impl<C> H1PoolInner<C>
where
    C: H1PacketConnector,
{
    pub(super) fn lock_state(&self) -> MutexGuard<'_, H1PoolState<C::Stream>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn snapshot(&self) -> H1PacketPoolSnapshot {
        let state = self.lock_state();
        Self::snapshot_locked(&state, self.policy.connection_limit)
    }

    pub(super) fn snapshot_locked(
        state: &H1PoolState<C::Stream>,
        connection_limit: usize,
    ) -> H1PacketPoolSnapshot {
        state.snapshot(connection_limit)
    }

    pub(super) fn acquire(
        inner: &Arc<Self>,
        requirement: PacketParent,
        request_cancellation: Option<XhttpRequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> Result<H1PacketParentLease<C>, PacketPreflightFailure> {
        let Some(deadline) = phase_deadline(inner.policy.acquire_timeout, outer_deadline) else {
            inner.record_preflight_failure(H1ClientFailureKind::Deadline);
            return Err(PacketPreflightFailure::LocalConstruction);
        };
        loop {
            let now = Instant::now();
            let mut state = inner.lock_state();
            let retired = Self::prune_idle_locked(&mut state, now, inner.policy);
            if !retired.is_empty() {
                state.metrics.retirements = state
                    .metrics
                    .retirements
                    .saturating_add(retired.len() as u64);
                let closing = H1ClosingGuard::register(inner, &mut state, retired.len());
                drop(state);
                close_with_guard(closing, || abort_connections(retired));
                continue;
            }
            if context_is_cancelled(
                &inner.endpoint_cancellation,
                &inner.pool_cancellation,
                request_cancellation.as_ref(),
            ) {
                state.metrics.preflight_failures =
                    state.metrics.preflight_failures.saturating_add(1);
                state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
                state.metrics.last_failure = Some(H1ClientFailureKind::Cancelled);
                return Err(PacketPreflightFailure::Cancelled);
            }
            if state.lifecycle != H1PacketPoolLifecycle::Active {
                state.metrics.preflight_failures =
                    state.metrics.preflight_failures.saturating_add(1);
                state.metrics.last_failure = Some(H1ClientFailureKind::PoolClosed);
                return Err(PacketPreflightFailure::Unavailable);
            }

            if requirement == PacketParent::Existing
                && let Some(connection) = state.idle.pop_front()
            {
                state.metrics.reuses = state.metrics.reuses.saturating_add(1);
                return Ok(Self::register_lease(
                    inner,
                    &mut state,
                    connection,
                    request_cancellation,
                    outer_deadline,
                ));
            }

            if requirement == PacketParent::Fresh
                && state.occupied_slots() >= inner.policy.connection_limit
                && let Some(connection) = state.idle.pop_front()
            {
                state.metrics.retirements = state.metrics.retirements.saturating_add(1);
                let closing = H1ClosingGuard::register(inner, &mut state, 1);
                drop(state);
                close_with_guard(closing, || {
                    connection.abort.abort();
                    drop(connection);
                });
                continue;
            }

            if state.occupied_slots() < inner.policy.connection_limit {
                let generation = state.generation;
                state.connecting = state.connecting.saturating_add(1);
                drop(state);
                return Self::connect_reserved(
                    inner,
                    generation,
                    deadline,
                    request_cancellation,
                    outer_deadline,
                );
            }

            let Some(wait) = remaining(deadline) else {
                state.metrics.preflight_failures =
                    state.metrics.preflight_failures.saturating_add(1);
                state.metrics.deadline_expiries = state.metrics.deadline_expiries.saturating_add(1);
                state.metrics.saturation_rejections =
                    state.metrics.saturation_rejections.saturating_add(1);
                state.metrics.last_failure = Some(H1ClientFailureKind::Deadline);
                return Err(PacketPreflightFailure::Unavailable);
            };
            state.queued_waiters = state.queued_waiters.saturating_add(1);
            let waited = inner
                .changed
                .wait_timeout(state, wait.min(ACQUIRE_CANCELLATION_POLL))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = waited.0;
            state.queued_waiters = state.queued_waiters.saturating_sub(1);
            drop(state);
        }
    }

    pub(super) fn connect_reserved(
        inner: &Arc<Self>,
        generation: u64,
        deadline: Instant,
        request_cancellation: Option<XhttpRequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> Result<H1PacketParentLease<C>, PacketPreflightFailure> {
        let mut reservation = H1ConnectReservation::new(inner);
        let connected = with_linked_cancellation(
            &inner.pool_cancellation,
            request_cancellation.as_ref(),
            |linked_cancellation| {
                inner.connector.connect(
                    deadline,
                    &inner.endpoint_cancellation,
                    Some(&linked_cancellation),
                )
            },
        );
        let now = Instant::now();
        let mut state = inner.lock_state();
        let established = match connected {
            Ok(established) => established,
            Err(error) => {
                state.metrics.preflight_failures =
                    state.metrics.preflight_failures.saturating_add(1);
                state.metrics.connect_failures = state.metrics.connect_failures.saturating_add(1);
                let failure = match error {
                    H1ConnectError::Cancelled => {
                        state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
                        state.metrics.last_failure = Some(H1ClientFailureKind::Cancelled);
                        PacketPreflightFailure::Cancelled
                    }
                    H1ConnectError::TimedOut => {
                        state.metrics.deadline_expiries =
                            state.metrics.deadline_expiries.saturating_add(1);
                        state.metrics.last_failure = Some(H1ClientFailureKind::Deadline);
                        PacketPreflightFailure::Unavailable
                    }
                    H1ConnectError::Io(_) => {
                        state.metrics.last_failure = Some(H1ClientFailureKind::Connect);
                        PacketPreflightFailure::Unavailable
                    }
                };
                reservation.complete(&mut state);
                return Err(failure);
            }
        };
        if context_is_cancelled(
            &inner.endpoint_cancellation,
            &inner.pool_cancellation,
            request_cancellation.as_ref(),
        ) {
            state.metrics.preflight_failures = state.metrics.preflight_failures.saturating_add(1);
            state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
            state.metrics.last_failure = Some(H1ClientFailureKind::Cancelled);
            drop(state);
            established.abort.abort();
            drop(established);
            drop(reservation);
            return Err(PacketPreflightFailure::Cancelled);
        }
        if state.lifecycle != H1PacketPoolLifecycle::Active || state.generation != generation {
            state.metrics.preflight_failures = state.metrics.preflight_failures.saturating_add(1);
            state.metrics.last_failure = Some(H1ClientFailureKind::PoolClosed);
            drop(state);
            established.abort.abort();
            drop(established);
            drop(reservation);
            return Err(PacketPreflightFailure::Unavailable);
        }
        let id = state.next_connection;
        let Some(next_connection) = id.checked_add(1) else {
            state.metrics.preflight_failures = state.metrics.preflight_failures.saturating_add(1);
            state.metrics.last_failure = Some(H1ClientFailureKind::Connect);
            drop(state);
            established.abort.abort();
            drop(established);
            drop(reservation);
            return Err(PacketPreflightFailure::LocalConstruction);
        };
        state.next_connection = next_connection;
        state.metrics.connects = state.metrics.connects.saturating_add(1);
        let connection = H1PhysicalConnection {
            id,
            generation,
            stream: established.stream,
            abort: established.abort,
            born: now,
            last_used: now,
            read_buffer: Vec::new(),
        };
        let lease = Self::register_lease(
            inner,
            &mut state,
            connection,
            request_cancellation,
            outer_deadline,
        );
        reservation.complete(&mut state);
        Ok(lease)
    }

    pub(super) fn register_lease(
        inner: &Arc<Self>,
        state: &mut H1PoolState<C::Stream>,
        connection: H1PhysicalConnection<C::Stream>,
        request_cancellation: Option<XhttpRequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> H1PacketParentLease<C> {
        let id = connection.id;
        state.leased.insert(id, Arc::clone(&connection.abort));
        H1PacketParentLease {
            inner: Arc::clone(inner),
            id,
            connection: Some(connection),
            registered: true,
            request_cancellation,
            outer_deadline,
        }
    }

    pub(super) fn prune_idle_locked(
        state: &mut H1PoolState<C::Stream>,
        now: Instant,
        policy: H1PacketPoolPolicy,
    ) -> Vec<H1PhysicalConnection<C::Stream>> {
        state.prune_idle_with(now, policy, H1ConnectionIo::is_tls_stale)
    }

    pub(super) fn release_lease(
        &self,
        id: u64,
        mut connection: Option<H1PhysicalConnection<C::Stream>>,
        reusable: bool,
    ) {
        let now = Instant::now();
        let mut state = self.lock_state();
        let registered_abort = state.leased.remove(&id);
        let can_reuse = reusable
            && registered_abort.is_some()
            && connection.as_ref().is_some_and(|connection| {
                state.lifecycle == H1PacketPoolLifecycle::Active
                    && !self.endpoint_cancellation.is_cancelled()
                    && !self.pool_cancellation.is_cancelled()
                    && connection.generation == state.generation
                    && connection.read_buffer.is_empty()
                    && !connection.stream.is_tls_stale()
                    && now.saturating_duration_since(connection.born) < self.policy.max_lifetime
            });
        let abort = match connection.take() {
            Some(mut reusable_connection) if can_reuse => {
                reusable_connection.last_used = now;
                state.idle.push_back(reusable_connection);
                None
            }
            remaining_connection => {
                state.metrics.retirements = state.metrics.retirements.saturating_add(1);
                let abort = remaining_connection
                    .as_ref()
                    .map(|connection| Arc::clone(&connection.abort))
                    .or(registered_abort);
                connection = remaining_connection;
                abort
            }
        };
        let closing = abort
            .as_ref()
            .map(|_| H1ClosingGuard::register(self, &mut state, 1));
        state.maybe_close_drained();
        drop(state);
        if let Some(closing) = closing {
            close_with_guard(closing, move || {
                if let Some(abort) = abort {
                    abort.abort();
                }
                drop(connection);
            });
        } else {
            drop(connection);
        }
        self.changed.notify_all();
    }

    pub(super) fn begin_request(inner: &Arc<Self>) -> H1ActiveRequest<C> {
        let mut state = inner.lock_state();
        state.live_requests = state.live_requests.saturating_add(1);
        state.metrics.requests = state.metrics.requests.saturating_add(1);
        H1ActiveRequest {
            inner: Arc::clone(inner),
        }
    }

    pub(super) fn record_preflight_failure(&self, failure: H1ClientFailureKind) {
        let mut state = self.lock_state();
        state.metrics.preflight_failures = state.metrics.preflight_failures.saturating_add(1);
        state.metrics.last_failure = Some(failure);
        match failure {
            H1ClientFailureKind::Cancelled => {
                state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
            }
            H1ClientFailureKind::Deadline => {
                state.metrics.deadline_expiries = state.metrics.deadline_expiries.saturating_add(1);
            }
            H1ClientFailureKind::Framing(_) => {
                state.metrics.framing_failures = state.metrics.framing_failures.saturating_add(1);
            }
            H1ClientFailureKind::Connect
            | H1ClientFailureKind::PoolClosed
            | H1ClientFailureKind::Io
            | H1ClientFailureKind::EarlyClose
            | H1ClientFailureKind::UnexpectedBytes => {}
        }
    }

    pub(super) fn record_committed(
        &self,
        outcome: &PacketCommittedOutcome,
        written: usize,
        read: usize,
        failure: Option<H1ClientFailureKind>,
    ) {
        let mut state = self.lock_state();
        state.metrics.bytes_written = state.metrics.bytes_written.saturating_add(written as u64);
        state.metrics.bytes_read = state.metrics.bytes_read.saturating_add(read as u64);
        match outcome {
            PacketCommittedOutcome::Response { .. } => {
                state.metrics.responses = state.metrics.responses.saturating_add(1);
            }
            PacketCommittedOutcome::Ambiguous(_) => {
                state.metrics.committed_ambiguities =
                    state.metrics.committed_ambiguities.saturating_add(1);
            }
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled) => {
                state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
            }
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction) => {}
        }
        if let Some(failure) = failure {
            state.metrics.last_failure = Some(failure);
            match failure {
                H1ClientFailureKind::Deadline => {
                    state.metrics.deadline_expiries =
                        state.metrics.deadline_expiries.saturating_add(1);
                }
                H1ClientFailureKind::Framing(_) => {
                    state.metrics.framing_failures =
                        state.metrics.framing_failures.saturating_add(1);
                }
                H1ClientFailureKind::EarlyClose => {
                    state.metrics.early_closes = state.metrics.early_closes.saturating_add(1);
                }
                H1ClientFailureKind::Cancelled
                | H1ClientFailureKind::Connect
                | H1ClientFailureKind::PoolClosed
                | H1ClientFailureKind::Io
                | H1ClientFailureKind::UnexpectedBytes => {}
            }
        }
    }

    pub(super) fn record_streaming_open(&self, written: usize, read: usize) {
        let mut state = self.lock_state();
        state.metrics.bytes_written = state.metrics.bytes_written.saturating_add(written as u64);
        state.metrics.bytes_read = state.metrics.bytes_read.saturating_add(read as u64);
        state.metrics.responses = state.metrics.responses.saturating_add(1);
    }

    pub(super) fn record_streaming_open_failure(
        &self,
        written: usize,
        read: usize,
        failure: H1ClientFailureKind,
    ) {
        let mut state = self.lock_state();
        state.metrics.bytes_written = state.metrics.bytes_written.saturating_add(written as u64);
        state.metrics.bytes_read = state.metrics.bytes_read.saturating_add(read as u64);
        state.metrics.committed_ambiguities = state.metrics.committed_ambiguities.saturating_add(1);
        state.metrics.last_failure = Some(failure);
        match failure {
            H1ClientFailureKind::Cancelled => {
                state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
            }
            H1ClientFailureKind::Deadline => {
                state.metrics.deadline_expiries = state.metrics.deadline_expiries.saturating_add(1);
            }
            H1ClientFailureKind::Framing(_) => {
                state.metrics.framing_failures = state.metrics.framing_failures.saturating_add(1);
            }
            H1ClientFailureKind::EarlyClose => {
                state.metrics.early_closes = state.metrics.early_closes.saturating_add(1);
            }
            H1ClientFailureKind::Connect
            | H1ClientFailureKind::PoolClosed
            | H1ClientFailureKind::Io
            | H1ClientFailureKind::UnexpectedBytes => {}
        }
    }

    pub(super) fn record_streaming_body(&self, read: usize, failure: Option<H1ClientFailureKind>) {
        let mut state = self.lock_state();
        state.metrics.bytes_read = state.metrics.bytes_read.saturating_add(read as u64);
        if let Some(failure) = failure {
            state.metrics.last_failure = Some(failure);
            match failure {
                H1ClientFailureKind::Cancelled => {
                    state.metrics.cancellations = state.metrics.cancellations.saturating_add(1);
                }
                H1ClientFailureKind::Deadline => {
                    state.metrics.deadline_expiries =
                        state.metrics.deadline_expiries.saturating_add(1);
                }
                H1ClientFailureKind::Framing(_) => {
                    state.metrics.framing_failures =
                        state.metrics.framing_failures.saturating_add(1);
                }
                H1ClientFailureKind::EarlyClose => {
                    state.metrics.early_closes = state.metrics.early_closes.saturating_add(1);
                }
                H1ClientFailureKind::Connect
                | H1ClientFailureKind::PoolClosed
                | H1ClientFailureKind::Io
                | H1ClientFailureKind::UnexpectedBytes => {}
            }
        }
    }

    pub(super) fn begin_draining(&self) {
        let mut state = self.lock_state();
        if state.lifecycle != H1PacketPoolLifecycle::Active {
            return;
        }
        state.lifecycle = H1PacketPoolLifecycle::Draining;
        state.generation = state.generation.saturating_add(1);
        let idle = state.idle.drain(..).collect::<Vec<_>>();
        state.metrics.retirements = state.metrics.retirements.saturating_add(idle.len() as u64);
        let closing = H1ClosingGuard::register(self, &mut state, idle.len());
        state.maybe_close_drained();
        drop(state);
        close_with_guard(closing, || abort_connections(idle));
        self.changed.notify_all();
    }

    pub(super) fn shutdown(&self) -> H1PacketPoolShutdownReport {
        let started = Instant::now();
        self.begin_draining();
        let drain_deadline = started.checked_add(self.policy.drain_timeout);
        let mut forced = self.endpoint_cancellation.is_cancelled()
            || self.pool_cancellation.is_cancelled()
            || drain_deadline.is_none();
        if forced {
            self.pool_cancellation.cancel();
        }
        loop {
            let mut state = self.lock_state();
            state.maybe_close_drained();
            if state.lifecycle == H1PacketPoolLifecycle::Closed {
                let duration = started.elapsed();
                self.pool_cancellation.cancel();
                return H1PacketPoolShutdownReport {
                    snapshot: Self::snapshot_locked(&state, self.policy.connection_limit),
                    duration,
                    report_threshold_exceeded: duration >= self.policy.shutdown_report_threshold,
                };
            }
            let now = Instant::now();
            if !forced && drain_deadline.is_some_and(|deadline| now >= deadline) {
                forced = true;
                self.pool_cancellation.cancel();
            }
            let active_aborts = if forced {
                state.leased.values().cloned().collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let wait = if forced {
                ACQUIRE_CANCELLATION_POLL
            } else {
                drain_deadline.map_or(ACQUIRE_CANCELLATION_POLL, |deadline| {
                    ACQUIRE_CANCELLATION_POLL.min(deadline.saturating_duration_since(now))
                })
            };
            let waited = self
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(waited.0);
            for abort in &active_aborts {
                abort.abort();
            }
        }
    }
}

impl<C> Drop for H1PoolInner<C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        self.pool_cancellation.cancel();
        let (idle, active) = {
            let state = self
                .state
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.lifecycle = H1PacketPoolLifecycle::Closed;
            (
                state.idle.drain(..).collect::<Vec<_>>(),
                state.leased.values().cloned().collect::<Vec<_>>(),
            )
        };
        abort_connections(idle);
        for abort in active {
            abort.abort();
        }
    }
}

pub(super) fn abort_connections<S>(connections: Vec<H1PhysicalConnection<S>>) {
    for connection in connections {
        connection.abort.abort();
    }
}

