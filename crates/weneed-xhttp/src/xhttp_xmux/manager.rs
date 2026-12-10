// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AssertUnwindSafe, AtomicBool, AtomicUsize, Condvar, Duration,
    H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget, H2XmuxError, H2XmuxManagerStatus,
    H2XmuxPacketUpSession, H2XmuxPolicy, H2XmuxRequestLease, Instant, Mutex, MutexGuard,
    Ordering, PacketAckCapability, PacketAckPeerGeneration, PacketRequestRandom,
    PacketRequestTemplate, PacketUpSession, SystemXmuxClock, UNLIMITED_REQUESTS, Weak,
    XmuxClock, XmuxPlan, XmuxRandom, catch_unwind,
};
#[cfg(any( feature = "experimental-h1-async-client", feature = "experimental-h2-async" ))]
use super::XhttpRequestCancellation;
use super::client_state::{
    H2XmuxClient, H2XmuxContinuationShared, H2XmuxContinuationState, H2XmuxHandoffCompletion,
    H2XmuxRequestBudget,
};
use super::policy_and_budget::XmuxExecution;
use super::session_and_pools::H2XmuxLogicalLifetime;

pub(super) struct H2XmuxClientEntry<P>
where
    P: Send + 'static,
{
    pub(super) client: Arc<H2XmuxClient<P>>,
    pub(super) remaining_uses: Option<u32>,
}

pub(super) struct H2XmuxNewClientPlan {
    pub(super) id: u64,
    pub(super) remaining_requests: i64,
    pub(super) reusable_until: Option<Instant>,
    pub(super) remaining_uses: Option<u32>,
}

pub(super) enum H2XmuxSelection<P>
where
    P: Send + 'static,
{
    Selected(Arc<H2XmuxClient<P>>),
    Failed(Arc<H2XmuxClient<P>>, H2XmuxError),
    Create(u64),
    RetryAfterRetire,
    WaitForCreation,
    WaitForCapacity,
}

pub(super) enum H2XmuxContinuationSelection<P>
where
    P: Send + 'static,
{
    Acquired(H2XmuxRequestLease<P>),
    Unavailable,
    WaitForHandoff,
}

/// Fixed-space manager events shared by Sync and Native. Parents are lazy
/// XMUX client objects, not necessarily connected TCP sockets. Peak counts
/// live Weak entries at original registration, after pruning dead entries.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2XmuxNumericReport {
    pub selection_attempts: u64,
    pub creation_reservations: u64,
    pub registered_clients: u64,
    pub peak_live_clients_at_registration: usize,
    pub peak_pending_creations: usize,
}

pub(super) struct H2XmuxManagerState<P>
where
    P: Send + 'static,
{
    pub(super) clients: Vec<H2XmuxClientEntry<P>>,
    pub(super) physical_clients: Vec<Weak<H2XmuxClient<P>>>,
    pub(super) pending_creations: usize,
    pub(super) selection_cursor: usize,
    pub(super) numeric: H2XmuxNumericReport,
    pub(super) next_client_id: u64,
}

pub(super) struct H2XmuxManagerInner<P>
where
    P: Send + 'static,
{
    pub(super) policy: H2XmuxPolicy,
    pub(super) async_wait_for_capacity: bool,
    // C1 tiered prototype: Some(cap) piles below
    // the cap then waits; None keeps the pure soft/bounded-wait behavior.
    pub(super) tiered_pile_cap: Option<usize>,
    pub(super) peer: PacketAckPeerGeneration,
    pub(super) ack_slow_probes: Arc<H2XmuxAckSlowProbeLimiter>,
    pub(super) ack_workers: Arc<H2XmuxAckWorkerBudget>,
    pub(super) clock: Arc<dyn XmuxClock>,
    pub(super) random: Mutex<Box<dyn XmuxRandom + Send>>,
    pub(super) factory: Mutex<Box<dyn FnMut() -> P + Send>>,
    pub(super) creation_ready: Condvar,
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async_creation_ready: tokio::sync::Notify,
    // Wakes sessions waiting for per-client capacity to free. Ungated: the
    // sync selector shares this manager and the notify costs nothing unused.
    pub(super) capacity_changed: Arc<tokio::sync::Notify>,
    pub(super) state: Mutex<H2XmuxManagerState<P>>,
}

/// H2 XMUX owner for logical packet-up sessions and reusable parent pools.
///
/// Retiring a client removes only the manager's ownership. Active logical
/// sessions and requests retain `Arc` ownership, so the parent pool is dropped
/// only after both lifetimes drain without a separate close race.
pub struct H2XmuxManager<P>
where
    P: Send + 'static,
{
    pub(super) inner: Arc<H2XmuxManagerInner<P>>,
}

impl<P> Clone for H2XmuxManager<P>
where
    P: Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<P> H2XmuxManager<P>
where
    P: Send + 'static,
{
    /// Builds an H2 manager with the system monotonic clock.
    ///
    /// # Errors
    ///
    /// Returns an error when manager-wide topology sampling fails.
    pub fn new<R, F>(source: &XmuxPlan, random: R, factory: F) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        Self::with_clock(source, random, factory, Arc::new(SystemXmuxClock))
    }

    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    pub fn for_core<R, F>(
        source: &XmuxPlan,
        native: Option<(weneed_config_adapter::NativeXmuxPlan, u32)>,
        random: R,
        factory: F,
    ) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        Self::with_clock_and_capacity_wait(
            source,
            random,
            factory,
            Arc::new(SystemXmuxClock),
            false,
            None,
            XmuxExecution::Core(native),
        )
    }

    /// Retains the bounded-admission prototype for explicit research controls.
    ///
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn new_with_bounded_async_admission<R, F>(
        source: &XmuxPlan,
        random: R,
        factory: F,
    ) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        Self::with_clock_and_capacity_wait(
            source,
            random,
            factory,
            Arc::new(SystemXmuxClock),
            true,
            None,
            XmuxExecution::Historical,
        )
    }

    /// C1 tiered-admission prototype:
    /// soft pile-on while the least-busy pile stays below `pile_cap`, bounded
    /// wait at/above it. Research control only - the default `new` path is
    /// byte-identical and formal cohorts never set the knob.
    ///
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-h2-async")]
    pub fn new_with_tiered_async_admission<R, F>(
        source: &XmuxPlan,
        random: R,
        factory: F,
        pile_cap: usize,
    ) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        Self::with_clock_and_capacity_wait(
            source,
            random,
            factory,
            Arc::new(SystemXmuxClock),
            true,
            Some(pile_cap.max(1)),
            XmuxExecution::Historical,
        )
    }

    /// Builds an H2 manager with an injected monotonic clock.
    ///
    /// # Errors
    ///
    /// Returns an error when manager-wide topology sampling fails.
    pub fn with_clock<R, F>(
        source: &XmuxPlan,
        random: R,
        factory: F,
        clock: Arc<dyn XmuxClock>,
    ) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        Self::with_clock_and_capacity_wait(
            source,
            random,
            factory,
            clock,
            false,
            None,
            XmuxExecution::Historical,
        )
    }

    pub(super) fn with_clock_and_capacity_wait<R, F>(
        source: &XmuxPlan,
        mut random: R,
        factory: F,
        clock: Arc<dyn XmuxClock>,
        async_wait_for_capacity: bool,
        tiered_pile_cap: Option<usize>,
        execution: XmuxExecution,
    ) -> Result<Self, H2XmuxError>
    where
        R: XmuxRandom + Send + 'static,
        F: FnMut() -> P + Send + 'static,
    {
        let policy = match execution {
            XmuxExecution::Core(Some((native, capacity))) => {
                H2XmuxPolicy::native(native, capacity, &mut random)?
            }
            _ => H2XmuxPolicy::resolve(source, &mut random)?,
        };
        Ok(Self {
            inner: Arc::new(H2XmuxManagerInner {
                policy,
                async_wait_for_capacity,
                tiered_pile_cap,
                peer: match execution {
                    XmuxExecution::Historical => PacketAckPeerGeneration::new(),
                    XmuxExecution::Core(_) => PacketAckPeerGeneration::without_exact_ack(),
                },
                ack_slow_probes: Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                ack_workers: Arc::new(H2XmuxAckWorkerBudget::default()),
                clock,
                random: Mutex::new(Box::new(random)),
                factory: Mutex::new(Box::new(factory)),
                creation_ready: Condvar::new(),
                #[cfg(any(
                    feature = "experimental-h1-async-client",
                    feature = "experimental-h2-async"
                ))]
                async_creation_ready: tokio::sync::Notify::new(),
                capacity_changed: Arc::new(tokio::sync::Notify::new()),
                state: Mutex::new(H2XmuxManagerState {
                    clients: Vec::new(),
                    physical_clients: Vec::new(),
                    pending_creations: 0,
                    selection_cursor: 0,
                    numeric: H2XmuxNumericReport::default(),
                    next_client_id: 1,
                }),
            }),
        })
    }

    #[must_use]
    pub fn policy(&self) -> H2XmuxPolicy {
        self.inner.policy
    }

    #[must_use]
    pub fn peer_generation(&self) -> PacketAckPeerGeneration {
        self.inner.peer.clone()
    }

    #[must_use]
    pub fn peer_capability(&self) -> PacketAckCapability {
        self.inner.peer.capability()
    }

    pub(super) fn ack_slow_probe_limiter(&self) -> Arc<H2XmuxAckSlowProbeLimiter> {
        Arc::clone(&self.inner.ack_slow_probes)
    }

    pub(super) fn ack_worker_budget(&self) -> Arc<H2XmuxAckWorkerBudget> {
        Arc::clone(&self.inner.ack_workers)
    }

    /// Creates one logical packet-up session and accounts its admission before
    /// another selector can observe the manager.
    ///
    /// # Errors
    ///
    /// Returns request-plan, entropy, state, or counter failures.
    pub fn admit<R: PacketRequestRandom>(
        &self,
        template: Arc<PacketRequestTemplate>,
        session_random: &mut R,
    ) -> Result<H2XmuxPacketUpSession<P>, H2XmuxError> {
        let logical = PacketUpSession::new(template, self.peer_generation(), session_random)?;
        let now = self.inner.clock.now();
        let admission = self.select_client(now, true)?;
        Ok(self.finish_admission(logical, admission))
    }

    pub(super) fn finish_admission(
        &self,
        logical: PacketUpSession,
        admission: Arc<H2XmuxClient<P>>,
    ) -> H2XmuxPacketUpSession<P> {
        let lifetime = Arc::new(H2XmuxLogicalLifetime {
            admission: Arc::clone(&admission),
            released: AtomicBool::new(false),
        });
        H2XmuxPacketUpSession {
            manager: self.clone(),
            logical,
            current_upload: Arc::new(Mutex::new(Some(admission))),
            #[cfg(any(
                feature = "experimental-h1-async-client",
                feature = "experimental-h2-async"
            ))]
            async_upload_selection: Arc::new(tokio::sync::Mutex::new(())),
            continuation: Arc::new(H2XmuxContinuationShared::new()),
            lifetime,
        }
    }

    /// Native admission uses the same selector with event-driven creation waits.
    /// The native pool factory must construct a handle without performing I/O.
    ///
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub async fn admit_async<R: PacketRequestRandom>(
        &self,
        template: Arc<PacketRequestTemplate>,
        session_random: &mut R,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<H2XmuxPacketUpSession<P>, H2XmuxError> {
        if cancellation.is_cancelled() {
            return Err(H2XmuxError::Cancelled);
        }
        let logical = PacketUpSession::new(template, self.peer_generation(), session_random)?;
        let admission = self.select_client_async(true, cancellation).await?;
        let session = self.finish_admission(logical, admission);
        if cancellation.is_cancelled() {
            drop(session);
            return Err(H2XmuxError::Cancelled);
        }
        Ok(session)
    }

    /// # Errors
    ///
    /// Returns [`H2XmuxError::StatePoisoned`] if manager state was poisoned.
    pub fn active_client_count(&self) -> Result<usize, H2XmuxError> {
        let now = self.inner.clock.now();
        let (count, retired) = {
            let mut state = self.lock_state()?;
            let retired = Self::prune_clients(&mut state, now);
            (state.clients.len(), retired)
        };
        drop(retired);
        Ok(count)
    }

    /// Returns the current manager counters without pruning clients.
    ///
    /// # Errors
    /// Returns [`H2XmuxError::StatePoisoned`] if manager state was poisoned.
    pub fn numeric_report(&self) -> Result<H2XmuxNumericReport, H2XmuxError> {
        Ok(self.lock_state()?.numeric)
    }

    /// Returns a lazily-pruned, read-only manager snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`H2XmuxError::StatePoisoned`] if manager state was poisoned.
    pub fn status(&self) -> Result<H2XmuxManagerStatus, H2XmuxError> {
        let now = self.inner.clock.now();
        let (status, retired) = {
            let mut state = self.lock_state()?;
            let retired = Self::prune_clients(&mut state, now);
            Self::prune_physical_clients(&mut state);
            let status = H2XmuxManagerStatus {
                policy: self.inner.policy,
                clients: state
                    .clients
                    .iter()
                    .map(|entry| entry.client.status())
                    .collect(),
                physical_clients: state.physical_clients.len(),
                peer_capability: self.inner.peer.capability(),
            };
            (status, retired)
        };
        drop(retired);
        Ok(status)
    }

    pub(super) fn lock_state(&self) -> Result<MutexGuard<'_, H2XmuxManagerState<P>>, H2XmuxError> {
        self.inner
            .state
            .lock()
            .map_err(|_| H2XmuxError::StatePoisoned)
    }

    pub(super) fn prune_clients(state: &mut H2XmuxManagerState<P>, now: Instant) -> Vec<Arc<H2XmuxClient<P>>> {
        let mut retired = Vec::new();
        let mut index = 0;
        while let Some(entry) = state.clients.get(index) {
            let remove = if entry.client.is_reusable_at(now) {
                // cMaxReuseTimes limits future logical-session admission. It
                // does not revoke the parent from the session that consumed
                // the final use; that session keeps the pool alive to drain.
                matches!(entry.remaining_uses, Some(0))
            } else {
                entry.client.retire();
                true
            };
            if remove {
                retired.push(state.clients.remove(index).client);
            } else {
                index += 1;
            }
        }
        retired
    }

    pub(super) fn prune_physical_clients(state: &mut H2XmuxManagerState<P>) {
        state
            .physical_clients
            .retain(|client| client.strong_count() > 0);
    }

    pub(super) fn physical_cap_full(&self, state: &mut H2XmuxManagerState<P>) -> bool {
        Self::prune_physical_clients(state);
        let Ok(limit) = usize::try_from(self.inner.policy.max_connections) else {
            return false;
        };
        limit > 0
            && state
                .physical_clients
                .len()
                .saturating_add(state.pending_creations)
                >= limit
    }

    pub(super) fn reserve_new_client(&self, state: &mut H2XmuxManagerState<P>) -> Result<u64, H2XmuxError> {
        if self.physical_cap_full(state) {
            return Err(H2XmuxError::ClientUnavailable);
        }
        if state.pending_creations != 0 {
            return Err(H2XmuxError::ClientUnavailable);
        }
        let id = state.next_client_id;
        state.next_client_id = state
            .next_client_id
            .checked_add(1)
            .ok_or(H2XmuxError::CounterOverflow)?;
        state.pending_creations = state
            .pending_creations
            .checked_add(1)
            .ok_or(H2XmuxError::CounterOverflow)?;
        state.numeric.creation_reservations = state.numeric.creation_reservations.saturating_add(1);
        state.numeric.peak_pending_creations = state
            .numeric
            .peak_pending_creations
            .max(state.pending_creations);
        Ok(id)
    }

    pub(super) fn sample_new_client_plan(
        &self,
        id: u64,
        now: Instant,
    ) -> Result<H2XmuxNewClientPlan, H2XmuxError> {
        let mut random = self
            .inner
            .random
            .lock()
            .map_err(|_| H2XmuxError::StatePoisoned)?;
        let samples = catch_unwind(AssertUnwindSafe(|| {
            Ok::<_, H2XmuxError>((
                self.inner.policy.c_max_reuse_times.sample(&mut **random)?,
                self.inner
                    .policy
                    .h_max_request_times
                    .sample(&mut **random)?,
                self.inner
                    .policy
                    .h_max_reusable_secs
                    .sample(&mut **random)?,
            ))
        }))
        .map_err(|_| H2XmuxError::RandomUnavailable)??;
        let (reuse_times, request_times, reusable_secs) = samples;
        let reusable_until = if reusable_secs > 0 {
            let reusable_secs =
                u64::try_from(reusable_secs).map_err(|_| H2XmuxError::DeadlineOverflow)?;
            Some(
                now.checked_add(Duration::from_secs(reusable_secs))
                    .ok_or(H2XmuxError::DeadlineOverflow)?,
            )
        } else {
            None
        };
        let remaining_requests = if request_times > 0 {
            i64::from(request_times)
        } else {
            UNLIMITED_REQUESTS
        };
        let remaining_uses = if reuse_times > 0 {
            Some(u32::try_from(reuse_times).map_err(|_| H2XmuxError::CounterOverflow)? - 1)
        } else {
            None
        };
        Ok(H2XmuxNewClientPlan {
            id,
            remaining_requests,
            reusable_until,
            remaining_uses,
        })
    }

    pub(super) fn cancel_pending_creation(&self) -> Result<(), H2XmuxError> {
        let result = match self.lock_state() {
            Ok(mut state) => state
                .pending_creations
                .checked_sub(1)
                .map(|pending| state.pending_creations = pending)
                .ok_or(H2XmuxError::StatePoisoned),
            Err(error) => Err(error),
        };
        self.notify_creation();
        result
    }

    pub(super) fn notify_creation(&self) {
        self.inner.creation_ready.notify_all();
        #[cfg(any(
            feature = "experimental-h1-async-client",
            feature = "experimental-h2-async"
        ))]
        self.inner.async_creation_ready.notify_waiters();
    }

    pub(super) fn materialize_new_client(
        &self,
        id: u64,
        now: Instant,
        account_running: bool,
    ) -> Result<Arc<H2XmuxClient<P>>, H2XmuxError> {
        let plan = match self.sample_new_client_plan(id, now) {
            Ok(plan) => plan,
            Err(error) => {
                self.cancel_pending_creation()?;
                return Err(error);
            }
        };
        let pool = {
            let Ok(mut factory) = self.inner.factory.lock() else {
                self.cancel_pending_creation()?;
                return Err(H2XmuxError::StatePoisoned);
            };
            let Ok(pool) = catch_unwind(AssertUnwindSafe(&mut *factory)) else {
                drop(factory);
                self.cancel_pending_creation()?;
                return Err(H2XmuxError::FactoryPanicked);
            };
            pool
        };
        let client = Arc::new(H2XmuxClient {
            id: plan.id,
            pool: Mutex::new(pool),
            running: AtomicUsize::new(0),
            capacity_changed: Arc::clone(&self.inner.capacity_changed),
            inflight_requests: AtomicUsize::new(0),
            max_inflight_requests: self.inner.policy.max_inflight_requests,
            request_budget: Mutex::new(H2XmuxRequestBudget::new(plan.remaining_requests)),
            reusable_until: plan.reusable_until,
            retired: AtomicBool::new(false),
            accounting_fatal: AtomicBool::new(false),
        });
        if account_running && let Err(error) = client.add_running() {
            self.cancel_pending_creation()?;
            return Err(error);
        }

        let registration = match self.lock_state() {
            Ok(mut state) => {
                let pending = state
                    .pending_creations
                    .checked_sub(1)
                    .ok_or(H2XmuxError::StatePoisoned);
                match pending {
                    Ok(pending) => {
                        state.pending_creations = pending;
                        Self::prune_physical_clients(&mut state);
                        state.physical_clients.push(Arc::downgrade(&client));
                        state.numeric.registered_clients =
                            state.numeric.registered_clients.saturating_add(1);
                        state.numeric.peak_live_clients_at_registration = state
                            .numeric
                            .peak_live_clients_at_registration
                            .max(state.physical_clients.len());
                        if !matches!(plan.remaining_uses, Some(0)) {
                            state.clients.push(H2XmuxClientEntry {
                                client: Arc::clone(&client),
                                remaining_uses: plan.remaining_uses,
                            });
                        }
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        self.notify_creation();
        registration?;
        Ok(client)
    }

    /// C1 tiered prototype: true while the least-busy saturated pile stays
    /// below the registered cap (keep piling); false switches to the bounded
    /// wait (or keeps the soft overflow when the knob is off).
    pub(super) fn tiered_piles(
        &self,
        state: &H2XmuxManagerState<P>,
        saturated: &[usize],
        wait_for_capacity: bool,
        account_running: bool,
    ) -> bool {
        match self.inner.tiered_pile_cap {
            Some(_) if !account_running => true,
            Some(pile_cap) if wait_for_capacity => saturated
                .iter()
                .filter_map(|&index| state.clients.get(index))
                .map(|entry| entry.client.running.load(Ordering::Acquire))
                .min()
                .is_some_and(|minimum| minimum < pile_cap),
            _ => false,
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep XMUX parent selection, capacity checks, retirement pruning, and fallback under a single state lock"
    )]
    pub(super) fn select_locked(
        &self,
        state: &mut H2XmuxManagerState<P>,
        now: Instant,
        retired_pending_drop: bool,
        account_running: bool,
        wait_for_capacity: bool,
        required_requests: usize,
    ) -> Result<H2XmuxSelection<P>, H2XmuxError> {
        state.numeric.selection_attempts = state.numeric.selection_attempts.saturating_add(1);
        if state.clients.is_empty() {
            if state.pending_creations != 0 {
                return Ok(H2XmuxSelection::WaitForCreation);
            }
            if retired_pending_drop {
                return Ok(H2XmuxSelection::RetryAfterRetire);
            }
            return self.reserve_new_client(state).map(H2XmuxSelection::Create);
        }

        let concurrency = usize::try_from(self.inner.policy.max_concurrency)
            .ok()
            .filter(|limit| *limit > 0);
        let mut candidates = Vec::new();
        let mut saturated = Vec::new();
        for (index, entry) in state.clients.iter().enumerate() {
            if !entry.client.generic_request_available(now, required_requests)? {
                continue;
            }
            if account_running
                && entry.client.max_inflight_requests != 0
                && entry
                    .client
                    .running
                    .load(Ordering::Acquire)
                    .saturating_add(2)
                    > entry.client.max_inflight_requests
            {
                continue;
            }
            if concurrency.is_none_or(|limit| entry.client.running.load(Ordering::Acquire) < limit)
            {
                candidates.push(index);
            } else {
                saturated.push(index);
            }
        }
        if candidates.is_empty() {
            if state.pending_creations != 0 {
                return Ok(H2XmuxSelection::WaitForCreation);
            }
            if retired_pending_drop {
                return Ok(H2XmuxSelection::RetryAfterRetire);
            }
            if !self.physical_cap_full(state) {
                crate::h2_diag_observe::note_lifecycle_event(
                    "xmux:create",
                    || format!("clients={}", state.clients.len()),
                );
                return self.reserve_new_client(state).map(H2XmuxSelection::Create);
            }
            if saturated.is_empty() {
                crate::h2_diag_observe::note_lifecycle_event(
                    "xmux:unavailable",
                    || format!("clients={}", state.clients.len()),
                );
                return Err(H2XmuxError::ClientUnavailable);
            }
            let tiered = self.tiered_piles(state, &saturated, wait_for_capacity, account_running);
            if !tiered && wait_for_capacity && self.inner.async_wait_for_capacity {
                // Only the Native H2 packet manager opts into this policy.
                // Shared H1 managers retain their original soft overflow.
                // C1 limits new logical admission only; existing upload
                // reselection does not acquire another logical running owner.
                crate::h2_diag_observe::note_lifecycle_event(
                    "xmux:wait_capacity",
                    || format!("clients={};saturated={}", state.clients.len(), saturated.len()),
                );
                return Ok(H2XmuxSelection::WaitForCapacity);
            }
            crate::h2_diag_observe::note_lifecycle_event(
                "xmux:overload_capfull",
                || format!("clients={};saturated={}", state.clients.len(), saturated.len()),
            );
            candidates = saturated;
        }

        // Running owners complete independently of the manager lock. Snapshot
        // each candidate exactly once so a concurrent decrement cannot empty a
        // set selected against an older minimum.
        let mut minimum = usize::MAX;
        let mut least_loaded = Vec::with_capacity(candidates.len());
        for index in candidates {
            let Some(entry) = state.clients.get(index) else {
                continue;
            };
            let running = entry.client.running.load(Ordering::Acquire);
            if running < minimum {
                minimum = running;
                least_loaded.clear();
            }
            if running == minimum {
                least_loaded.push(index);
            }
        }
        if least_loaded.is_empty() {
            return Err(H2XmuxError::ClientUnavailable);
        }
        let offset = state.selection_cursor % least_loaded.len();
        state.selection_cursor = state.selection_cursor.wrapping_add(1);
        let Some(&index) = least_loaded.get(offset) else {
            return Err(H2XmuxError::ClientUnavailable);
        };
        let exhausted = {
            let Some(entry) = state.clients.get_mut(index) else {
                return Err(H2XmuxError::ClientUnavailable);
            };
            if let Some(remaining) = entry.remaining_uses.as_mut() {
                *remaining = remaining
                    .checked_sub(1)
                    .ok_or(H2XmuxError::CounterOverflow)?;
                *remaining == 0
            } else {
                false
            }
        };
        let client = if exhausted {
            state.clients.remove(index).client
        } else {
            let Some(entry) = state.clients.get(index) else {
                return Err(H2XmuxError::ClientUnavailable);
            };
            Arc::clone(&entry.client)
        };
        if account_running {
            match client.add_running() {
                Ok(()) => Ok(H2XmuxSelection::Selected(client)),
                Err(error) => Ok(H2XmuxSelection::Failed(client, error)),
            }
        } else {
            Ok(H2XmuxSelection::Selected(client))
        }
    }

    pub(super) fn select_client(
        &self,
        now: Instant,
        account_running: bool,
    ) -> Result<Arc<H2XmuxClient<P>>, H2XmuxError> {
        self.select_client_for(now, account_running, 1)
    }

    pub(super) fn select_client_for(
        &self,
        now: Instant,
        account_running: bool,
        required_requests: usize,
    ) -> Result<Arc<H2XmuxClient<P>>, H2XmuxError> {
        loop {
            let (decision, retired) = {
                let mut state = self.lock_state()?;
                let retired = Self::prune_clients(&mut state, now);
                let decision = self.select_locked(
                    &mut state,
                    now,
                    !retired.is_empty(),
                    account_running,
                    false,
                    required_requests,
                );
                (decision, retired)
            };
            drop(retired);
            match decision? {
                H2XmuxSelection::Selected(client) => return Ok(client),
                H2XmuxSelection::Failed(client, error) => {
                    drop(client);
                    return Err(error);
                }
                H2XmuxSelection::Create(id) => {
                    return self.materialize_new_client(id, now, account_running);
                }
                H2XmuxSelection::RetryAfterRetire => {}
                H2XmuxSelection::WaitForCreation => {
                    let mut state = self.lock_state()?;
                    while state.pending_creations != 0 {
                        state = self
                            .inner
                            .creation_ready
                            .wait(state)
                            .map_err(|_| H2XmuxError::StatePoisoned)?;
                    }
                }
                // The sync selector never enables capacity waits (it passes
                // wait_for_capacity=false), so this variant cannot arrive here.
                H2XmuxSelection::WaitForCapacity => {
                    return Err(H2XmuxError::ClientUnavailable)
                }
            }
        }
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async fn select_client_async(
        &self,
        account_running: bool,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<Arc<H2XmuxClient<P>>, H2XmuxError> {
        loop {
            if cancellation.is_cancelled() {
                return Err(H2XmuxError::Cancelled);
            }
            let changed = self.inner.async_creation_ready.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            // Capacity wakeups must be enabled before the state lock is taken,
            // or a decrement landing between the check and the wait is missed.
            let capacity = self.inner.capacity_changed.notified();
            tokio::pin!(capacity);
            capacity.as_mut().enable();
            let now = self.inner.clock.now();
            let (decision, retired) = {
                let mut state = self.lock_state()?;
                let retired = Self::prune_clients(&mut state, now);
                let decision = self.select_locked(
                    &mut state,
                    now,
                    !retired.is_empty(),
                    account_running,
                    true,
                    1,
                );
                (decision, retired)
            };
            drop(retired);
            match decision? {
                H2XmuxSelection::Selected(client) => return Ok(client),
                H2XmuxSelection::Failed(client, error) => {
                    drop(client);
                    return Err(error);
                }
                H2XmuxSelection::Create(id) => {
                    return self.materialize_new_client(id, now, account_running);
                }
                H2XmuxSelection::RetryAfterRetire => {}
                H2XmuxSelection::WaitForCreation => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => return Err(H2XmuxError::Cancelled),
                        () = &mut changed => {}
                    }
                }
                H2XmuxSelection::WaitForCapacity => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => return Err(H2XmuxError::Cancelled),
                        () = &mut capacity => {}
                    }
                }
            }
        }
    }

    pub(super) fn acquire_request(
        &self,
        current: &Mutex<Option<Arc<H2XmuxClient<P>>>>,
    ) -> Result<H2XmuxRequestLease<P>, H2XmuxError> {
        let mut current = current.lock().map_err(|_| H2XmuxError::StatePoisoned)?;
        let now = self.inner.clock.now();
        if let Some(client) = current.as_ref()
            && client.try_begin_request(now)?
        {
            return Ok(H2XmuxRequestLease {
                client: Arc::clone(client),
                active: true,
                handoff: None,
            });
        }

        loop {
            let client = self.select_client(now, false)?;
            if client.try_begin_request(now)? {
                *current = Some(Arc::clone(&client));
                return Ok(H2XmuxRequestLease {
                    client,
                    active: true,
                    handoff: None,
                });
            }
            client.retire();
        }
    }

    /// The caller serializes a logical upload's selection with its async mutex.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async fn acquire_request_async(
        &self,
        current: &Mutex<Option<Arc<H2XmuxClient<P>>>>,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<H2XmuxRequestLease<P>, H2XmuxError> {
        if cancellation.is_cancelled() {
            return Err(H2XmuxError::Cancelled);
        }
        {
            let current = current.lock().map_err(|_| H2XmuxError::StatePoisoned)?;
            if let Some(client) = current.as_ref()
                && client.try_begin_request(self.inner.clock.now())?
            {
                return Ok(H2XmuxRequestLease {
                    client: Arc::clone(client),
                    active: true,
                    handoff: None,
                });
            }
        }
        loop {
            let client = self.select_client_async(false, cancellation).await?;
            if cancellation.is_cancelled() {
                return Err(H2XmuxError::Cancelled);
            }
            if client.try_begin_request(self.inner.clock.now())? {
                let request = H2XmuxRequestLease {
                    client: Arc::clone(&client),
                    active: true,
                    handoff: None,
                };
                *current.lock().map_err(|_| H2XmuxError::StatePoisoned)? = Some(client);
                return Ok(request);
            }
            client.retire();
        }
    }

    pub(super) fn consume_continuation_locked(
        &self,
        current: &Arc<H2XmuxClient<P>>,
        continuation: &Arc<H2XmuxContinuationShared<P>>,
        state: &mut H2XmuxContinuationState<P>,
    ) -> Result<H2XmuxContinuationSelection<P>, H2XmuxError> {
        if let Some(reservation) = state.held.as_mut() {
            if !Arc::ptr_eq(&reservation.client, current) {
                return Ok(H2XmuxContinuationSelection::Unavailable);
            }
            if !reservation
                .client
                .try_consume_continuation(self.inner.clock.now())?
            {
                return Ok(H2XmuxContinuationSelection::Unavailable);
            }
            let generation = reservation.generation;
            reservation.active = false;
            let consumed = state.held.take().ok_or(H2XmuxError::StatePoisoned)?;
            state.handoff_generation = Some(generation);
            drop(consumed);
            return Ok(H2XmuxContinuationSelection::Acquired(H2XmuxRequestLease {
                client: Arc::clone(current),
                active: true,
                handoff: Some(H2XmuxHandoffCompletion {
                    shared: Arc::clone(continuation),
                    generation,
                    client: Arc::clone(current),
                    active: true,
                }),
            }));
        }
        Ok(if state.handoff_generation.is_some() {
            H2XmuxContinuationSelection::WaitForHandoff
        } else {
            H2XmuxContinuationSelection::Unavailable
        })
    }

    pub(super) fn try_consume_continuation_request(
        &self,
        current: &Mutex<Option<Arc<H2XmuxClient<P>>>>,
        continuation: &Arc<H2XmuxContinuationShared<P>>,
    ) -> Result<Option<H2XmuxRequestLease<P>>, H2XmuxError> {
        if self.inner.policy.max_connections != 1 {
            return Ok(None);
        }
        let current = current
            .lock()
            .map_err(|_| H2XmuxError::StatePoisoned)?
            .as_ref()
            .map(Arc::clone);
        let Some(current) = current else {
            return Ok(None);
        };
        let mut state = continuation.state.lock().map_err(|_| {
            current.latch_accounting_fatal();
            H2XmuxError::StatePoisoned
        })?;
        loop {
            match self.consume_continuation_locked(&current, continuation, &mut state)? {
                H2XmuxContinuationSelection::Acquired(request) => return Ok(Some(request)),
                H2XmuxContinuationSelection::Unavailable => return Ok(None),
                H2XmuxContinuationSelection::WaitForHandoff => {}
            }
            state = continuation.handoff_ready.wait(state).map_err(|_| {
                current.latch_accounting_fatal();
                H2XmuxError::StatePoisoned
            })?;
        }
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async fn try_consume_continuation_request_async(
        &self,
        current: &Mutex<Option<Arc<H2XmuxClient<P>>>>,
        continuation: &Arc<H2XmuxContinuationShared<P>>,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<Option<H2XmuxRequestLease<P>>, H2XmuxError> {
        if self.inner.policy.max_connections != 1 {
            return Ok(None);
        }
        let current = current
            .lock()
            .map_err(|_| H2XmuxError::StatePoisoned)?
            .as_ref()
            .map(Arc::clone);
        let Some(current) = current else {
            return Ok(None);
        };
        loop {
            if cancellation.is_cancelled() {
                return Err(H2XmuxError::Cancelled);
            }
            let changed = continuation.async_handoff_ready.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let decision = {
                let mut state = continuation.state.lock().map_err(|_| {
                    current.latch_accounting_fatal();
                    H2XmuxError::StatePoisoned
                })?;
                self.consume_continuation_locked(&current, continuation, &mut state)?
            };
            match decision {
                H2XmuxContinuationSelection::Acquired(request) => return Ok(Some(request)),
                H2XmuxContinuationSelection::Unavailable => return Ok(None),
                H2XmuxContinuationSelection::WaitForHandoff => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => return Err(H2XmuxError::Cancelled),
                        () = &mut changed => {}
                    }
                }
            }
        }
    }
}

