// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACK_SLOW_PROBE_CONCURRENCY, ACK_SLOW_PROBE_START_INTERVAL, ACK_WORKER_CAPACITY, Arc,
    AtomicUsize, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_REUSABLE_SECS, DEFAULT_MIN_CONCURRENCY, DEFAULT_MIN_REQUESTS,
    DEFAULT_MIN_REUSABLE_SECS, Duration, Error, Instant, Int32Range, Mutex, Ordering,
    PacketAckCapability, PacketDriveError, PacketRequestBuildError, PacketRequestRandom,
    PacketRequestRandomError, Presence, VecDeque, XmuxPlan, fmt,
};

pub struct H2XmuxAckWorkerBudget {
    pub(super) capacity: usize,
    pub(super) active: AtomicUsize,
}

impl Default for H2XmuxAckWorkerBudget {
    fn default() -> Self {
        Self::new(ACK_WORKER_CAPACITY)
    }
}

impl H2XmuxAckWorkerBudget {
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            active: AtomicUsize::new(0),
        }
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<H2XmuxAckWorkerPermit> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.capacity {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(H2XmuxAckWorkerPermit {
                        budget: Arc::clone(self),
                        active: true,
                    });
                }
                Err(observed) => active = observed,
            }
        }
    }

    #[cfg(test)]
    pub(super) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

pub struct H2XmuxAckWorkerPermit {
    pub(super) budget: Arc<H2XmuxAckWorkerBudget>,
    pub(super) active: bool,
}

impl Drop for H2XmuxAckWorkerPermit {
    fn drop(&mut self) {
        if self.active {
            let previous = self.budget.active.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(previous > 0);
            self.active = false;
        }
    }
}

pub(super) struct H2XmuxAckSlowProbeLimiterState {
    pub(super) waiting: VecDeque<u64>,
    pub(super) next_ticket: u64,
    pub(super) active: usize,
    pub(super) next_start: Option<Instant>,
    pub(super) peak_active: usize,
    pub(super) starts: u64,
    pub(super) cancellations: u64,
}

/// Manager-scoped concurrency and start-rate budget for parked ACK probes.
///
/// Registration is FIFO. Admission is non-blocking so a parked session holds
/// no parent, transport, request lease, or controller lock while it waits.
pub struct H2XmuxAckSlowProbeLimiter {
    pub(super) capacity: usize,
    pub(super) interval: Duration,
    pub(super) state: Mutex<H2XmuxAckSlowProbeLimiterState>,
}

impl Default for H2XmuxAckSlowProbeLimiter {
    fn default() -> Self {
        Self::new(ACK_SLOW_PROBE_CONCURRENCY, ACK_SLOW_PROBE_START_INTERVAL)
    }
}

impl H2XmuxAckSlowProbeLimiter {
    #[must_use]
    pub fn new(capacity: usize, interval: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            interval,
            state: Mutex::new(H2XmuxAckSlowProbeLimiterState {
                waiting: VecDeque::new(),
                next_ticket: 1,
                active: 0,
                next_start: None,
                peak_active: 0,
                starts: 0,
                cancellations: 0,
            }),
        }
    }

    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    pub fn register(self: &Arc<Self>) -> Result<H2XmuxAckSlowProbeTicket, H2XmuxError> {
        let mut state = self.state.lock().map_err(|_| H2XmuxError::StatePoisoned)?;
        let ticket = state.next_ticket;
        state.next_ticket = state
            .next_ticket
            .checked_add(1)
            .ok_or(H2XmuxError::CounterOverflow)?;
        state.waiting.push_back(ticket);
        Ok(H2XmuxAckSlowProbeTicket {
            limiter: Arc::clone(self),
            ticket,
            waiting: true,
        })
    }

    pub(super) fn try_acquire_at(
        self: &Arc<Self>,
        ticket: u64,
        now: Instant,
    ) -> Result<Option<H2XmuxAckSlowProbePermit>, H2XmuxError> {
        let mut state = self.state.lock().map_err(|_| H2XmuxError::StatePoisoned)?;
        if state.waiting.front().copied() != Some(ticket)
            || state.active >= self.capacity
            || state.next_start.is_some_and(|next| now < next)
        {
            return Ok(None);
        }
        let popped = state.waiting.pop_front();
        debug_assert_eq!(popped, Some(ticket));
        state.active += 1;
        state.peak_active = state.peak_active.max(state.active);
        state.starts = state.starts.saturating_add(1);
        state.next_start = now.checked_add(self.interval).or(Some(now));
        Ok(Some(H2XmuxAckSlowProbePermit {
            limiter: Arc::clone(self),
            active: true,
        }))
    }

    pub(super) fn cancel(&self, ticket: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(index) = state.waiting.iter().position(|queued| *queued == ticket) {
            state.waiting.remove(index);
            state.cancellations = state.cancellations.saturating_add(1);
        }
    }

    #[cfg(test)]
    pub(super) fn stats(&self) -> (usize, usize, usize, u64, u64) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            state.waiting.len(),
            state.active,
            state.peak_active,
            state.starts,
            state.cancellations,
        )
    }
}

pub struct H2XmuxAckSlowProbeTicket {
    pub(super) limiter: Arc<H2XmuxAckSlowProbeLimiter>,
    pub(super) ticket: u64,
    pub(super) waiting: bool,
}

impl H2XmuxAckSlowProbeTicket {
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    pub fn try_acquire(&mut self) -> Result<Option<H2XmuxAckSlowProbePermit>, H2XmuxError> {
        let permit = self.limiter.try_acquire_at(self.ticket, Instant::now())?;
        if permit.is_some() {
            self.waiting = false;
        }
        Ok(permit)
    }

    #[cfg(test)]
    pub(super) fn try_acquire_at(
        &mut self,
        now: Instant,
    ) -> Result<Option<H2XmuxAckSlowProbePermit>, H2XmuxError> {
        let permit = self.limiter.try_acquire_at(self.ticket, now)?;
        if permit.is_some() {
            self.waiting = false;
        }
        Ok(permit)
    }
}

impl Drop for H2XmuxAckSlowProbeTicket {
    fn drop(&mut self) {
        if self.waiting {
            self.limiter.cancel(self.ticket);
            self.waiting = false;
        }
    }
}

pub struct H2XmuxAckSlowProbePermit {
    pub(super) limiter: Arc<H2XmuxAckSlowProbeLimiter>,
    pub(super) active: bool,
}

impl Drop for H2XmuxAckSlowProbePermit {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .limiter
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.active = state.active.saturating_sub(1);
            self.active = false;
        }
    }
}

/// Narrow entropy boundary used by XMUX policy sampling.
///
/// The blanket implementation lets the existing packet-request entropy source
/// drive both policies without making XMUX depend on padding generation.
pub trait XmuxRandom {
    /// # Errors
    ///
    /// Returns an entropy error when an unbiased inclusive sample is not
    /// available.
    fn sample_inclusive(&mut self, from: i32, to: i32) -> Result<i32, PacketRequestRandomError>;
}

impl<R> XmuxRandom for R
where
    R: PacketRequestRandom + ?Sized,
{
    fn sample_inclusive(&mut self, from: i32, to: i32) -> Result<i32, PacketRequestRandomError> {
        PacketRequestRandom::sample_inclusive(self, from, to)
    }
}

/// Injectable monotonic clock for lazy XMUX retirement.
pub trait XmuxClock: Send + Sync {
    #[must_use]
    fn now(&self) -> Instant;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemXmuxClock;

impl XmuxClock for SystemXmuxClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2XmuxError {
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    Cancelled,
    RandomUnavailable,
    RandomSampleOutOfRange,
    StatePoisoned,
    ClientUnavailable,
    FactoryPanicked,
    CounterOverflow,
    DeadlineOverflow,
    RequestPlan(PacketRequestBuildError),
}

impl fmt::Display for H2XmuxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(any(
                feature = "experimental-h1-async-client",
                feature = "experimental-h2-async"
            ))]
            Self::Cancelled => formatter.write_str("XMUX request was cancelled"),
            Self::RandomUnavailable => formatter.write_str("XMUX entropy is unavailable"),
            Self::RandomSampleOutOfRange => {
                formatter.write_str("XMUX entropy source returned an out-of-range value")
            }
            Self::StatePoisoned => formatter.write_str("XMUX state is poisoned"),
            Self::ClientUnavailable => {
                formatter.write_str("XMUX admission client is no longer available")
            }
            Self::FactoryPanicked => formatter.write_str("XMUX parent factory panicked"),
            Self::CounterOverflow => formatter.write_str("XMUX counter overflow"),
            Self::DeadlineOverflow => formatter.write_str("XMUX reusable deadline overflow"),
            Self::RequestPlan(error) => write!(formatter, "packet-up request plan failed: {error}"),
        }
    }
}

impl Error for H2XmuxError {}

impl From<PacketRequestBuildError> for H2XmuxError {
    fn from(error: PacketRequestBuildError) -> Self {
        Self::RequestPlan(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2XmuxOperationError {
    Xmux(H2XmuxError),
    Drive(PacketDriveError),
}

impl fmt::Display for H2XmuxOperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xmux(error) => write!(formatter, "XMUX operation failed: {error}"),
            Self::Drive(error) => write!(formatter, "packet-up operation failed: {error}"),
        }
    }
}

impl Error for H2XmuxOperationError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SampleRange {
    pub(super) from: i32,
    pub(super) to: i32,
    pub(super) inclusive: bool,
}

impl SampleRange {
    pub(super) const ZERO: Self = Self::new(0, 0);

    pub(super) const fn new(from: i32, to: i32) -> Self {
        Self {
            from,
            to,
            inclusive: false,
        }
    }

    pub(super) const fn from_config(range: Int32Range) -> Self {
        Self {
            from: range.from(),
            to: range.to(),
            inclusive: false,
        }
    }

    pub(super) fn from_native(range: weneed_config_adapter::NativeXmuxRange) -> Result<Self, H2XmuxError> {
        let (min, max) = range.bounds();
        Ok(Self {
            from: i32::try_from(min).map_err(|_| H2XmuxError::RandomSampleOutOfRange)?,
            to: i32::try_from(max).map_err(|_| H2XmuxError::RandomSampleOutOfRange)?,
            inclusive: true,
        })
    }

    pub(super) fn sample<R: XmuxRandom + ?Sized>(self, random: &mut R) -> Result<i32, H2XmuxError> {
        if self.from == self.to {
            return Ok(self.from);
        }
        if self.from > self.to {
            return Err(H2XmuxError::RandomSampleOutOfRange);
        }
        let inclusive_upper = if self.inclusive { self.to } else { self.to - 1 };
        let sampled = random
            .sample_inclusive(self.from, inclusive_upper)
            .map_err(|_| H2XmuxError::RandomUnavailable)?;
        if sampled < self.from || sampled > inclusive_upper {
            return Err(H2XmuxError::RandomSampleOutOfRange);
        }
        Ok(sampled)
    }
}

pub(super) fn configured_range(value: &Presence<Int32Range>, omitted: SampleRange) -> SampleRange {
    match value {
        Presence::Omitted => omitted,
        Presence::Present(range) => SampleRange::from_config(*range),
    }
}

pub(super) fn configured_topology_range(value: &Presence<Int32Range>, automatic: SampleRange) -> SampleRange {
    match value {
        Presence::Omitted => automatic,
        Presence::Present(range) if range.from() == 0 && range.to() <= 1 => automatic,
        Presence::Present(range) => SampleRange::from_config(*range),
    }
}

/// H2-only effective XMUX policy.
///
/// Omitted and explicit-zero topology fields use the legacy Xray automatic H2
/// policy. Request-count and lifetime defaults are applied independently only
/// when their fields are omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2XmuxPolicy {
    pub(super) max_concurrency: i32,
    pub(super) max_connections: i32,
    pub(super) c_max_reuse_times: SampleRange,
    pub(super) h_max_request_times: SampleRange,
    pub(super) h_max_reusable_secs: SampleRange,
    pub(super) h_keep_alive_period: i64,
    pub(super) max_inflight_requests: usize,
}

#[derive(Clone, Copy)]
pub(super) enum XmuxExecution {
    Historical,
    Core(Option<(weneed_config_adapter::NativeXmuxPlan, u32)>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2XmuxClientStatus {
    pub(super) id: u64,
    pub(super) running: usize,
    pub(super) inflight_requests: usize,
    pub(super) remaining_requests: Option<u64>,
    pub(super) reserved_continuations: u64,
    pub(super) reusable_until: Option<Instant>,
    pub(super) retired: bool,
}

impl H2XmuxClientStatus {
    #[must_use]
    pub const fn id(self) -> u64 {
        self.id
    }

    #[must_use]
    pub const fn running(self) -> usize {
        self.running
    }

    #[must_use]
    pub const fn inflight_requests(self) -> usize {
        self.inflight_requests
    }

    /// `None` means no request-count limit.
    #[must_use]
    pub const fn remaining_requests(self) -> Option<u64> {
        self.remaining_requests
    }

    #[must_use]
    pub const fn reserved_continuations(self) -> u64 {
        self.reserved_continuations
    }

    #[must_use]
    pub const fn reusable_until(self) -> Option<Instant> {
        self.reusable_until
    }

    #[must_use]
    pub const fn retired(self) -> bool {
        self.retired
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H2XmuxManagerStatus {
    pub(super) policy: H2XmuxPolicy,
    pub(super) clients: Vec<H2XmuxClientStatus>,
    pub(super) physical_clients: usize,
    pub(super) peer_capability: PacketAckCapability,
}

impl H2XmuxManagerStatus {
    #[must_use]
    pub const fn policy(&self) -> H2XmuxPolicy {
        self.policy
    }

    #[must_use]
    pub fn clients(&self) -> &[H2XmuxClientStatus] {
        &self.clients
    }

    /// Counts every live physical parent, including a retired parent still
    /// draining through a logical session or request lease.
    #[must_use]
    pub const fn physical_clients(&self) -> usize {
        self.physical_clients
    }

    #[must_use]
    pub const fn peer_capability(&self) -> PacketAckCapability {
        self.peer_capability
    }
}

impl H2XmuxPolicy {
    /// Resolves manager-wide topology samples while retaining per-parent
    /// request, age, and reuse ranges for sampling at parent creation.
    ///
    /// # Errors
    ///
    /// Returns an entropy or range error when effective policy cannot be
    /// sampled without bias.
    pub fn resolve<R: XmuxRandom + ?Sized>(
        source: &XmuxPlan,
        random: &mut R,
    ) -> Result<Self, H2XmuxError> {
        let max_concurrency = configured_topology_range(
            source.max_concurrency(),
            SampleRange::new(DEFAULT_MIN_CONCURRENCY, DEFAULT_MAX_CONCURRENCY),
        )
        .sample(random)?;
        let max_connections = configured_topology_range(
            source.max_connections(),
            SampleRange::new(DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS),
        )
        .sample(random)?;

        Ok(Self {
            max_concurrency,
            max_connections,
            c_max_reuse_times: configured_range(source.c_max_reuse_times(), SampleRange::ZERO),
            h_max_request_times: configured_range(
                source.h_max_request_times(),
                SampleRange::new(DEFAULT_MIN_REQUESTS, DEFAULT_MAX_REQUESTS),
            ),
            h_max_reusable_secs: configured_range(
                source.h_max_reusable_secs(),
                SampleRange::new(DEFAULT_MIN_REUSABLE_SECS, DEFAULT_MAX_REUSABLE_SECS),
            ),
            h_keep_alive_period: source.h_keep_alive_period(),
            max_inflight_requests: 0,
        })
    }

    pub(super) fn native<R: XmuxRandom + ?Sized>(
        source: weneed_config_adapter::NativeXmuxPlan,
        capacity: u32,
        random: &mut R,
    ) -> Result<Self, H2XmuxError> {
        let max_inflight_requests = match source.capacity {
            weneed_config_adapter::NativeXmuxCapacity::Multiplexed {
                max_streams_per_connection,
                ..
            } => max_streams_per_connection as usize,
            weneed_config_adapter::NativeXmuxCapacity::H1 {
                max_connections_per_entry,
                ..
            } => max_connections_per_entry as usize,
        };
        Ok(Self {
            max_concurrency: SampleRange::from_native(source.scale_up_streams)?.sample(random)?,
            max_connections: i32::try_from(capacity).map_err(|_| H2XmuxError::CounterOverflow)?,
            c_max_reuse_times: SampleRange::from_native(source.max_reuse_times)?,
            h_max_request_times: SampleRange::from_native(source.max_requests)?,
            h_max_reusable_secs: SampleRange::from_native(source.max_reusable_secs)?,
            h_keep_alive_period: i64::from(source.keep_alive_secs),
            max_inflight_requests,
        })
    }

    #[must_use]
    pub const fn max_concurrency(self) -> i32 {
        self.max_concurrency
    }

    #[must_use]
    pub const fn max_connections(self) -> i32 {
        self.max_connections
    }

    #[must_use]
    pub const fn h_keep_alive_period(self) -> i64 {
        self.h_keep_alive_period
    }
}

