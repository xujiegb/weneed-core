// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicUsize, Condvar, H2XmuxClientStatus, H2XmuxError, Instant, Mutex,
    MutexGuard, Ordering, UNLIMITED_REQUESTS,
};

pub(super) struct H2XmuxClient<P>
where
    P: Send + 'static,
{
    pub(super) id: u64,
    pub(super) pool: Mutex<P>,
    pub(super) running: AtomicUsize,
    pub(super) capacity_changed: Arc<tokio::sync::Notify>,
    pub(super) inflight_requests: AtomicUsize,
    pub(super) max_inflight_requests: usize,
    pub(super) request_budget: Mutex<H2XmuxRequestBudget>,
    pub(super) reusable_until: Option<Instant>,
    pub(super) retired: AtomicBool,
    pub(super) accounting_fatal: AtomicBool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct H2XmuxRequestBudget {
    pub(super) remaining: i64,
    pub(super) reserved_continuations: i64,
}

impl H2XmuxRequestBudget {
    pub(super) const fn new(remaining: i64) -> Self {
        Self {
            remaining,
            reserved_continuations: 0,
        }
    }

    pub(super) fn validate(self) -> Result<(), H2XmuxError> {
        if self.remaining == UNLIMITED_REQUESTS && self.reserved_continuations == 0 {
            return Ok(());
        }
        if self.remaining < 0
            || self.reserved_continuations < 0
            || self.reserved_continuations > self.remaining
        {
            return Err(H2XmuxError::CounterOverflow);
        }
        Ok(())
    }

    pub(super) fn generic_available(self) -> Result<bool, H2XmuxError> {
        self.validate()?;
        Ok(self.remaining == UNLIMITED_REQUESTS || self.remaining > self.reserved_continuations)
    }
}

impl<P> H2XmuxClient<P>
where
    P: Send + 'static,
{
    pub(super) fn latch_accounting_fatal(&self) {
        self.accounting_fatal.store(true, Ordering::Release);
        self.retire();
    }

    pub(super) fn lock_request_budget(&self) -> Result<MutexGuard<'_, H2XmuxRequestBudget>, H2XmuxError> {
        self.request_budget.lock().map_err(|_| {
            self.latch_accounting_fatal();
            H2XmuxError::StatePoisoned
        })
    }

    pub(super) fn is_healthy_at(&self, now: Instant) -> bool {
        if self.retired.load(Ordering::Acquire) || self.accounting_fatal.load(Ordering::Acquire) {
            return false;
        }
        if self.reusable_until.is_some_and(|deadline| now > deadline) {
            self.retire();
            return false;
        }
        true
    }

    pub(super) fn is_reusable_at(&self, now: Instant) -> bool {
        if !self.is_healthy_at(now) {
            return false;
        }
        let budget = match self.lock_request_budget() {
            Ok(budget) => *budget,
            Err(_) => return false,
        };
        if budget.validate().is_err() {
            self.latch_accounting_fatal();
            return false;
        }
        budget.remaining != 0
    }

    pub(super) fn generic_request_available(&self, now: Instant, required: usize) -> Result<bool, H2XmuxError> {
        if !self.is_healthy_at(now) {
            return Ok(false);
        }
        let budget = *self.lock_request_budget()?;
        if self.max_inflight_requests != 0
            && self.inflight_requests.load(Ordering::Acquire).saturating_add(required)
                > self.max_inflight_requests
        {
            return Ok(false);
        }
        match budget.generic_available() {
            Ok(available) => Ok(available && (
                budget.remaining == UNLIMITED_REQUESTS
                || budget.remaining - budget.reserved_continuations >= i64::try_from(required)
                    .map_err(|_| H2XmuxError::CounterOverflow)?
            )),
            Err(error) => {
                self.latch_accounting_fatal();
                Err(error)
            }
        }
    }

    pub(super) fn request_capacity_available(&self) -> bool {
        self.max_inflight_requests == 0
            || self.inflight_requests.load(Ordering::Acquire) < self.max_inflight_requests
    }

    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub(super) fn add_running(&self) -> Result<(), H2XmuxError> {
        self.running
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map(|_| ())
            .map_err(|_| {
                self.retire();
                H2XmuxError::CounterOverflow
            })
    }

    pub(super) fn done_running(&self) {
        if self
            .running
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_sub(1)
            })
            .is_err()
        {
            self.retire();
        }
        // Wake any capacity-waiting admissions; they recheck under the lock.
        self.capacity_changed.notify_waiters();
    }

    pub(super) fn try_begin_request(&self, now: Instant) -> Result<bool, H2XmuxError> {
        if !self.is_healthy_at(now) {
            return Ok(false);
        }
        let mut budget = self.lock_request_budget()?;
        if !self.request_capacity_available() {
            return Ok(false);
        }
        if !budget
            .generic_available()
            .inspect_err(|_| self.latch_accounting_fatal())?
        {
            return Ok(false);
        }
        let consumed_budget = budget.remaining != UNLIMITED_REQUESTS;
        if consumed_budget {
            budget.remaining = budget
                .remaining
                .checked_sub(1)
                .ok_or(H2XmuxError::CounterOverflow)?;
        }
        if self
            .inflight_requests
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_err()
        {
            if consumed_budget {
                budget.remaining += 1;
            }
            self.latch_accounting_fatal();
            return Err(H2XmuxError::CounterOverflow);
        }
        if budget.remaining == 0 {
            self.retire();
        }
        Ok(true)
    }

    pub(super) fn try_begin_reliable_initial(&self, now: Instant) -> Result<Option<bool>, H2XmuxError> {
        if !self.is_healthy_at(now) {
            return Ok(None);
        }
        let mut budget = self.lock_request_budget()?;
        if !self.request_capacity_available() {
            return Ok(None);
        }
        budget
            .validate()
            .inspect_err(|_| self.latch_accounting_fatal())?;
        let unlimited = budget.remaining == UNLIMITED_REQUESTS;
        let available = if unlimited {
            i64::MAX
        } else {
            budget.remaining - budget.reserved_continuations
        };
        if available <= 0 || (available == 1 && budget.reserved_continuations > 0) {
            return Ok(None);
        }
        if !unlimited {
            budget.remaining -= 1;
        }
        let protected = !unlimited && available > 1;
        if protected {
            budget.reserved_continuations = budget
                .reserved_continuations
                .checked_add(1)
                .ok_or(H2XmuxError::CounterOverflow)?;
        }
        if self
            .inflight_requests
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_err()
        {
            if !unlimited {
                budget.remaining += 1;
            }
            if protected {
                budget.reserved_continuations -= 1;
            }
            self.latch_accounting_fatal();
            return Err(H2XmuxError::CounterOverflow);
        }
        Ok(Some(protected))
    }

    pub(super) fn try_consume_continuation(&self, now: Instant) -> Result<bool, H2XmuxError> {
        if !self.is_healthy_at(now) {
            return Ok(false);
        }
        let mut budget = self.lock_request_budget()?;
        if !self.request_capacity_available() {
            return Ok(false);
        }
        budget
            .validate()
            .inspect_err(|_| self.latch_accounting_fatal())?;
        if budget.reserved_continuations == 0 || budget.remaining <= 0 {
            return Ok(false);
        }
        budget.reserved_continuations -= 1;
        budget.remaining -= 1;
        if self
            .inflight_requests
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_err()
        {
            budget.reserved_continuations += 1;
            budget.remaining += 1;
            self.latch_accounting_fatal();
            return Err(H2XmuxError::CounterOverflow);
        }
        if budget.remaining == 0 {
            self.retire();
        }
        Ok(true)
    }

    pub(super) fn release_continuation(&self) -> Result<(), H2XmuxError> {
        let mut budget = self.lock_request_budget()?;
        budget
            .validate()
            .inspect_err(|_| self.latch_accounting_fatal())?;
        budget.reserved_continuations =
            budget
                .reserved_continuations
                .checked_sub(1)
                .ok_or_else(|| {
                    self.latch_accounting_fatal();
                    H2XmuxError::CounterOverflow
                })?;
        Ok(())
    }

    pub(super) fn done_request(&self) {
        if self
            .inflight_requests
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_sub(1)
            })
            .is_err()
        {
            self.latch_accounting_fatal();
        }
        self.capacity_changed.notify_waiters();
    }

    pub(super) fn status(&self) -> H2XmuxClientStatus {
        let budget = self.lock_request_budget().map_or(
            H2XmuxRequestBudget {
                remaining: 0,
                reserved_continuations: 0,
            },
            |budget| *budget,
        );
        H2XmuxClientStatus {
            id: self.id,
            running: self.running.load(Ordering::Acquire),
            inflight_requests: self.inflight_requests.load(Ordering::Acquire),
            remaining_requests: u64::try_from(budget.remaining).ok(),
            reserved_continuations: u64::try_from(budget.reserved_continuations).unwrap_or(0),
            reusable_until: self.reusable_until,
            retired: self.retired.load(Ordering::Acquire),
        }
    }
}

pub(super) struct H2XmuxContinuationReservation<P>
where
    P: Send + 'static,
{
    pub(super) generation: u64,
    pub(super) client: Arc<H2XmuxClient<P>>,
    pub(super) active: bool,
}

impl<P> Drop for H2XmuxContinuationReservation<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        if self.active {
            if self.client.release_continuation().is_err() {
                self.client.latch_accounting_fatal();
            }
            self.active = false;
        }
    }
}

pub(super) struct H2XmuxContinuationState<P>
where
    P: Send + 'static,
{
    pub(super) next_generation: u64,
    pub(super) held: Option<H2XmuxContinuationReservation<P>>,
    pub(super) handoff_generation: Option<u64>,
}

impl<P> H2XmuxContinuationState<P>
where
    P: Send + 'static,
{
    pub(super) const fn new() -> Self {
        Self {
            next_generation: 1,
            held: None,
            handoff_generation: None,
        }
    }
}

pub(super) struct H2XmuxContinuationShared<P>
where
    P: Send + 'static,
{
    pub(super) state: Mutex<H2XmuxContinuationState<P>>,
    pub(super) handoff_ready: Condvar,
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async_handoff_ready: tokio::sync::Notify,
}

impl<P> H2XmuxContinuationShared<P>
where
    P: Send + 'static,
{
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(H2XmuxContinuationState::new()),
            handoff_ready: Condvar::new(),
            #[cfg(any(
                feature = "experimental-h1-async-client",
                feature = "experimental-h2-async"
            ))]
            async_handoff_ready: tokio::sync::Notify::new(),
        }
    }

    pub(super) fn notify_handoff(&self) {
        self.handoff_ready.notify_all();
        #[cfg(any(
            feature = "experimental-h1-async-client",
            feature = "experimental-h2-async"
        ))]
        self.async_handoff_ready.notify_waiters();
    }
}

pub struct H2XmuxContinuationOwner<P>
where
    P: Send + 'static,
{
    pub(super) shared: Arc<H2XmuxContinuationShared<P>>,
    pub(super) generation: u64,
    pub(super) client: Arc<H2XmuxClient<P>>,
    pub(super) active: bool,
}

impl<P> H2XmuxContinuationOwner<P>
where
    P: Send + 'static,
{
    pub(super) fn release(&mut self) {
        if !self.active {
            return;
        }
        let reservation = if let Ok(mut state) = self.shared.state.lock() {
            {
                if state
                    .held
                    .as_ref()
                    .is_some_and(|held| held.generation == self.generation)
                {
                    state.held.take()
                } else {
                    None
                }
            }
        } else {
            self.client.latch_accounting_fatal();
            None
        };
        self.active = false;
        drop(reservation);
        self.shared.notify_handoff();
    }
}

pub(super) struct H2XmuxHandoffCompletion<P>
where
    P: Send + 'static,
{
    pub(super) shared: Arc<H2XmuxContinuationShared<P>>,
    pub(super) generation: u64,
    pub(super) client: Arc<H2XmuxClient<P>>,
    pub(super) active: bool,
}

impl<P> Drop for H2XmuxHandoffCompletion<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        match self.shared.state.lock() {
            Ok(mut state) => {
                if state.handoff_generation == Some(self.generation) {
                    state.handoff_generation = None;
                }
            }
            Err(_) => self.client.latch_accounting_fatal(),
        }
        self.active = false;
        self.shared.notify_handoff();
    }
}

impl<P> Drop for H2XmuxContinuationOwner<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        self.release();
    }
}

