// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only observations/loans of original semaphore owners, never fake sessions.
use std::{
    future::Future,
    io,
    pin::pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Instant,
};
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    FrontendActive,
    FrontendHandshake,
    DriverAdmission,
    DriverSession,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Pending,
    Ready,
    Failed,
    Dropped,
    LoanTaken,
    LoanReleaseInvoked,
    LoanReturned,
}
#[derive(Clone, Debug)]
pub struct Event {
    pub kind: Kind,
    pub phase: Phase,
    pub id: u64,
    pub owner: usize,
    pub at: Instant,
    pub deadline: Option<Instant>,
    pub count: usize,
}
#[derive(Default)]
pub struct Probe {
    return_on_drop: Mutex<Option<(Kind, u64, Weak<LoanState>)>>,
    enabled: AtomicBool,
    next: AtomicU64,
    loans: AtomicUsize,
    semaphores: Mutex<Vec<(Kind, Weak<Semaphore>)>>,
    events: Mutex<Vec<Event>>,
    invalid: AtomicBool,
    changed: Notify,
}
impl Probe {
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn install(&self, kind: Kind, sem: &Arc<Semaphore>) {
        let mut slots = self.semaphores.lock().unwrap();
        if slots.iter().any(|(old, _)| *old == kind) {
            self.invalid.store(true, Ordering::Release);
        } else {
            slots.push((kind, Arc::downgrade(sem)));
        }
        drop(slots);
        self.changed.notify_waiters();
    }
    fn semaphore(&self, kind: Kind) -> io::Result<Arc<Semaphore>> {
        self.semaphores
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| *k == kind)
            .and_then(|(_, s)| s.upgrade())
            .ok_or_else(|| io::Error::other("original semaphore not installed/live"))
    }
    fn record(&self, event: Event) {
        let mut events = self.events.lock().unwrap();
        if events.len() == 128 {
            self.invalid.store(true, Ordering::Release);
        } else {
            events.push(event);
        }
        drop(events);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }
    pub fn invalid(&self) -> bool {
        self.invalid.load(Ordering::Acquire)
    }
    pub fn active_loans(&self) -> usize {
        self.loans.load(Ordering::Acquire)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn available(&self, kind: Kind) -> io::Result<usize> {
        Ok(self.semaphore(kind)?.available_permits())
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn installed(&self, kind: Kind, deadline: Instant) -> io::Result<()> {
        tokio::time::timeout_at(deadline.into(), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.semaphore(kind).is_ok() {
                    return;
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| io::Error::other("fixture wait for original semaphore expired"))
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn wait(
        &self,
        kind: Kind,
        phase: Phase,
        after: Instant,
        deadline: Instant,
    ) -> io::Result<Event> {
        tokio::time::timeout_at(deadline.into(), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.invalid() {
                    return Err(io::Error::other("probe overflow/duplicate owner"));
                }
                if let Some(event) = self
                    .snapshot()
                    .into_iter()
                    .find(|e| e.kind == kind && e.phase == phase && e.at >= after)
                {
                    return Ok(event);
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| io::Error::other("fixture wait for original permit event expired"))?
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn wait_count(
        &self,
        kind: Kind,
        phase: Phase,
        count: usize,
        deadline: Instant,
    ) -> io::Result<()> {
        tokio::time::timeout_at(deadline.into(), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.invalid() {
                    return Err(io::Error::other("probe overflow/duplicate owner"));
                }
                if self
                    .snapshot()
                    .iter()
                    .filter(|e| e.kind == kind && e.phase == phase)
                    .count()
                    == count
                {
                    return Ok(());
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| io::Error::other("fixture permit population wait expired"))?
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn loan_available(self: &Arc<Self>, kind: Kind) -> io::Result<Loan> {
        self.enable();
        let semaphore = self.semaphore(kind)?;
        let count = semaphore.available_permits();
        if count == 0 {
            return Err(io::Error::other("no original free permits to loan"));
        }
        let owner = Arc::as_ptr(&semaphore) as usize;
        let permit = semaphore
            .clone()
            .try_acquire_many_owned(u32::try_from(count).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.loans.fetch_add(count, Ordering::AcqRel);
        self.record(Event {
            kind,
            phase: Phase::LoanTaken,
            id,
            owner,
            at: Instant::now(),
            deadline: None,
            count,
        });
        Ok(Loan {
            count,
            state: Arc::new(LoanState {
                probe: self.clone(),
                kind,
                id,
                owner,
                count,
                permit: Mutex::new(Some(permit)),
            }),
        })
    }
}
pub struct Loan {
    pub count: usize,
    state: Arc<LoanState>,
}
impl Loan {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn return_after_original_wait_drop(&self, wait: &Event) -> io::Result<()> {
        if wait.kind != self.state.kind
            || wait.owner != self.state.owner
            || wait.phase != Phase::Pending
            || wait.count != 1
        {
            return Err(io::Error::other(
                "loan cleanup must bind its original pending owner",
            ));
        }
        let mut slot = self.state.probe.return_on_drop.lock().unwrap();
        if slot.is_some() {
            return Err(io::Error::other("loan cleanup already bound"));
        }
        *slot = Some((wait.kind, wait.id, Arc::downgrade(&self.state)));
        Ok(())
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        self.state.release();
    }
}
struct LoanState {
    probe: Arc<Probe>,
    kind: Kind,
    id: u64,
    owner: usize,
    count: usize,
    permit: Mutex<Option<OwnedSemaphorePermit>>,
}
impl LoanState {
    fn release(&self) {
        let permit = self.permit.lock().unwrap().take();
        let Some(permit) = permit else {
            return;
        };
        self.probe.record(Event {
            kind: self.kind,
            phase: Phase::LoanReleaseInvoked,
            id: self.id,
            owner: self.owner,
            at: Instant::now(),
            deadline: None,
            count: self.count,
        });
        drop(permit);
        self.probe.loans.fetch_sub(self.count, Ordering::AcqRel);
        self.probe.record(Event {
            kind: self.kind,
            phase: Phase::LoanReturned,
            id: self.id,
            owner: self.owner,
            at: Instant::now(),
            deadline: None,
            count: self.count,
        });
    }
}
struct WaitGuard {
    probe: Arc<Probe>,
    kind: Kind,
    id: u64,
    owner: usize,
    deadline: Option<Instant>,
    pending: bool,
    finished: bool,
}
impl WaitGuard {
    fn record(&self, phase: Phase) {
        self.probe.record(Event {
            kind: self.kind,
            phase,
            id: self.id,
            owner: self.owner,
            at: Instant::now(),
            deadline: self.deadline,
            count: 1,
        });
    }
}
impl Drop for WaitGuard {
    fn drop(&mut self) {
        if !self.finished && self.pending {
            self.record(Phase::Dropped);
            let loan = {
                let mut slot = self.probe.return_on_drop.lock().unwrap();
                if slot
                    .as_ref()
                    .is_some_and(|(kind, id, _)| *kind == self.kind && *id == self.id)
                {
                    slot.take().and_then(|(_, _, loan)| loan.upgrade())
                } else {
                    None
                }
            };
            // Original wait was already dropped; no test mutex is held while
            // returning real permits and waking original semaphore waiters.
            if let Some(loan) = loan {
                loan.release();
            }
        }
    }
}
/// # Errors
///
/// Returns `AcquireError` if validation, state transition, or transport execution fails.
pub async fn acquire(
    probe: Option<Arc<Probe>>,
    kind: Kind,
    deadline: Option<Instant>,
    semaphore: Arc<Semaphore>,
) -> Result<OwnedSemaphorePermit, AcquireError> {
    let probe = probe.filter(|p| p.enabled.load(Ordering::Acquire));
    let Some(probe) = probe else {
        return semaphore.acquire_owned().await;
    };
    let mut guard = WaitGuard {
        id: probe.next.fetch_add(1, Ordering::Relaxed),
        owner: Arc::as_ptr(&semaphore) as usize,
        probe,
        kind,
        deadline,
        pending: false,
        finished: false,
    };
    let mut future = pin!(semaphore.acquire_owned());
    std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            if !guard.pending {
                guard.pending = true;
                guard.record(Phase::Pending);
            }
            Poll::Pending
        }
        Poll::Ready(result) => {
            guard.finished = true;
            guard.record(if result.is_ok() {
                Phase::Ready
            } else {
                Phase::Failed
            });
            Poll::Ready(result)
        }
    })
    .await
}

#[cfg(test)]
mod controls {
    use super::*;
    #[tokio::test(flavor = "current_thread")]
    async fn original_wait_release_and_loan_return_are_once_and_keep_identity() {
        let probe = Arc::new(Probe::default());
        let semaphore = Arc::new(Semaphore::new(2));
        probe.install(Kind::DriverAdmission, &semaphore);
        let loan = probe.loan_available(Kind::DriverAdmission).unwrap();
        let began = Instant::now();
        let deadline = began + std::time::Duration::from_secs(1);
        let task = tokio::spawn(acquire(
            Some(probe.clone()),
            Kind::DriverAdmission,
            Some(deadline),
            semaphore.clone(),
        ));
        let pending = probe
            .wait(Kind::DriverAdmission, Phase::Pending, began, deadline)
            .await
            .unwrap();
        drop(loan);
        let permit = task.await.unwrap().unwrap();
        let ready = probe
            .wait(Kind::DriverAdmission, Phase::Ready, pending.at, deadline)
            .await
            .unwrap();
        assert_eq!(
            (pending.id, pending.owner, pending.deadline),
            (ready.id, ready.owner, ready.deadline)
        );
        drop(permit);
        assert_eq!(semaphore.available_permits(), 2);
        assert_eq!(probe.active_loans(), 0);
        assert_eq!(
            probe
                .snapshot()
                .iter()
                .filter(|e| e.phase == Phase::LoanReturned)
                .count(),
            1
        );
        assert!(!probe.invalid());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn actual_wait_drop_returns_bound_fixture_loan_before_owner_snapshot() {
        let probe = Arc::new(Probe::default());
        let semaphore = Arc::new(Semaphore::new(2));
        probe.install(Kind::DriverSession, &semaphore);
        let loan = probe.loan_available(Kind::DriverSession).unwrap();
        let began = Instant::now();
        let deadline = began + std::time::Duration::from_secs(1);
        let task = tokio::spawn(acquire(
            Some(probe.clone()),
            Kind::DriverSession,
            None,
            semaphore.clone(),
        ));
        let pending = probe
            .wait(Kind::DriverSession, Phase::Pending, began, deadline)
            .await
            .unwrap();
        loan.return_after_original_wait_drop(&pending).unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(probe.active_loans(), 0);
        assert_eq!(semaphore.available_permits(), 2);
        drop(loan);
        assert_eq!(
            probe
                .snapshot()
                .iter()
                .filter(|e| e.phase == Phase::LoanReturned)
                .count(),
            1
        );
        assert!(
            !probe
                .snapshot()
                .iter()
                .any(|e| e.id == pending.id && e.phase == Phase::Ready)
        );
        assert!(pending.deadline.is_none());
        assert!(!probe.invalid());
    }
}
