// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Qualification-only observations of the real H1 ACK/controller path.
//!
//! A caller allocates a bounded run and one explicit session handle before
//! establishment. Native tasks carry that handle explicitly. The optional
//! synchronous scope is only a construction seam on a dedicated calling
//! thread; `AckWorker` and HTTP execution must capture/retain its handle rather
//! than infer ownership from a worker name. This module performs no I/O and
//! never changes a controller decision, deadline, timer or cancellation token.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::CancellationToken;

const MAX_SESSIONS: usize = 2048;
const MAX_PERIODS: usize = 1024;
const MAX_EVENTS_PER_SESSION: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1AckQualificationCause {
    Initial,
    Periodic,
    Progress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1AckQualificationEventKind {
    Ready,
    UploadStarted,
    Decision,
    HttpExecutionBegin,
    FirstWriteCompleted,
    FlushCompleted,
    ResponseReady,
    ControllerApplied,
    ControllerRejected,
    BusinessEof,
    CloseInvoked,
    CancellationInvoked,
    CancellationReturned,
    AckTaskFinished,
    SessionFinished,
    FrontendPacketCloseStarted,
    FrontendPacketCloseFinished,
    FrontendReadEnded,
    ReadCancellationSource,
    FrontendIoReturned,
    FrontendTermination,
}

#[derive(Clone, Debug)]
pub struct H1AckQualificationEvent {
    pub kind: H1AckQualificationEventKind,
    pub at: Instant,
    pub operation: Option<u64>,
    pub generation: Option<u64>,
    pub offset: Option<u64>,
    pub bytes: Option<usize>,
    /// Bounded, caller-supplied controller/outcome description; never a payload.
    pub detail: String,
}

impl H1AckQualificationEvent {
    #[must_use]
    pub fn new(kind: H1AckQualificationEventKind, at: Instant) -> Self {
        Self {
            kind,
            at,
            operation: None,
            generation: None,
            offset: None,
            bytes: None,
            detail: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct H1AckQualificationWait {
    pub id: u64,
    pub registered: Instant,
    pub planned: Instant,
}

#[derive(Clone, Copy, Debug)]
pub struct H1AckQualificationPeriod {
    pub wait: H1AckQualificationWait,
    pub check_started: Instant,
    pub check_finished: Option<Instant>,
}

#[derive(Clone, Debug)]
pub struct H1AckQualificationSessionSnapshot {
    pub sequence: usize,
    pub protocol_session_id: Option<String>,
    pub ready: bool,
    pub ack_alive: bool,
    pub waits_registered: u64,
    pub periodic_checks: usize,
    pub initial_checks: usize,
    pub progress_checks: usize,
    pub extra_periods: usize,
    pub event_overflow: usize,
    pub invalid_transitions: usize,
    pub periods: Vec<H1AckQualificationPeriod>,
    pub events: Vec<H1AckQualificationEvent>,
}

#[derive(Clone, Debug)]
pub struct H1AckQualificationSnapshot {
    pub expected_sessions: usize,
    pub periods_per_session: usize,
    pub ready_sessions: usize,
    pub steady_started: Option<Instant>,
    pub steady_deadline: Option<Instant>,
    pub steady_finished: Option<Instant>,
    pub sessions: Vec<H1AckQualificationSessionSnapshot>,
}

struct Window {
    expected: usize,
    periods: usize,
    event_capacity: usize,
    ready: AtomicUsize,
    ready_changed: watch::Sender<usize>,
    steady: OnceLock<WindowBounds>,
    steady_finished: OnceLock<Instant>,
}

struct WindowBounds {
    started: Instant,
    deadline: Instant,
}

struct RunInner {
    window: Arc<Window>,
    sessions: Mutex<BTreeMap<usize, Arc<SessionInner>>>,
}

struct SessionInner {
    sequence: usize,
    run: Arc<Window>,
    state: Mutex<SessionState>,
    changed: Condvar,
    latest: watch::Sender<Option<H1AckQualificationWait>>,
    #[cfg(any(test, feature = "test-support"))]
    registration_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

struct SessionState {
    protocol_session_id: Option<String>,
    ready: bool,
    ack_alive: bool,
    next_wait: u64,
    active_wait: Option<H1AckQualificationWait>,
    periodic_checks: usize,
    initial_checks: usize,
    progress_checks: usize,
    extra_periods: usize,
    event_overflow: usize,
    invalid_transitions: usize,
    periods: Vec<H1AckQualificationPeriod>,
    events: Vec<H1AckQualificationEvent>,
}

impl SessionInner {
    fn state(&self) -> MutexGuard<'_, SessionState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Run owner. Snapshot collection happens after all observed owners terminate.
#[derive(Clone)]
pub struct H1AckQualification {
    inner: Arc<RunInner>,
}

impl H1AckQualification {
    /// # Errors
    /// Rejects zero or excessive session, period and event capacities.
    pub fn new(
        expected_sessions: usize,
        periods_per_session: usize,
        event_capacity: usize,
    ) -> io::Result<Self> {
        if !(1..=MAX_SESSIONS).contains(&expected_sessions)
            || !(1..=MAX_PERIODS).contains(&periods_per_session)
            || !(1..=MAX_EVENTS_PER_SESSION).contains(&event_capacity)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ACK qualification bounds are invalid",
            ));
        }
        let (ready_changed, _) = watch::channel(0);
        Ok(Self {
            inner: Arc::new(RunInner {
                window: Arc::new(Window {
                    expected: expected_sessions,
                    periods: periods_per_session,
                    event_capacity,
                    ready: AtomicUsize::new(0),
                    ready_changed,
                    steady: OnceLock::new(),
                    steady_finished: OnceLock::new(),
                }),
                sessions: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// # Errors
    /// Rejects duplicate identities and registrations beyond this run's capacity.
    pub fn session(&self, sequence: usize) -> io::Result<H1AckQualificationSession> {
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sessions.len() >= self.inner.window.expected || sessions.contains_key(&sequence) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ACK qualification session is duplicate or over capacity",
            ));
        }
        let (latest, _) = watch::channel(None);
        let inner = Arc::new(SessionInner {
            sequence,
            run: Arc::clone(&self.inner.window),
            changed: Condvar::new(),
            latest,
            #[cfg(any(test, feature = "test-support"))]
            registration_hook: Mutex::new(None),
            state: Mutex::new(SessionState {
                protocol_session_id: None,
                ready: false,
                ack_alive: false,
                next_wait: 0,
                active_wait: None,
                periodic_checks: 0,
                initial_checks: 0,
                progress_checks: 0,
                extra_periods: 0,
                event_overflow: 0,
                invalid_transitions: 0,
                periods: Vec::with_capacity(self.inner.window.periods),
                events: Vec::with_capacity(self.inner.window.event_capacity),
            }),
        });
        sessions.insert(sequence, Arc::clone(&inner));
        Ok(H1AckQualificationSession { inner })
    }

    /// # Errors
    /// Returns cancellation or a closed observation channel.
    pub async fn all_ready(&self, cancellation: &CancellationToken) -> io::Result<()> {
        let mut receiver = self.inner.window.ready_changed.subscribe();
        while *receiver.borrow_and_update() != self.inner.window.expected {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(cancelled()),
                result = receiver.changed() => result.map_err(io::Error::other)?,
            }
        }
        Ok(())
    }

    /// # Errors
    /// Rejects a second window and a cohort that has not entirely reached READY.
    pub fn start_steady(&self, at: Instant, duration: Duration) -> io::Result<()> {
        if self.inner.window.ready.load(Ordering::Acquire) != self.inner.window.expected {
            return Err(io::Error::other(
                "ACK steady window requires every expected READY",
            ));
        }
        let deadline = at
            .checked_add(duration)
            .ok_or_else(|| io::Error::other("ACK steady deadline overflowed"))?;
        self.inner
            .window
            .steady
            .set(WindowBounds {
                started: at,
                deadline,
            })
            .map_err(|_| io::Error::other("ACK steady window already started"))
    }

    /// # Errors
    /// Rejects an absent start, reversed times or a second terminal boundary.
    pub fn finish_steady(&self, at: Instant) -> io::Result<()> {
        let Some(bounds) = self.inner.window.steady.get() else {
            return Err(io::Error::other("ACK steady window never started"));
        };
        if at < bounds.started {
            return Err(io::Error::other("ACK steady window ended before its start"));
        }
        self.inner
            .window
            .steady_finished
            .set(at)
            .map_err(|_| io::Error::other("ACK steady window already finished"))
    }

    #[must_use]
    pub fn snapshot(&self) -> H1AckQualificationSnapshot {
        let sessions = self.session_handles();
        H1AckQualificationSnapshot {
            expected_sessions: self.inner.window.expected,
            periods_per_session: self.inner.window.periods,
            ready_sessions: self.inner.window.ready.load(Ordering::Acquire),
            steady_started: self.inner.window.steady.get().map(|bounds| bounds.started),
            steady_deadline: self.inner.window.steady.get().map(|bounds| bounds.deadline),
            steady_finished: self.inner.window.steady_finished.get().copied(),
            sessions: sessions
                .iter()
                .map(H1AckQualificationSession::snapshot)
                .collect(),
        }
    }

    /// Captures handles under the registry lock, then releases it before callers
    /// record endpoint cancellation or inspect per-session state.
    #[must_use]
    pub fn session_handles(&self) -> Vec<H1AckQualificationSession> {
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .map(|inner| H1AckQualificationSession { inner })
            .collect()
    }

    /// Release retained snapshots after validation; live session handles remain owned.
    pub fn release_sessions(&self) {
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

#[derive(Clone)]
pub struct H1AckQualificationSession {
    inner: Arc<SessionInner>,
}

/// Internal request extension: controller identity travels to the actual writer.
/// No wire header or payload is changed to carry qualification observations.
#[derive(Clone)]
pub struct H1AckQualificationRequest {
    pub session: H1AckQualificationSession,
    pub operation: u64,
    pub generation: u64,
    pub offset: u64,
}

impl H1AckQualificationRequest {
    pub fn event(
        &self,
        kind: H1AckQualificationEventKind,
        at: Instant,
        bytes: Option<usize>,
        detail: &str,
    ) {
        let mut event = H1AckQualificationEvent::new(kind, at);
        event.operation = Some(self.operation);
        event.generation = Some(self.generation);
        event.offset = Some(self.offset);
        event.bytes = bytes;
        detail.clone_into(&mut event.detail);
        self.session.event(event);
    }
}

impl H1AckQualificationSession {
    pub fn bind_protocol_session(&self, protocol_session_id: &str) {
        let mut state = self.inner.state();
        if protocol_session_id.is_empty()
            || protocol_session_id == "unavailable"
            || protocol_session_id.len() > 256
        {
            state.invalid_transitions += 1;
            return;
        }
        if state
            .protocol_session_id
            .as_deref()
            .is_some_and(|old| old != protocol_session_id)
        {
            state.invalid_transitions += 1;
        } else {
            state.protocol_session_id = Some(protocol_session_id.to_owned());
        }
    }

    pub fn mark_ready(&self, at: Instant) {
        let first = {
            let mut state = self.inner.state();
            let first = !state.ready;
            state.ready = true;
            first
        };
        if first {
            let ready = self.inner.run.ready.fetch_add(1, Ordering::AcqRel) + 1;
            self.inner.run.ready_changed.send_if_modified(|observed| {
                if ready > *observed {
                    *observed = ready;
                    true
                } else {
                    false
                }
            });
            self.event(H1AckQualificationEvent::new(
                H1AckQualificationEventKind::Ready,
                at,
            ));
        }
    }

    pub fn ack_started(&self) {
        self.inner.state().ack_alive = true;
    }

    #[must_use]
    pub fn wait_registered(&self, registered: Instant, planned: Instant) -> H1AckQualificationWait {
        let wait = {
            let mut state = self.inner.state();
            if state.active_wait.is_some() || planned < registered || !state.ack_alive {
                state.invalid_transitions += 1;
            }
            state.next_wait = state.next_wait.saturating_add(1);
            let wait = H1AckQualificationWait {
                id: state.next_wait,
                registered,
                planned,
            };
            state.active_wait = Some(wait);
            wait
        };
        self.inner.latest.send_replace(Some(wait));
        self.inner.changed.notify_all();
        #[cfg(any(test, feature = "test-support"))]
        {
            let hook = self
                .inner
                .registration_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        wait
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Panics
    ///
    /// Panics if an internal test-harness invariant assertion fails.
    pub fn on_next_registration(&self, hook: impl FnOnce() + Send + 'static) {
        let previous = self
            .inner
            .registration_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "one registration hook may be outstanding"
        );
    }

    pub fn check_started(&self, cause: H1AckQualificationCause, at: Instant) {
        let mut state = self.inner.state();
        match cause {
            H1AckQualificationCause::Initial => state.initial_checks += 1,
            H1AckQualificationCause::Progress => state.progress_checks += 1,
            H1AckQualificationCause::Periodic => {
                state.periodic_checks += 1;
                let Some(wait) = state.active_wait.take() else {
                    state.invalid_transitions += 1;
                    return;
                };
                if at < wait.planned {
                    state.invalid_transitions += 1;
                }
                let in_window = self.inner.run.steady.get().is_some_and(|bounds| {
                    wait.registered >= bounds.started && at <= bounds.deadline
                }) && self
                    .inner
                    .run
                    .steady_finished
                    .get()
                    .is_none_or(|end| at <= *end);
                if in_window {
                    if state.periods.len() < self.inner.run.periods {
                        state.periods.push(H1AckQualificationPeriod {
                            wait,
                            check_started: at,
                            check_finished: None,
                        });
                    } else {
                        state.extra_periods += 1;
                    }
                }
            }
        }
    }

    pub fn check_finished(&self, cause: H1AckQualificationCause, at: Instant) {
        if cause != H1AckQualificationCause::Periodic {
            return;
        }
        if let Some(period) = self.inner.state().periods.last_mut()
            && period.check_finished.is_none()
        {
            period.check_finished = Some(at);
        }
    }

    pub fn event(&self, mut event: H1AckQualificationEvent) {
        let stopped = event.kind == H1AckQualificationEventKind::AckTaskFinished;
        {
            let mut state = self.inner.state();
            if stopped {
                state.ack_alive = false;
                state.active_wait = None;
            }
            if state.events.len() >= self.inner.run.event_capacity {
                state.event_overflow += 1;
            } else {
                event.detail = event.detail.chars().take(512).collect();
                state.events.push(event);
            }
        }
        if stopped {
            self.inner.latest.send_replace(None);
            self.inner.changed.notify_all();
        }
    }

    #[must_use]
    pub fn latest_wait(&self) -> Option<H1AckQualificationWait> {
        self.inner.state().active_wait
    }

    /// # Errors
    /// Returns true source cancellation, owner termination or notification closure.
    pub async fn wait_after(
        &self,
        previous: u64,
        cancellation: &CancellationToken,
    ) -> io::Result<H1AckQualificationWait> {
        let mut receiver = self.inner.latest.subscribe();
        loop {
            let _ = receiver.borrow_and_update();
            {
                let state = self.inner.state();
                if let Some(wait) = state.active_wait
                    && wait.id > previous
                {
                    return Ok(wait);
                }
                if !state.ack_alive {
                    return Err(io::Error::other(
                        "ACK owner stopped before phase registration",
                    ));
                }
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(cancelled()),
                result = receiver.changed() => result.map_err(io::Error::other)?,
            }
        }
    }

    /// # Errors
    /// Returns owner termination or the fixed safety deadline; never refreshes it.
    pub fn wait_after_sync(
        &self,
        previous: u64,
        deadline: Instant,
    ) -> io::Result<H1AckQualificationWait> {
        let mut state = self.inner.state();
        loop {
            if let Some(wait) = state.active_wait
                && wait.id > previous
            {
                return Ok(wait);
            }
            if !state.ack_alive {
                return Err(io::Error::other(
                    "ACK owner stopped before phase registration",
                ));
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ACK registration safety deadline",
                ));
            };
            let waited = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = waited.0;
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> H1AckQualificationSessionSnapshot {
        let state = self.inner.state();
        H1AckQualificationSessionSnapshot {
            sequence: self.inner.sequence,
            protocol_session_id: state.protocol_session_id.clone(),
            ready: state.ready,
            ack_alive: state.ack_alive,
            waits_registered: state.next_wait,
            periodic_checks: state.periodic_checks,
            initial_checks: state.initial_checks,
            progress_checks: state.progress_checks,
            extra_periods: state.extra_periods,
            event_overflow: state.event_overflow,
            invalid_transitions: state.invalid_transitions,
            periods: state.periods.clone(),
            events: state.events.clone(),
        }
    }

    #[must_use]
    pub fn enter_sync_scope(&self) -> H1AckSyncQualificationScope {
        let previous = SYNC_SESSION.with(|current| current.replace(Some(self.clone())));
        H1AckSyncQualificationScope {
            previous,
            _calling_thread: PhantomData,
        }
    }
}

thread_local! {
    static SYNC_SESSION: RefCell<Option<H1AckQualificationSession>> = const { RefCell::new(None) };
}

/// Captured once by the synchronous ACK/HTTP constructor, then passed explicitly.
#[must_use]
pub fn capture_sync_h1_ack_qualification() -> Option<H1AckQualificationSession> {
    SYNC_SESSION.with(|current| current.borrow().clone())
}

pub struct H1AckSyncQualificationScope {
    previous: Option<H1AckQualificationSession>,
    _calling_thread: PhantomData<Rc<()>>,
}

impl Drop for H1AckSyncQualificationScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SYNC_SESSION.with(|current| {
            current.replace(previous);
        });
    }
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "ACK qualification cancelled")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_owns_no_run_session_arc_cycle() {
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let session = run.session(0).unwrap();
        let registry = Arc::downgrade(&run.inner);
        let window = Arc::downgrade(&run.inner.window);
        drop(run);
        assert!(registry.upgrade().is_none());
        assert!(window.upgrade().is_some());
        drop(session);
        assert!(window.upgrade().is_none());
    }

    #[test]
    fn first_150_periods_are_bounded_and_late_hold_release_does_not_extend_capture() {
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let session = run.session(0).unwrap();
        let origin = Instant::now();
        session.bind_protocol_session("controlled-recorder-only");
        session.mark_ready(origin);
        session.ack_started();
        run.start_steady(origin, Duration::from_secs(4)).unwrap();
        for index in 0..152 {
            let registered = origin + Duration::from_millis(index * 20);
            let planned = registered + Duration::from_millis(20);
            let _ = session.wait_registered(registered, planned);
            session.check_started(H1AckQualificationCause::Periodic, planned);
            session.check_finished(H1AckQualificationCause::Periodic, planned);
        }
        let late = origin + Duration::from_secs(4);
        let _ = session.wait_registered(late, late + Duration::from_millis(20));
        session.check_started(
            H1AckQualificationCause::Periodic,
            late + Duration::from_millis(20),
        );
        run.finish_steady(origin + Duration::from_millis(4030))
            .unwrap();
        session.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::AckTaskFinished,
            origin + Duration::from_millis(4031),
        ));
        let snapshot = run.snapshot();
        assert_eq!(snapshot.sessions[0].periods.len(), 150);
        assert_eq!(snapshot.sessions[0].extra_periods, 2);
        assert_eq!(snapshot.sessions[0].invalid_transitions, 0);
        assert!(!snapshot.sessions[0].ack_alive);
    }

    #[test]
    fn progress_cannot_consume_or_restart_the_registered_period() {
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let session = run.session(0).unwrap();
        let now = Instant::now();
        session.mark_ready(now);
        session.ack_started();
        run.start_steady(now, Duration::from_secs(4)).unwrap();
        let wait = session.wait_registered(now, now + Duration::from_millis(20));
        session.check_started(
            H1AckQualificationCause::Progress,
            now + Duration::from_millis(5),
        );
        assert_eq!(session.latest_wait().unwrap().id, wait.id);
        session.check_started(H1AckQualificationCause::Periodic, wait.planned);
        session.check_finished(H1AckQualificationCause::Periodic, wait.planned);
        assert!(session.latest_wait().is_none());
        assert_eq!(session.snapshot().progress_checks, 1);
        assert_eq!(session.snapshot().periods.len(), 1);
    }

    #[test]
    fn synchronous_scope_is_captured_once_and_does_not_own_native_polling() {
        fn send_and_sync<T: Send + Sync>() {}
        send_and_sync::<H1AckQualificationSession>();
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let session = run.session(7).unwrap();
        assert!(capture_sync_h1_ack_qualification().is_none());
        let captured = {
            let _scope = session.enter_sync_scope();
            capture_sync_h1_ack_qualification().unwrap()
        };
        assert!(capture_sync_h1_ack_qualification().is_none());
        assert_eq!(captured.snapshot().sequence, 7);
    }

    #[test]
    fn concurrent_ready_notifications_never_regress() {
        let run = H1AckQualification::new(2, 150, 64).unwrap();
        let first = run.session(0).unwrap();
        let second = run.session(1).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| first.mark_ready(Instant::now()));
            scope.spawn(|| second.mark_ready(Instant::now()));
        });
        assert_eq!(*run.inner.window.ready_changed.borrow(), 2);
        assert_eq!(run.snapshot().ready_sessions, 2);
    }
}
