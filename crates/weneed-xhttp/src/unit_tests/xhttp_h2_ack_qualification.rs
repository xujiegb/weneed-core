// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded H2 ACK qualification records with independent session windows.
//!
//! A session starts recording at its first real wait registered after READY.
//! Reaching the requested complete periods only wakes the fixture: this module
//! never closes a session or changes an ACK controller, timer, or token.
//! Core and protocol identities must be supplied by their actual owners.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::Instant;

use tokio::sync::watch;

use crate::CancellationToken;
pub use crate::xhttp_ack_observation::AckCheckCause as H2AckQualificationCause;
use crate::xhttp_ack_observation::{AckTimingEvent, AckTimingObserver};
pub use crate::xhttp_ack_observation::{
    AckTimingEvent as H2AckTimingEvent, AckWaitObservation as H2AckWaitObservation,
};

const MAX_SESSIONS: usize = 2048;
const MAX_PERIODS: usize = 1024;
const MAX_EVENTS_PER_SESSION: usize = 256;
const MAX_ID_BYTES: usize = 256;
const MAX_DETAIL_CHARS: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2AckExecutionMode {
    Sync,
    Native,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H2AckCoreIdentity {
    pub generation: String,
    pub mode: H2AckExecutionMode,
    pub bound_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum H2AckCoreSessionSource {
    /// The original listener's accept counter result, not a collector ordinal.
    SyncListenerAdmission {
        inbound_index: usize,
        accepted_sequence: usize,
    },
    /// The id supplied to the actual Native Core SOCKS dispatch entry.
    NativeCore { core_session_id: usize },
}

impl H2AckCoreSessionSource {
    fn mode(self) -> H2AckExecutionMode {
        match self {
            Self::SyncListenerAdmission { .. } => H2AckExecutionMode::Sync,
            Self::NativeCore { .. } => H2AckExecutionMode::Native,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2AckQualificationEventKind {
    Ready,
    UploadReady,
    VlessResponseReady,
    UploadStarted,
    Decision,
    HttpExecutionBegin,
    HttpCompleted,
    FirstWriteCompleted,
    FlushCompleted,
    ResponseReady,
    ControllerApplied,
    ControllerRejected,
    BusinessEof,
    CloseInvoked,
    CancellationInvoked,
    CancellationReturned,
    AckOwnerStarted,
    AckOwnerExited,
    AckOwnerJoined,
    AckOwnerFailed,
    SessionFinished,
    FrontendFinished,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H2AckQualificationEvent {
    /// Assigned by the collector, including gaps caused by a reported overflow.
    pub id: u64,
    pub kind: H2AckQualificationEventKind,
    pub at: Instant,
    pub operation: Option<u64>,
    pub generation: Option<u64>,
    pub offset: Option<u64>,
    pub bytes: Option<usize>,
    pub panicked: Option<bool>,
    /// Bounded diagnostic text only; never payload, credentials, or authority.
    pub detail: String,
}

impl H2AckQualificationEvent {
    #[must_use]
    pub fn new(kind: H2AckQualificationEventKind, at: Instant) -> Self {
        Self {
            id: 0,
            kind,
            at,
            operation: None,
            generation: None,
            offset: None,
            bytes: None,
            panicked: None,
            detail: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2AckQualificationWait {
    pub id: u64,
    pub registered: Instant,
    pub planned: Instant,
    pub timer_registration_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2AckQualificationPeriod {
    pub wait: H2AckQualificationWait,
    pub check_started: Instant,
    pub check_finished: Option<Instant>,
}

#[derive(Clone, Debug)]
pub struct H2AckQualificationSessionSnapshot {
    pub sequence: usize,
    pub core_session: Option<H2AckCoreSessionSource>,
    pub socks_peer: Option<SocketAddr>,
    pub protocol_session_id: Option<String>,
    pub periods_required: usize,
    pub ready_at: Option<Instant>,
    pub window_started: Option<Instant>,
    pub window_finished: Option<Instant>,
    pub ack_started_at: Option<Instant>,
    pub ack_exited_at: Option<Instant>,
    pub ack_joined_at: Option<Instant>,
    pub ack_join_panicked: Option<bool>,
    pub ack_failures: usize,
    pub session_finished_at: Option<Instant>,
    pub frontend_finished_at: Option<Instant>,
    pub waits_registered: u64,
    pub periodic_checks: usize,
    pub initial_checks: usize,
    pub progress_checks: usize,
    pub excluded_before_ready: usize,
    /// Original periods retained while the actual READY timestamp is unpublished.
    pub pre_ready_periods_buffered: usize,
    pub pre_ready_periods_peak: usize,
    pub pre_ready_capacity_peak: usize,
    pub pre_ready_periods_recovered: usize,
    pub pre_ready_period_overflow: usize,
    /// Configured observation bound, independent of the product ACK budget.
    pub pre_ready_period_limit: usize,
    pub extra_periods: usize,
    pub event_overflow: usize,
    pub invalid_transitions: usize,
    pub periods: Vec<H2AckQualificationPeriod>,
    pub events: Vec<H2AckQualificationEvent>,
}

impl H2AckQualificationSessionSnapshot {
    #[must_use]
    pub fn has_complete_periods(&self) -> bool {
        self.core_session.is_some()
            && self.ack_failures == 0
            && self.protocol_session_id.is_some()
            && self.invalid_transitions == 0
            && self.event_overflow == 0
            && self.periods.len() == self.periods_required
            && self.window_finished.is_some()
            && self.window_started == self.periods.first().map(|period| period.wait.registered)
            && self.window_finished == self.periods.last().and_then(|period| period.check_finished)
            && self.periods.iter().all(|period| {
                period
                    .check_finished
                    .is_some_and(|finished| finished >= period.check_started)
                    && period.check_started >= period.wait.planned
            })
    }
}

#[derive(Clone, Debug)]
pub struct H2AckQualificationSnapshot {
    pub expected_sessions: usize,
    pub periods_per_session: usize,
    pub core: Option<H2AckCoreIdentity>,
    pub core_finished_at: Option<Instant>,
    pub registration_failures: usize,
    pub invalid_core_bindings: usize,
    pub duplicate_core_sessions: usize,
    pub duplicate_protocol_sessions: usize,
    pub ready_sessions: usize,
    pub complete_sessions: usize,
    pub sessions: Vec<H2AckQualificationSessionSnapshot>,
}

struct RunMetadata {
    #[cfg(any(test, feature = "test-support"))]
    shared_session_changes: watch::Sender<u64>,
    expected: usize,
    periods: usize,
    event_capacity: usize,
    core: Mutex<Option<H2AckCoreIdentity>>,
    core_finished: Mutex<Option<Instant>>,
    registration_failures: AtomicUsize,
    invalid_core_bindings: AtomicUsize,
    // Weak entries preserve bounded lookup without a run/session ownership cycle.
    core_index: Mutex<BTreeMap<H2AckCoreSessionSource, Option<Weak<SessionInner>>>>,
    peer_index: Mutex<BTreeMap<SocketAddr, Option<Weak<SessionInner>>>>,
}

struct RunInner {
    metadata: Arc<RunMetadata>,
    sessions: Mutex<SessionRegistry>,
}

#[derive(Default)]
struct SessionRegistry {
    next_claim: usize,
    records: BTreeMap<usize, Arc<SessionInner>>,
}

struct SessionInner {
    sequence: usize,
    // Metadata indexes contain only Weak references, avoiding an Arc cycle.
    run: Arc<RunMetadata>,
    state: Mutex<SessionState>,
    changed: Condvar,
    revision: watch::Sender<u64>,
}

#[derive(Clone, Copy)]
enum PendingPeriod {
    Selected(usize),
    Deferred(usize),
    Excluded,
}

#[derive(Default)]
struct SessionState {
    core_session: Option<H2AckCoreSessionSource>,
    socks_peer: Option<SocketAddr>,
    protocol_session_id: Option<String>,
    ready_at: Option<Instant>,
    #[cfg(any(test, feature = "test-support"))]
    test_vless_response_read_entered: Option<Instant>,
    window_started: Option<Instant>,
    window_finished: Option<Instant>,
    ack_started_at: Option<Instant>,
    ack_exited_at: Option<Instant>,
    ack_joined_at: Option<Instant>,
    ack_join_panicked: Option<bool>,
    ack_failures: usize,
    session_finished_at: Option<Instant>,
    frontend_finished_at: Option<Instant>,
    next_wait: u64,
    last_timer_registration: Option<u64>,
    active_wait: Option<H2AckQualificationWait>,
    pending_period: Option<PendingPeriod>,
    last_periodic_finished: Option<Instant>,
    periodic_checks: usize,
    initial_checks: usize,
    progress_checks: usize,
    excluded_before_ready: usize,
    // Metadata callback order may lag its captured timestamp. Preserve original
    // checks until READY can classify them, rather than assuming not-yet-ready.
    pre_ready_periods: Vec<H2AckQualificationPeriod>,
    pre_ready_periods_peak: usize,
    pre_ready_capacity_peak: usize,
    pre_ready_periods_recovered: usize,
    pre_ready_period_overflow: usize,
    extra_periods: usize,
    next_event: u64,
    event_overflow: usize,
    invalid_transitions: usize,
    periods: Vec<H2AckQualificationPeriod>,
    events: Vec<H2AckQualificationEvent>,
}

impl SessionInner {
    fn state(&self) -> MutexGuard<'_, SessionState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn notify(&self) {
        self.revision
            .send_modify(|revision| *revision = revision.saturating_add(1));
        self.changed.notify_all();
    }
}

#[derive(Clone)]
pub struct H2AckQualification {
    inner: Arc<RunInner>,
}

impl H2AckQualification {
    /// # Errors
    /// Rejects zero or excessive observation capacities. These are recorder
    /// bounds, not changes to the Core, H2, or Packet admission budgets.
    pub fn new(
        expected_sessions: usize,
        periods_per_session: usize,
        event_capacity: usize,
    ) -> io::Result<Self> {
        if !(1..=MAX_SESSIONS).contains(&expected_sessions)
            || !(1..=MAX_PERIODS).contains(&periods_per_session)
            || !(1..=MAX_EVENTS_PER_SESSION).contains(&event_capacity)
        {
            return Err(invalid("H2 ACK qualification bounds are invalid"));
        }
        Ok(Self {
            inner: Arc::new(RunInner {
                metadata: Arc::new(RunMetadata {
                    #[cfg(any(test, feature = "test-support"))]
                    shared_session_changes: watch::channel(0).0,
                    expected: expected_sessions,
                    periods: periods_per_session,
                    event_capacity,
                    core: Mutex::new(None),
                    core_finished: Mutex::new(None),
                    registration_failures: AtomicUsize::new(0),
                    invalid_core_bindings: AtomicUsize::new(0),
                    core_index: Mutex::new(BTreeMap::new()),
                    peer_index: Mutex::new(BTreeMap::new()),
                }),
                sessions: Mutex::new(SessionRegistry::default()),
            }),
        })
    }

    /// Bind once at the actual Core generation's preparation boundary.
    /// # Errors
    /// Rejects missing identities and every second binding, including reuse
    /// with the same label. A fresh run is required for each Core execution.
    pub fn bind_core(&self, generation: &str, mode: H2AckExecutionMode) -> io::Result<()> {
        let mut core = self
            .inner
            .metadata
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !valid_id(generation) || core.is_some() {
            self.inner
                .metadata
                .invalid_core_bindings
                .fetch_add(1, Ordering::Relaxed);
            return Err(invalid("H2 ACK run Core binding is missing or repeated"));
        }
        *core = Some(H2AckCoreIdentity {
            generation: generation.to_owned(),
            mode,
            bound_at: Instant::now(),
        });
        Ok(())
    }

    /// Ambiguous identities never select an arbitrary session.
    #[must_use]
    pub fn find_session_by_core_source(
        &self,
        source: H2AckCoreSessionSource,
    ) -> Option<H2AckQualificationSession> {
        indexed_session(&self.inner.metadata.core_index, &source)
    }

    /// The generator's local socket address matches the actual SOCKS accept peer.
    #[must_use]
    pub fn find_session_by_socks_peer(
        &self,
        peer: SocketAddr,
    ) -> Option<H2AckQualificationSession> {
        indexed_session(&self.inner.metadata.peer_index, &peer)
    }

    /// A recorder ordinal is never a Core session identity.
    /// # Errors
    /// Rejects duplicate/out-of-range registrations and records the failure.
    pub fn session(&self, sequence: usize) -> io::Result<H2AckQualificationSession> {
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.register_locked(&mut sessions, sequence)
    }

    /// Claim only a bounded qualification ordinal. Core admission ids may
    /// contain gaps or include rejected/pressure sessions and are independent.
    /// The returned handle still needs both real identity bindings.
    /// # Errors
    /// Reports exhaustion without recycling or fabricating an identity.
    pub fn claim_session(&self) -> io::Result<H2AckQualificationSession> {
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while sessions.next_claim < self.inner.metadata.expected
            && sessions.records.contains_key(&sessions.next_claim)
        {
            sessions.next_claim += 1;
        }
        if sessions.next_claim == self.inner.metadata.expected {
            self.inner
                .metadata
                .registration_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(invalid("H2 ACK qualification ordinal capacity exhausted"));
        }
        let sequence = sessions.next_claim;
        sessions.next_claim += 1;
        self.register_locked(&mut sessions, sequence)
    }

    fn register_locked(
        &self,
        sessions: &mut SessionRegistry,
        sequence: usize,
    ) -> io::Result<H2AckQualificationSession> {
        if sequence >= self.inner.metadata.expected || sessions.records.contains_key(&sequence) {
            self.inner
                .metadata
                .registration_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(invalid(
                "H2 ACK session registration is duplicate or out of range",
            ));
        }
        let (revision, _) = watch::channel(0);
        let inner = Arc::new(SessionInner {
            sequence,
            run: Arc::clone(&self.inner.metadata),
            state: Mutex::new(SessionState {
                periods: Vec::with_capacity(self.inner.metadata.periods),
                events: Vec::with_capacity(self.inner.metadata.event_capacity),
                ..SessionState::default()
            }),
            changed: Condvar::new(),
            revision,
        });
        sessions.records.insert(sequence, Arc::clone(&inner));
        #[cfg(any(test, feature = "test-support"))]
        if self.inner.metadata.shared_session_changes.receiver_count() != 0 {
            self.inner
                .metadata
                .shared_session_changes
                .send_modify(|value| *value += 1);
        }
        Ok(H2AckQualificationSession { inner })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn shared_session_changes(&self) -> watch::Receiver<u64> {
        self.inner.metadata.shared_session_changes.subscribe()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn shared_live_session(&self) -> Option<H2AckQualificationSession> {
        let sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .records
            .values()
            .rev()
            .find(|session| {
                let state = session.state();
                state.ack_exited_at.is_none() && state.session_finished_at.is_none()
            })
            .map(|inner| H2AckQualificationSession {
                inner: Arc::clone(inner),
            })
    }

    /// Record only after the real Core owner has completed its shutdown/join.
    /// # Errors
    /// Rejects an unbound run, reversed time, or a second terminal event.
    pub fn mark_core_finished(&self, at: Instant) -> io::Result<()> {
        let core = self
            .inner
            .metadata
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut finished = self
            .inner
            .metadata
            .core_finished
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if finished.is_some() || core.is_none_or(|core| at < core.bound_at) {
            self.inner
                .metadata
                .invalid_core_bindings
                .fetch_add(1, Ordering::Relaxed);
            return Err(invalid(
                "H2 ACK Core completion is absent, reversed, or repeated",
            ));
        }
        *finished = Some(at);
        Ok(())
    }

    #[must_use]
    pub fn session_handles(&self) -> Vec<H2AckQualificationSession> {
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .values()
            .map(|inner| H2AckQualificationSession {
                inner: Arc::clone(inner),
            })
            .collect()
    }
    #[must_use]
    pub fn snapshot(&self) -> H2AckQualificationSnapshot {
        let sessions = self
            .session_handles()
            .into_iter()
            .map(|session| session.snapshot())
            .collect::<Vec<_>>();
        // Cross-session checks stay outside the recording hot path. They
        // expose duplicates without introducing a global per-check mutex.
        let (duplicate_core_sessions, duplicate_protocol_sessions) = {
            let mut core = BTreeSet::new();
            let mut protocol = BTreeSet::new();
            let mut duplicate_core = 0;
            let mut duplicate_protocol = 0;
            for session in &sessions {
                if let Some(source) = session.core_session {
                    duplicate_core += usize::from(!core.insert(source));
                }
                if let Some(id) = session.protocol_session_id.as_deref() {
                    duplicate_protocol += usize::from(!protocol.insert(id));
                }
            }
            (duplicate_core, duplicate_protocol)
        };
        H2AckQualificationSnapshot {
            expected_sessions: self.inner.metadata.expected,
            periods_per_session: self.inner.metadata.periods,
            core: self
                .inner
                .metadata
                .core
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            core_finished_at: *self
                .inner
                .metadata
                .core_finished
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            registration_failures: self
                .inner
                .metadata
                .registration_failures
                .load(Ordering::Relaxed),
            invalid_core_bindings: self
                .inner
                .metadata
                .invalid_core_bindings
                .load(Ordering::Relaxed),
            duplicate_core_sessions,
            duplicate_protocol_sessions,
            ready_sessions: sessions
                .iter()
                .filter(|session| session.ready_at.is_some())
                .count(),
            complete_sessions: sessions
                .iter()
                .filter(|session| session.has_complete_periods())
                .count(),
            sessions,
        }
    }
}

#[derive(Clone)]
pub struct H2AckQualificationSession {
    inner: Arc<SessionInner>,
}

/// Construction-only scope on one dedicated Sync caller thread. The reader
/// and ACK worker capture the observer while they are constructed in this
/// scope, retaining it after the scope exits. Never hold this across an await.
pub struct H2AckSyncQualificationScope {
    _scope: crate::xhttp_ack_observation::SyncAckObservationScope,
}

impl H2AckQualificationSession {
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_note_vless_response_read_entered(&self, at: Instant) {
        let mut state = self.inner.state();
        state.test_vless_response_read_entered.get_or_insert(at);
        drop(state);
        self.inner.notify();
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn wait_test_vless_response_read_entered(
        &self,
        deadline: Instant,
    ) -> io::Result<Instant> {
        let mut state = self.inner.state();
        loop {
            if let Some(at) = state.test_vless_response_read_entered {
                if at <= deadline {
                    return Ok(at);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "VLESS read entered after fixture deadline",
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "actual VLESS response read did not start",
                ));
            }
            state = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
    /// Collector ordinal only; never substitute it for Core admission identity.
    #[must_use]
    pub fn qualification_sequence(&self) -> usize {
        self.inner.sequence
    }

    /// # Errors
    /// Rejects absent/mismatched Core provenance or conflicting rebinding.
    pub fn bind_core_session(&self, source: H2AckCoreSessionSource) -> io::Result<()> {
        let mode = self
            .inner
            .run
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|core| core.mode);
        let mut state = self.inner.state();
        if mode != Some(source.mode())
            || state
                .core_session
                .is_some_and(|previous| previous != source)
        {
            state.invalid_transitions += 1;
            drop(state);
            self.inner.notify();
            return Err(invalid(
                "H2 ACK Core session provenance is missing or conflicting",
            ));
        }
        state.core_session = Some(source);
        bind_index(&self.inner.run.core_index, source, &self.inner);
        drop(state);
        self.inner.notify();
        Ok(())
    }

    /// Bind the address returned by the original SOCKS accept operation.
    /// # Errors
    /// Rejects conflicting rebinding of this session; duplicate cross-session
    /// addresses remain ambiguous and cannot be used to choose a close target.
    pub fn bind_socks_peer(&self, peer: SocketAddr) -> io::Result<()> {
        let mut state = self.inner.state();
        if state.socks_peer.is_some_and(|old| old != peer) {
            state.invalid_transitions += 1;
            drop(state);
            self.inner.notify();
            return Err(invalid("H2 ACK SOCKS peer binding conflicts"));
        }
        state.socks_peer = Some(peer);
        bind_index(&self.inner.run.peer_index, peer, &self.inner);
        drop(state);
        self.inner.notify();
        Ok(())
    }

    /// # Errors
    /// Rejects missing, unbounded, or conflicting protocol identities.
    pub fn bind_protocol_session(&self, protocol_session_id: &str) -> io::Result<()> {
        let mut state = self.inner.state();
        if !valid_id(protocol_session_id)
            || state
                .protocol_session_id
                .as_deref()
                .is_some_and(|previous| previous != protocol_session_id)
        {
            state.invalid_transitions += 1;
            drop(state);
            self.inner.notify();
            return Err(invalid(
                "H2 ACK protocol session identity is missing or conflicting",
            ));
        }
        state.protocol_session_id = Some(protocol_session_id.to_owned());
        drop(state);
        self.inner.notify();
        Ok(())
    }

    pub fn mark_ready(&self, at: Instant) {
        self.event(H2AckQualificationEvent::new(
            H2AckQualificationEventKind::Ready,
            at,
        ));
    }
    pub fn ack_started(&self, at: Instant) {
        self.observe(AckTimingEvent::Started { at });
    }

    /// The observer receives actual times from the producer; it schedules nothing.
    #[must_use]
    pub fn wait_registered(
        &self,
        registered: Instant,
        planned: Instant,
        timer_registration_id: Option<u64>,
    ) -> H2AckQualificationWait {
        let mode = self
            .inner
            .run
            .core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|core| core.mode);
        let mut state = self.inner.state();
        if state.active_wait.is_some()
            || state.pending_period.is_some()
            || planned <= registered
            || state.ack_started_at.is_none()
            || state.ack_exited_at.is_some()
            || state.ack_joined_at.is_some()
            || state
                .last_periodic_finished
                .is_some_and(|finished| registered < finished)
        {
            state.invalid_transitions += 1;
        }
        match (mode, timer_registration_id) {
            (Some(H2AckExecutionMode::Sync), None) => {}
            (Some(H2AckExecutionMode::Native), Some(id))
                if id > 0 && state.last_timer_registration.is_none_or(|last| id > last) =>
            {
                state.last_timer_registration = Some(id);
            }
            _ => state.invalid_transitions += 1,
        }
        if let Some(next) = state.next_wait.checked_add(1) {
            state.next_wait = next;
        } else {
            state.invalid_transitions += 1;
        }
        let wait = H2AckQualificationWait {
            id: state.next_wait,
            registered,
            planned,
            timer_registration_id,
        };
        // Preserve the first outstanding wait on malformed duplicate input.
        // The failure counter is explicit, rather than silently overwriting it.
        if state.active_wait.is_none() {
            state.active_wait = Some(wait);
        }
        if state.ready_at.is_some_and(|ready| registered >= ready) && state.window_started.is_none()
        {
            state.window_started = Some(registered);
        }
        drop(state);
        self.inner.notify();
        wait
    }

    pub fn check_started(
        &self,
        cause: H2AckQualificationCause,
        at: Instant,
        timer_registration_id: Option<u64>,
    ) {
        let mut state = self.inner.state();
        match cause {
            H2AckQualificationCause::Initial => state.initial_checks += 1,
            H2AckQualificationCause::Progress => state.progress_checks += 1,
            H2AckQualificationCause::Periodic => {
                state.periodic_checks += 1;
                if state.pending_period.is_some() {
                    state.invalid_transitions += 1;
                    drop(state);
                    self.inner.notify();
                    return;
                }
                let Some(wait) = state.active_wait.take() else {
                    state.invalid_transitions += 1;
                    drop(state);
                    self.inner.notify();
                    return;
                };
                if at < wait.planned || timer_registration_id != wait.timer_registration_id {
                    state.invalid_transitions += 1;
                }
                let period = H2AckQualificationPeriod {
                    wait,
                    check_started: at,
                    check_finished: None,
                };
                let pending = if state.ready_at.is_some() {
                    select_ready_period(&mut state, period, self.inner.run.periods)
                } else {
                    defer_pre_ready_period(&mut state, period, MAX_PERIODS)
                };
                state.pending_period = Some(pending);
            }
        }
        drop(state);
        self.inner.notify();
    }

    pub fn check_finished(&self, cause: H2AckQualificationCause, at: Instant) {
        if cause != H2AckQualificationCause::Periodic {
            return;
        }
        let mut state = self.inner.state();
        let pending = state.pending_period.take();
        match pending {
            Some(PendingPeriod::Selected(index)) => {
                if at < state.periods[index].check_started {
                    state.invalid_transitions += 1;
                }
                state.periods[index].check_finished = Some(at);
            }
            Some(PendingPeriod::Deferred(index)) => {
                if at < state.pre_ready_periods[index].check_started {
                    state.invalid_transitions += 1;
                }
                state.pre_ready_periods[index].check_finished = Some(at);
            }
            Some(PendingPeriod::Excluded) => {}
            None => state.invalid_transitions += 1,
        }
        if pending.is_some() {
            state.last_periodic_finished = Some(at);
        }
        finish_recorded_window(&mut state, self.inner.run.periods);
        drop(state);
        self.inner.notify();
    }

    /// Sparse events are bounded separately from the periodic records. Even
    /// after an overflow, actual terminal fields remain observable; no event
    /// is overwritten and the qualification remains explicitly failed.
    pub fn event(&self, mut event: H2AckQualificationEvent) {
        let mut state = self.inner.state();
        match event.kind {
            H2AckQualificationEventKind::Ready => {
                if state.ready_at.is_some() {
                    return;
                }
                if state.core_session.is_none() || state.protocol_session_id.is_none() {
                    state.invalid_transitions += 1;
                }
                state.ready_at = Some(event.at);
                reconcile_ready_periods(&mut state, self.inner.run.periods);
            }
            H2AckQualificationEventKind::AckOwnerStarted => {
                if state.ack_started_at.is_some() {
                    state.invalid_transitions += 1;
                } else {
                    state.ack_started_at = Some(event.at);
                }
            }
            H2AckQualificationEventKind::AckOwnerExited => {
                if state.ack_exited_at.is_some()
                    || state
                        .ack_started_at
                        .is_none_or(|started| event.at < started)
                {
                    state.invalid_transitions += 1;
                }
                if state.ack_exited_at.is_none() {
                    state.ack_exited_at = Some(event.at);
                }
                state.active_wait = None;
            }
            H2AckQualificationEventKind::AckOwnerJoined => {
                if state.ack_joined_at.is_some()
                    || state.ack_exited_at.is_none_or(|exited| event.at < exited)
                    || event.panicked.is_none()
                {
                    state.invalid_transitions += 1;
                }
                if state.ack_joined_at.is_none() {
                    state.ack_joined_at = Some(event.at);
                    state.ack_join_panicked = event.panicked;
                }
                state.active_wait = None;
            }
            H2AckQualificationEventKind::AckOwnerFailed => {
                state.ack_failures = state.ack_failures.saturating_add(1);
            }
            H2AckQualificationEventKind::SessionFinished => {
                if state.session_finished_at.is_some()
                    || state.ack_started_at.is_some()
                        && state.ack_joined_at.is_none_or(|joined| event.at < joined)
                {
                    state.invalid_transitions += 1;
                }
                if state.session_finished_at.is_none() {
                    state.session_finished_at = Some(event.at);
                }
            }
            H2AckQualificationEventKind::FrontendFinished => {
                if state.frontend_finished_at.is_some() {
                    state.invalid_transitions += 1;
                } else {
                    state.frontend_finished_at = Some(event.at);
                }
            }
            _ => {}
        }
        state.next_event = state.next_event.saturating_add(1);
        event.id = state.next_event;
        if state.events.len() >= self.inner.run.event_capacity {
            state.event_overflow += 1;
        } else {
            event.detail = event.detail.chars().take(MAX_DETAIL_CHARS).collect();
            state.events.push(event);
        }
        drop(state);
        self.inner.notify();
    }

    /// Public typed observation input for an explicitly attached diagnostic run.
    pub fn observe(&self, event: H2AckTimingEvent) {
        match event {
            AckTimingEvent::Started { at } => self.event(H2AckQualificationEvent::new(
                H2AckQualificationEventKind::AckOwnerStarted,
                at,
            )),
            AckTimingEvent::WaitRegistered(wait) => {
                let _ =
                    self.wait_registered(wait.registered, wait.planned, wait.timer_registration_id);
            }
            AckTimingEvent::CheckStarted {
                cause,
                at,
                timer_registration_id,
            } => self.check_started(cause, at, timer_registration_id),
            AckTimingEvent::CheckFinished { cause, at } => self.check_finished(cause, at),
            AckTimingEvent::Exited { at } => self.event(H2AckQualificationEvent::new(
                H2AckQualificationEventKind::AckOwnerExited,
                at,
            )),
            AckTimingEvent::Joined { at, panicked } => {
                let mut event =
                    H2AckQualificationEvent::new(H2AckQualificationEventKind::AckOwnerJoined, at);
                event.panicked = Some(panicked);
                self.event(event);
            }
            AckTimingEvent::Failed { at, category } => {
                let mut event =
                    H2AckQualificationEvent::new(H2AckQualificationEventKind::AckOwnerFailed, at);
                category.clone_into(&mut event.detail);
                self.event(event);
            }
        }
    }

    #[must_use]
    pub fn timing_observer(&self) -> Arc<dyn AckTimingObserver> {
        Arc::new(self.clone())
    }

    #[must_use]
    pub fn enter_sync_scope(&self) -> H2AckSyncQualificationScope {
        H2AckSyncQualificationScope {
            _scope: crate::xhttp_ack_observation::enter_sync_ack_observation(
                self.timing_observer(),
            ),
        }
    }

    #[must_use]
    pub fn latest_wait(&self) -> Option<H2AckQualificationWait> {
        self.inner.state().active_wait
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn shared_tick_identity(&self) -> (Option<H2AckCoreSessionSource>, Option<Instant>) {
        let state = self.inner.state();
        (state.core_session, state.last_periodic_finished)
    }

    /// # Errors
    /// Returns cancellation or owner termination, never a reconstructed wait.
    pub async fn wait_after(
        &self,
        previous: u64,
        cancellation: &CancellationToken,
    ) -> io::Result<H2AckQualificationWait> {
        let mut changed = self.inner.revision.subscribe();
        loop {
            if cancellation.is_cancelled() {
                return Err(cancelled());
            }
            let _ = changed.borrow_and_update();
            {
                let state = self.inner.state();
                if let Some(wait) = state.active_wait.filter(|wait| wait.id > previous) {
                    return Ok(wait);
                }
                if state.ack_exited_at.is_some() || state.ack_joined_at.is_some() {
                    return Err(io::Error::other("H2 ACK owner ended before the next wait"));
                }
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(cancelled()),
                result = changed.changed() => result.map_err(io::Error::other)?,
            }
        }
    }

    /// # Errors
    /// Uses only the caller's fixed fixture deadline; never renews it.
    pub fn wait_after_sync(
        &self,
        previous: u64,
        deadline: Instant,
    ) -> io::Result<H2AckQualificationWait> {
        let mut state = self.inner.state();
        loop {
            if let Some(wait) = state.active_wait.filter(|wait| wait.id > previous) {
                return Ok(wait);
            }
            if state.ack_exited_at.is_some() || state.ack_joined_at.is_some() {
                return Err(io::Error::other("H2 ACK owner ended before the next wait"));
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "H2 ACK fixture wait deadline")
                })?;
            state = self
                .inner
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// Wake only this session's fixture after its complete period population.
    /// # Errors
    /// Returns missing/invalid records, early owner termination, cancellation,
    /// or the caller's original fixed safety deadline.
    pub async fn wait_complete(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<()> {
        let mut changed = self.inner.revision.subscribe();
        loop {
            if cancellation.is_cancelled() {
                return Err(cancelled());
            }
            let _ = changed.borrow_and_update();
            {
                let state = self.inner.state();
                if state.invalid_transitions > 0 || state.event_overflow > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "H2 ACK observation has invalid or overflowing records",
                    ));
                }
                if complete_periods(&state, self.inner.run.periods)
                    && state.window_finished.is_some()
                {
                    return Ok(());
                }
                if state.ack_exited_at.is_some() || state.ack_joined_at.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "H2 ACK owner ended before complete periods",
                    ));
                }
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(cancelled()),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::new(io::ErrorKind::TimedOut, "H2 ACK fixture completion deadline")),
                result = changed.changed() => result.map_err(io::Error::other)?,
            }
        }
    }

    /// # Errors
    /// Returns cancellation or the unchanged fixture deadline if the exact
    /// recorded event never appears. It does not infer another owner's event.
    pub async fn wait_event_after(
        &self,
        previous: u64,
        kind: H2AckQualificationEventKind,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<H2AckQualificationEvent> {
        let mut changed = self.inner.revision.subscribe();
        loop {
            if cancellation.is_cancelled() {
                return Err(cancelled());
            }
            let _ = changed.borrow_and_update();
            {
                let state = self.inner.state();
                if let Some(event) = state
                    .events
                    .iter()
                    .find(|event| event.id > previous && event.kind == kind)
                {
                    return Ok(event.clone());
                }
                if state.event_overflow > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "H2 ACK event recorder overflowed",
                    ));
                }
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(cancelled()),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::new(io::ErrorKind::TimedOut, "H2 ACK fixture event deadline")),
                result = changed.changed() => result.map_err(io::Error::other)?,
            }
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> H2AckQualificationSessionSnapshot {
        let state = self.inner.state();
        H2AckQualificationSessionSnapshot {
            sequence: self.inner.sequence,
            core_session: state.core_session,
            socks_peer: state.socks_peer,
            protocol_session_id: state.protocol_session_id.clone(),
            periods_required: self.inner.run.periods,
            ready_at: state.ready_at,
            window_started: state.window_started,
            window_finished: state.window_finished,
            ack_started_at: state.ack_started_at,
            ack_exited_at: state.ack_exited_at,
            ack_joined_at: state.ack_joined_at,
            ack_join_panicked: state.ack_join_panicked,
            ack_failures: state.ack_failures,
            session_finished_at: state.session_finished_at,
            frontend_finished_at: state.frontend_finished_at,
            waits_registered: state.next_wait,
            periodic_checks: state.periodic_checks,
            initial_checks: state.initial_checks,
            progress_checks: state.progress_checks,
            excluded_before_ready: state.excluded_before_ready,
            pre_ready_periods_buffered: state.pre_ready_periods.len(),
            pre_ready_periods_peak: state.pre_ready_periods_peak,
            pre_ready_capacity_peak: state.pre_ready_capacity_peak,
            pre_ready_periods_recovered: state.pre_ready_periods_recovered,
            pre_ready_period_overflow: state.pre_ready_period_overflow,
            pre_ready_period_limit: MAX_PERIODS,
            extra_periods: state.extra_periods,
            event_overflow: state.event_overflow,
            invalid_transitions: state.invalid_transitions,
            periods: state.periods.clone(),
            events: state.events.clone(),
        }
    }
}

fn bind_index<K: Ord>(
    index: &Mutex<BTreeMap<K, Option<Weak<SessionInner>>>>,
    key: K,
    session: &Arc<SessionInner>,
) {
    use std::collections::btree_map::Entry;
    let mut index = index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match index.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(Some(Arc::downgrade(session)));
        }
        Entry::Occupied(mut entry) => {
            let same = entry
                .get()
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|old| Arc::ptr_eq(&old, session));
            if !same {
                entry.insert(None);
            }
        }
    }
}

fn indexed_session<K: Ord>(
    index: &Mutex<BTreeMap<K, Option<Weak<SessionInner>>>>,
    key: &K,
) -> Option<H2AckQualificationSession> {
    let inner = index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(key)?
        .as_ref()?
        .upgrade()?;
    Some(H2AckQualificationSession { inner })
}

#[cfg(test)]
mod owner_lookup_tests {
    use super::*;

    #[test]
    fn actual_peer_and_core_indexes_do_not_substitute_collector_ordinals_or_keep_owners_alive() {
        let run = H2AckQualification::new(2, 1, 8).unwrap();
        run.bind_core("lookup-owner", H2AckExecutionMode::Native)
            .unwrap();
        let first = run.claim_session().unwrap();
        let second = run.claim_session().unwrap();
        let one = H2AckCoreSessionSource::NativeCore {
            core_session_id: 42,
        };
        let two = H2AckCoreSessionSource::NativeCore {
            core_session_id: 71,
        };
        let peer_one = "127.0.0.1:41001".parse().unwrap();
        let peer_two = "127.0.0.1:41002".parse().unwrap();
        first.bind_core_session(one).unwrap();
        second.bind_core_session(two).unwrap();
        first.bind_socks_peer(peer_one).unwrap();
        second.bind_socks_peer(peer_two).unwrap();
        assert_eq!(
            run.find_session_by_core_source(one)
                .unwrap()
                .qualification_sequence(),
            first.qualification_sequence()
        );
        assert_eq!(
            run.find_session_by_socks_peer(peer_two)
                .unwrap()
                .qualification_sequence(),
            second.qualification_sequence()
        );
        assert!(
            run.find_session_by_core_source(H2AckCoreSessionSource::NativeCore {
                core_session_id: first.qualification_sequence(),
            })
            .is_none()
        );
        first.bind_core_session(one).unwrap();
        first.bind_socks_peer(peer_one).unwrap();
        assert!(run.find_session_by_socks_peer(peer_one).is_some());
        assert!(first.bind_socks_peer(peer_two).is_err());
        assert_eq!(
            run.find_session_by_socks_peer(peer_two)
                .unwrap()
                .qualification_sequence(),
            second.qualification_sequence()
        );
        let weak_session = Arc::downgrade(&first.inner);
        let weak_metadata = Arc::downgrade(&run.inner.metadata);
        drop(run);
        drop(first);
        drop(second);
        assert!(weak_session.upgrade().is_none());
        assert!(weak_metadata.upgrade().is_none());
    }

    #[test]
    fn ambiguous_owner_indexes_never_choose_a_socket_and_failures_survive_event_overflow() {
        let run = H2AckQualification::new(2, 1, 1).unwrap();
        run.bind_core("ambiguous-owner", H2AckExecutionMode::Native)
            .unwrap();
        let first = run.claim_session().unwrap();
        let second = run.claim_session().unwrap();
        let source = H2AckCoreSessionSource::NativeCore {
            core_session_id: 42,
        };
        let peer = "127.0.0.1:41001".parse().unwrap();
        for session in [&first, &second] {
            session.bind_core_session(source).unwrap();
            session.bind_socks_peer(peer).unwrap();
        }
        assert!(run.find_session_by_core_source(source).is_none());
        assert!(run.find_session_by_socks_peer(peer).is_none());
        assert_eq!(run.snapshot().duplicate_core_sessions, 1);
        let at = Instant::now();
        first.observe(AckTimingEvent::Started { at });
        first.observe(AckTimingEvent::Failed {
            at,
            category: "recorded_owner_failure",
        });
        first.observe(AckTimingEvent::Exited { at });
        first.observe(AckTimingEvent::Joined {
            at,
            panicked: false,
        });
        let snapshot = first.snapshot();
        assert_eq!(snapshot.ack_failures, 1);
        assert_eq!(snapshot.ack_join_panicked, Some(false));
        assert!(snapshot.event_overflow > 0);
        assert!(!snapshot.has_complete_periods());
    }
}

impl AckTimingObserver for H2AckQualificationSession {
    fn record(&self, event: AckTimingEvent) {
        self.observe(event);
    }
}

fn defer_pre_ready_period(
    state: &mut SessionState,
    period: H2AckQualificationPeriod,
    limit: usize,
) -> PendingPeriod {
    let growth = (limit - state.pre_ready_periods.capacity().min(limit))
        .min(state.pre_ready_periods.capacity().max(1));
    if state.pre_ready_periods.len() >= limit
        || (state.pre_ready_periods.len() == state.pre_ready_periods.capacity()
            && state.pre_ready_periods.try_reserve_exact(growth).is_err())
    {
        // No rolling replacement: losing the original first eligible period
        // must remain a qualification failure even if later periods are valid.
        state.pre_ready_period_overflow += 1;
        state.event_overflow += 1;
        return PendingPeriod::Excluded;
    }
    let index = state.pre_ready_periods.len();
    state.pre_ready_periods.push(period);
    state.pre_ready_periods_peak = state.pre_ready_periods_peak.max(index + 1);
    state.pre_ready_capacity_peak = state
        .pre_ready_capacity_peak
        .max(state.pre_ready_periods.capacity());
    PendingPeriod::Deferred(index)
}

fn select_ready_period(
    state: &mut SessionState,
    period: H2AckQualificationPeriod,
    required: usize,
) -> PendingPeriod {
    if state
        .ready_at
        .is_none_or(|ready| period.wait.registered < ready)
    {
        state.excluded_before_ready += 1;
        return PendingPeriod::Excluded;
    }
    if state.periods.len() == required {
        state.extra_periods += 1;
        return PendingPeriod::Excluded;
    }
    let index = state.periods.len();
    if index == 0 {
        // Canonical start is the first original period actually selected.
        // Registration-time hints may have been published before READY.
        state.window_started = Some(period.wait.registered);
    }
    state.periods.push(period);
    PendingPeriod::Selected(index)
}

fn reconcile_ready_periods(state: &mut SessionState, required: usize) {
    let pending = state.pending_period.take();
    // Transfer the bounded buffer, preserving the original wait order and
    // timestamps. Its storage is released before returning from READY.
    for (index, period) in std::mem::take(&mut state.pre_ready_periods)
        .into_iter()
        .enumerate()
    {
        let selected = select_ready_period(state, period, required);
        if matches!(selected, PendingPeriod::Selected(_)) {
            state.pre_ready_periods_recovered += 1;
        }
        if matches!(pending, Some(PendingPeriod::Deferred(pending_index)) if pending_index == index)
        {
            // A started check may finish after READY. Its one original finish
            // callback must update the newly selected slot, not stale storage.
            state.pending_period = Some(selected);
        }
    }
    match pending {
        Some(PendingPeriod::Deferred(_)) => {
            if state.pending_period.is_none() {
                state.invalid_transitions += 1;
                state.pending_period = Some(PendingPeriod::Excluded);
            }
        }
        other => state.pending_period = other,
    }
    if state.window_started.is_none()
        && let Some(wait) = state.active_wait
        && state.ready_at.is_some_and(|ready| wait.registered >= ready)
    {
        state.window_started = Some(wait.registered);
    }
    finish_recorded_window(state, required);
}

fn finish_recorded_window(state: &mut SessionState, required: usize) {
    if state.window_finished.is_none() && complete_periods(state, required) {
        // Late metadata delivery cannot substitute its own callback time for
        // the original last check's actual finish time.
        state.window_finished = state
            .periods
            .last()
            .and_then(|period| period.check_finished);
    }
}

fn complete_periods(state: &SessionState, required: usize) -> bool {
    state.invalid_transitions == 0
        && state.ack_failures == 0
        && state.event_overflow == 0
        && state.core_session.is_some()
        && state.protocol_session_id.is_some()
        && state.ready_at.is_some()
        && state.window_started == state.periods.first().map(|period| period.wait.registered)
        && state.periods.len() == required
        && state.periods.iter().all(|period| {
            period.check_started >= period.wait.planned
                && period
                    .check_finished
                    .is_some_and(|finished| finished >= period.check_started)
        })
}

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value != "unavailable" && value.len() <= MAX_ID_BYTES
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "H2 ACK observation wait cancelled",
    )
}

#[cfg(test)]
mod tests {
    // Synthetic timestamps exercise recorder transitions. These tests are not
    // real-clock ACK timing, Core, network, or performance qualification.
    use super::*;
    use std::future::Future;
    use std::task::{Context, Waker};
    use std::time::Duration;

    fn bound_session(
        run: &H2AckQualification,
        sequence: usize,
        mode: H2AckExecutionMode,
    ) -> H2AckQualificationSession {
        let session = run.session(sequence).unwrap();
        session
            .bind_core_session(match mode {
                H2AckExecutionMode::Sync => H2AckCoreSessionSource::SyncListenerAdmission {
                    inbound_index: 3,
                    accepted_sequence: sequence + 90,
                },
                H2AckExecutionMode::Native => H2AckCoreSessionSource::NativeCore {
                    core_session_id: sequence + 90,
                },
            })
            .unwrap();
        session
            .bind_protocol_session(&format!("protocol-{sequence}"))
            .unwrap();
        session
    }
    fn native_run(expected: usize, periods: usize, events: usize) -> H2AckQualification {
        let run = H2AckQualification::new(expected, periods, events).unwrap();
        run.bind_core("core-generation-control", H2AckExecutionMode::Native)
            .unwrap();
        run
    }
    fn period(session: &H2AckQualificationSession, registered: Instant, timer: u64) -> Instant {
        let planned = registered + Duration::from_millis(20);
        let checked = planned + Duration::from_nanos(1);
        let finished = checked + Duration::from_nanos(1);
        session.observe(AckTimingEvent::WaitRegistered(H2AckWaitObservation {
            registered,
            planned,
            timer_registration_id: Some(timer),
        }));
        session.observe(AckTimingEvent::CheckStarted {
            cause: H2AckQualificationCause::Periodic,
            at: checked,
            timer_registration_id: Some(timer),
        });
        session.observe(AckTimingEvent::CheckFinished {
            cause: H2AckQualificationCause::Periodic,
            at: finished,
        });
        finished
    }

    #[test]
    fn h2_ready_same_timestamp_after_registration_keeps_original_first_wait() {
        for mode in [H2AckExecutionMode::Sync, H2AckExecutionMode::Native] {
            let run = H2AckQualification::new(1, 1, 8).unwrap();
            run.bind_core("ready-registration-control", mode).unwrap();
            let session = bound_session(&run, 0, mode);
            let registered = Instant::now();
            let planned = registered + Duration::from_millis(20);
            let timer = (mode == H2AckExecutionMode::Native).then_some(9);
            session.ack_started(registered);
            let original = session.wait_registered(registered, planned, timer);
            assert!(session.snapshot().window_started.is_none());
            // Both timestamps are identical, but Register publishes first.
            session.mark_ready(registered);
            assert_eq!(session.latest_wait(), Some(original));
            assert_eq!(session.snapshot().window_started, Some(registered));
            session.check_started(H2AckQualificationCause::Periodic, planned, timer);
            session.check_finished(H2AckQualificationCause::Periodic, planned);
            let snapshot = session.snapshot();
            assert!(snapshot.has_complete_periods());
            assert_eq!(snapshot.periods[0].wait, original);
            assert_eq!(snapshot.window_finished, Some(planned));
            assert_eq!(snapshot.pre_ready_periods_peak, 0);
            assert_eq!(snapshot.pre_ready_capacity_peak, 0);
        }
    }

    #[test]
    fn h2_late_ready_remaps_an_already_started_period_finish_once() {
        let run = native_run(1, 1, 8);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let registered = Instant::now();
        let planned = registered + Duration::from_millis(20);
        session.ack_started(registered);
        let original = session.wait_registered(registered, planned, Some(1));
        session.check_started(H2AckQualificationCause::Periodic, planned, Some(1));
        assert_eq!(session.snapshot().pre_ready_periods_buffered, 1);
        assert_eq!(session.snapshot().periods, [] as [crate::xhttp_h2_ack_qualification::H2AckQualificationPeriod; 0]);
        session.mark_ready(registered);
        let pending = session.snapshot();
        assert_eq!(pending.periods[0].wait, original);
        assert_eq!(pending.periods[0].check_finished, None);
        assert_eq!(pending.pre_ready_periods_buffered, 0);
        assert_eq!(pending.pre_ready_periods_recovered, 1);
        session.check_finished(
            H2AckQualificationCause::Periodic,
            planned + Duration::from_nanos(10),
        );
        let complete = session.snapshot();
        assert!(complete.has_complete_periods());
        assert_eq!(complete.window_started, Some(registered));
        assert_eq!(complete.window_finished, complete.periods[0].check_finished);
        assert_eq!(complete.invalid_transitions, 0);
    }

    #[test]
    fn h2_late_ready_excludes_a_partial_started_wait_without_losing_next_period() {
        let run = native_run(1, 1, 8);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        let planned = start + Duration::from_millis(20);
        session.ack_started(start);
        let _ = session.wait_registered(start, planned, Some(1));
        session.check_started(H2AckQualificationCause::Periodic, planned, Some(1));
        session.mark_ready(start + Duration::from_millis(5));
        session.check_finished(H2AckQualificationCause::Periodic, planned);
        assert_eq!(session.snapshot().periods, [] as [crate::xhttp_h2_ack_qualification::H2AckQualificationPeriod; 0]);
        assert_eq!(session.snapshot().excluded_before_ready, 1);
        let next = start + Duration::from_millis(21);
        period(&session, next, 2);
        let snapshot = session.snapshot();
        assert!(snapshot.has_complete_periods());
        assert_eq!(snapshot.window_started, Some(next));
        assert_eq!(snapshot.pre_ready_periods_recovered, 0);
        assert_eq!(snapshot.invalid_transitions, 0);
    }

    #[test]
    fn h2_late_ready_recovers_completed_periods_before_the_next_active_wait() {
        let run = native_run(1, 2, 8);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        session.ack_started(start);
        period(&session, start, 1);
        let ready = start + Duration::from_millis(21);
        period(&session, ready, 2);
        let finish = period(&session, start + Duration::from_millis(42), 3);
        let next = session.wait_registered(
            start + Duration::from_millis(63),
            start + Duration::from_millis(83),
            Some(4),
        );
        // Actual READY happened before wait 2, but metadata is delivered after
        // checks 2 and 3 finished and wait 4 registered. No period is recreated.
        session.mark_ready(ready);
        let snapshot = session.snapshot();
        assert!(snapshot.has_complete_periods());
        assert_eq!(snapshot.window_started, Some(ready));
        assert_eq!(snapshot.window_finished, Some(finish));
        assert_eq!(snapshot.periods[0].wait.id, 2);
        assert_eq!(snapshot.periods[1].wait.id, 3);
        assert_eq!(snapshot.pre_ready_periods_recovered, 2);
        assert_eq!(snapshot.pre_ready_periods_peak, 3);
        assert_eq!(snapshot.excluded_before_ready, 1);
        assert_eq!(session.latest_wait(), Some(next));
        session.check_started(H2AckQualificationCause::Periodic, next.planned, Some(4));
        session.check_finished(H2AckQualificationCause::Periodic, next.planned);
        assert_eq!(session.snapshot().extra_periods, 1);
        assert_eq!(session.snapshot().window_finished, Some(finish));
    }

    #[test]
    fn h2_pre_ready_period_bound_is_independent_of_sparse_event_capacity() {
        let run = native_run(1, 150, 2);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        session.ack_started(start);
        let mut last = start;
        for index in 0..700_u64 {
            last = period(
                &session,
                start + Duration::from_millis(index * 21),
                index + 1,
            );
        }
        let ready = start + Duration::from_millis(550 * 21);
        session.mark_ready(ready);
        let snapshot = session.snapshot();
        assert!(snapshot.has_complete_periods());
        assert_eq!(snapshot.periods[0].wait.id, 551);
        assert_eq!(snapshot.periods[149].wait.id, 700);
        assert_eq!(snapshot.window_started, Some(ready));
        assert_eq!(snapshot.window_finished, Some(last));
        assert_eq!(snapshot.pre_ready_period_limit, MAX_PERIODS);
        assert_eq!(snapshot.pre_ready_periods_peak, 700);
        assert!(snapshot.pre_ready_capacity_peak <= MAX_PERIODS);
        assert_eq!(snapshot.pre_ready_periods_buffered, 0);
        assert_eq!(snapshot.pre_ready_periods_recovered, 150);
        assert_eq!(snapshot.excluded_before_ready, 550);
        assert_eq!(snapshot.event_overflow, 0);
        assert_eq!(snapshot.invalid_transitions, 0);
    }

    #[test]
    fn h2_pre_ready_period_overflow_preserves_original_records_and_fails() {
        let run = native_run(1, 2, 8);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        session.ack_started(start);
        for index in 0..=MAX_PERIODS {
            period(
                &session,
                start + Duration::from_millis(index as u64 * 21),
                index as u64 + 1,
            );
        }
        let overflow = session.snapshot();
        assert_eq!(overflow.pre_ready_periods_buffered, MAX_PERIODS);
        assert_eq!(overflow.pre_ready_period_overflow, 1);
        assert_eq!(overflow.event_overflow, 1);
        session.mark_ready(start);
        let snapshot = session.snapshot();
        assert_eq!(snapshot.periods[0].wait.id, 1);
        assert_eq!(snapshot.periods[1].wait.id, 2);
        assert_eq!(snapshot.extra_periods, MAX_PERIODS - 2);
        assert_eq!(snapshot.pre_ready_periods_buffered, 0);
        assert_eq!(snapshot.pre_ready_period_overflow, 1);
        assert_eq!(snapshot.window_finished, None);
        assert!(!snapshot.has_complete_periods());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_qualification_first_150_finish_before_another_session_ready() {
        let run = native_run(2, 150, 16);
        let first = bound_session(&run, 0, H2AckExecutionMode::Native);
        let second = bound_session(&run, 1, H2AckExecutionMode::Native);
        let start = Instant::now();
        first.ack_started(start);
        first.mark_ready(start);
        second.ack_started(start);
        let mut finished = start;
        for ordinal in 0..150_u64 {
            finished = period(
                &first,
                start + Duration::from_millis(ordinal * 21),
                ordinal + 1,
            );
        }
        first
            .wait_complete(
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let before = run.snapshot();
        assert_eq!((before.ready_sessions, before.complete_sessions), (1, 1));
        assert!(before.sessions[0].has_complete_periods());
        assert!(before.sessions[1].ready_at.is_none());
        assert_eq!(before.sessions[0].periods.len(), 150);
        assert_eq!(
            before.sessions[0].core_session,
            Some(H2AckCoreSessionSource::NativeCore {
                core_session_id: 90
            })
        );
        assert_eq!(before.sessions[0].sequence, 0);
        first.observe(AckTimingEvent::Exited {
            at: finished + Duration::from_nanos(1),
        });
        assert!(first.snapshot().ack_joined_at.is_none());
        first.observe(AckTimingEvent::Joined {
            at: finished + Duration::from_nanos(2),
            panicked: false,
        });
        assert_eq!(first.snapshot().ack_join_panicked, Some(false));
        let second_ready = start + Duration::from_secs(5);
        second.mark_ready(second_ready);
        period(&second, second_ready, 1001);
        assert_eq!(
            run.snapshot().sessions[0].periods,
            before.sessions[0].periods
        );
        assert_eq!(second.snapshot().window_started, Some(second_ready));
    }

    #[test]
    fn h2_qualification_excludes_partial_ready_and_nonperiodic_checks() {
        let run = native_run(1, 2, 16);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        session.ack_started(start);
        session.check_started(H2AckQualificationCause::Initial, start, None);
        session.check_finished(H2AckQualificationCause::Initial, start);
        let first = session.wait_registered(start, start + Duration::from_millis(20), Some(1));
        session.mark_ready(start + Duration::from_millis(5));
        session.check_started(
            H2AckQualificationCause::Progress,
            start + Duration::from_millis(10),
            None,
        );
        session.check_finished(
            H2AckQualificationCause::Progress,
            start + Duration::from_millis(11),
        );
        assert_eq!(session.latest_wait(), Some(first));
        session.check_started(H2AckQualificationCause::Periodic, first.planned, Some(1));
        session.check_finished(H2AckQualificationCause::Periodic, first.planned);
        assert_eq!(session.snapshot().periods, [] as [crate::xhttp_h2_ack_qualification::H2AckQualificationPeriod; 0]);
        period(&session, start + Duration::from_millis(21), 2);
        let incomplete = session.snapshot();
        assert_eq!(
            (
                incomplete.initial_checks,
                incomplete.progress_checks,
                incomplete.excluded_before_ready
            ),
            (1, 1, 1)
        );
        assert!(incomplete.window_finished.is_none());
        period(&session, start + Duration::from_millis(42), 3);
        period(&session, start + Duration::from_millis(63), 4);
        let snapshot = session.snapshot();
        assert!(snapshot.has_complete_periods());
        assert_eq!(snapshot.periods[0].wait.id, 2);
        assert_eq!(snapshot.extra_periods, 1);
        assert_eq!(snapshot.invalid_transitions, 0);
    }

    #[test]
    fn h2_qualification_rejects_early_mismatched_duplicate_and_unfinished_periods() {
        for cause in ["early", "mismatch", "duplicate", "unfinished"] {
            let run = native_run(1, 1, 8);
            let session = bound_session(&run, 0, H2AckExecutionMode::Native);
            let start = Instant::now();
            session.ack_started(start);
            session.mark_ready(start);
            let wait = session.wait_registered(start, start + Duration::from_millis(20), Some(11));
            if cause == "duplicate" {
                let _ = session.wait_registered(start, start + Duration::from_millis(20), Some(12));
                assert_eq!(session.latest_wait(), Some(wait));
            }
            let checked = if cause == "early" {
                wait.planned.checked_sub(Duration::from_nanos(1)).expect("test Instant has preceding nanosecond")
            } else {
                wait.planned
            };
            let id = if cause == "mismatch" {
                Some(12)
            } else {
                Some(11)
            };
            session.check_started(H2AckQualificationCause::Periodic, checked, id);
            if cause != "unfinished" {
                session.check_finished(H2AckQualificationCause::Periodic, checked);
            }
            let snapshot = session.snapshot();
            assert!(!snapshot.has_complete_periods(), "{cause}");
            if cause == "unfinished" {
                assert_eq!(snapshot.periods[0].check_finished, None);
            } else {
                assert!(snapshot.invalid_transitions > 0, "{cause}");
            }
        }
    }

    #[test]
    fn h2_qualification_overflow_retains_independent_exit_and_join_evidence() {
        let run = native_run(1, 1, 1);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let start = Instant::now();
        session.ack_started(start);
        session.mark_ready(start); // Sparse event overflows; state is still recorded.
        session.observe(AckTimingEvent::Exited {
            at: start + Duration::from_millis(1),
        });
        assert_eq!(session.snapshot().ack_joined_at, None);
        session.observe(AckTimingEvent::Joined {
            at: start + Duration::from_millis(2),
            panicked: true,
        });
        let snapshot = session.snapshot();
        assert_eq!(snapshot.events.len(), 1);
        assert_eq!(snapshot.event_overflow, 3);
        assert_eq!(
            snapshot.ack_exited_at,
            Some(start + Duration::from_millis(1))
        );
        assert_eq!(
            snapshot.ack_joined_at,
            Some(start + Duration::from_millis(2))
        );
        assert_eq!(snapshot.ack_join_panicked, Some(true));
        assert!(!snapshot.has_complete_periods());

        let other = native_run(1, 1, 8);
        let session = bound_session(&other, 0, H2AckExecutionMode::Native);
        session.ack_started(start);
        session.observe(AckTimingEvent::Joined {
            at: start + Duration::from_millis(1),
            panicked: false,
        });
        let snapshot = session.snapshot();
        assert!(snapshot.ack_exited_at.is_none());
        assert!(snapshot.ack_joined_at.is_some()); // Preserve the supplied event; do not invent Exit.
        assert!(snapshot.invalid_transitions > 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_qualification_event_waits_use_recorded_state_and_survive_waiter_drop() {
        let run = native_run(1, 1, 16);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let observer = session.timing_observer();
        let token = CancellationToken::new();
        let start = Instant::now();
        observer.record(AckTimingEvent::Started { at: start });
        session.mark_ready(start);
        let mut first_waiter = Box::pin(session.wait_after(0, &token));
        assert!(
            first_waiter
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(first_waiter);
        let mut next_waiter = Box::pin(session.wait_after(0, &token));
        assert!(
            next_waiter
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let planned = start + Duration::from_millis(20);
        observer.record(AckTimingEvent::WaitRegistered(H2AckWaitObservation {
            registered: start,
            planned,
            timer_registration_id: Some(21),
        }));
        let wait = next_waiter.await.unwrap();
        assert_eq!(
            (wait.registered, wait.planned, wait.timer_registration_id),
            (start, planned, Some(21))
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut complete = Box::pin(session.wait_complete(deadline, &token));
        assert!(
            complete
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        observer.record(AckTimingEvent::CheckStarted {
            cause: H2AckQualificationCause::Periodic,
            at: planned,
            timer_registration_id: Some(21),
        });
        observer.record(AckTimingEvent::CheckFinished {
            cause: H2AckQualificationCause::Periodic,
            at: planned,
        });
        complete.await.unwrap();
        observer.record(AckTimingEvent::Exited { at: planned });
        let mut joined = Box::pin(session.wait_event_after(
            0,
            H2AckQualificationEventKind::AckOwnerJoined,
            deadline,
            &token,
        ));
        assert!(
            joined
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        observer.record(AckTimingEvent::Joined {
            at: planned,
            panicked: false,
        });
        assert_eq!(joined.await.unwrap().panicked, Some(false));
        token.cancel();
        assert_eq!(
            session
                .wait_after(wait.id, &token)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_qualification_provenance_bounds_and_fixed_fixture_deadlines_are_explicit() {
        assert!(H2AckQualification::new(0, 150, 16).is_err());
        assert!(H2AckQualification::new(2049, 150, 16).is_err());
        assert!(H2AckQualification::new(1, 1025, 16).is_err());
        assert!(H2AckQualification::new(1, 150, 257).is_err());
        let run = H2AckQualification::new(1, 1, 16).unwrap();
        run.bind_core("sync-core", H2AckExecutionMode::Sync)
            .unwrap();
        let session = bound_session(&run, 0, H2AckExecutionMode::Sync);
        assert!(run.session(0).is_err());
        assert!(run.session(1).is_err());
        let now = Instant::now();
        session.ack_started(now);
        session.mark_ready(now);
        let wait = session.wait_registered(now, now + Duration::from_millis(20), None);
        assert_eq!(
            session
                .wait_after_sync(0, now + Duration::from_secs(1))
                .unwrap(),
            wait
        );
        assert_eq!(wait.timer_registration_id, None);
        assert_eq!(
            session
                .wait_after_sync(wait.id, Instant::now().checked_sub(Duration::from_millis(1)).expect("test Instant has preceding millisecond"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            session
                .wait_complete(
                    Instant::now().checked_sub(Duration::from_millis(1)).expect("test Instant has preceding millisecond"),
                    &CancellationToken::new()
                )
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(
            run.bind_core("sync-core", H2AckExecutionMode::Sync)
                .is_err()
        );
        assert_eq!(run.snapshot().registration_failures, 2);
        assert_eq!(run.snapshot().invalid_core_bindings, 1);

        let other = native_run(1, 1, 16);
        let unbound = other.session(0).unwrap();
        unbound.bind_protocol_session("real-protocol-id").unwrap();
        unbound.mark_ready(now);
        assert!(unbound.snapshot().core_session.is_none());
        assert!(unbound.snapshot().invalid_transitions > 0);
        assert!(
            unbound
                .bind_core_session(H2AckCoreSessionSource::SyncListenerAdmission {
                    inbound_index: 0,
                    accepted_sequence: 0
                })
                .is_err()
        );
    }

    #[test]
    fn h2_qualification_metadata_has_no_run_session_cycle_or_unbounded_detail() {
        let run = native_run(1, 1, 4);
        let session = bound_session(&run, 0, H2AckExecutionMode::Native);
        let weak_run = Arc::downgrade(&run.inner);
        let weak_session = Arc::downgrade(&session.inner);
        let mut event =
            H2AckQualificationEvent::new(H2AckQualificationEventKind::Decision, Instant::now());
        event.detail = "測".repeat(600);
        session.event(event);
        assert_eq!(
            session.snapshot().events[0].detail.chars().count(),
            MAX_DETAIL_CHARS
        );
        drop(run);
        assert!(weak_run.upgrade().is_none());
        drop(session);
        assert!(weak_session.upgrade().is_none());
    }

    #[test]
    fn h2_qualification_snapshot_exposes_cross_session_identity_duplicates() {
        let run = native_run(2, 1, 4);
        for sequence in 0..2 {
            let session = run.session(sequence).unwrap();
            session
                .bind_core_session(H2AckCoreSessionSource::NativeCore {
                    core_session_id: 90,
                })
                .unwrap();
            session.bind_protocol_session("same-protocol").unwrap();
        }
        let snapshot = run.snapshot();
        assert_eq!(snapshot.duplicate_core_sessions, 1);
        assert_eq!(snapshot.duplicate_protocol_sessions, 1);
    }

    #[test]
    fn h2_qualification_claim_is_bounded_and_independent_of_core_admission_ids() {
        let run = native_run(3, 1, 4);
        let explicit = run.session(1).unwrap();
        let first = run.claim_session().unwrap();
        let next = run.claim_session().unwrap();
        assert_eq!(
            (
                first.qualification_sequence(),
                next.qualification_sequence()
            ),
            (0, 2)
        );
        assert!(first.snapshot().core_session.is_none());
        assert!(first.snapshot().protocol_session_id.is_none());
        for (session, core_id, protocol) in [
            (&first, 42, "first"),
            (&explicit, 701, "explicit"),
            (&next, 900, "next"),
        ] {
            session
                .bind_core_session(H2AckCoreSessionSource::NativeCore {
                    core_session_id: core_id,
                })
                .unwrap();
            session.bind_protocol_session(protocol).unwrap();
        }
        assert!(run.claim_session().is_err());
        let snapshot = run.snapshot();
        assert_eq!(snapshot.sessions.len(), 3);
        assert_eq!(snapshot.registration_failures, 1);
        assert_eq!(
            snapshot.sessions[2].core_session,
            Some(H2AckCoreSessionSource::NativeCore {
                core_session_id: 900
            })
        );
        assert_eq!(
            snapshot.duplicate_core_sessions + snapshot.duplicate_protocol_sessions,
            0
        );
    }
}
