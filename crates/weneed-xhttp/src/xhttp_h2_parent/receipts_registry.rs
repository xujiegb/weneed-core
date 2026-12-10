// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicU32, AtomicU64, CancellationToken, ConnectionBudget, ConnectionPermit,
    ControlObserver, Duration, H2ControlFrameReport, H2_ALPN, Instant, JoinHandle, Mutex, Notify,
    Ordering, PacketPreflightFailure, PlatformNetwork, fmt, response_complete60, std_mpsc, thread,
};
#[cfg(feature = "experimental-h2-async")]
use super::{Context, Poll, oneshot};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{AtomicUsize, admission_observation86, io, response_observation55};

#[derive(Clone, Copy)]
pub(super) enum ParentWaitPolicy {
    SyncPoll,
    #[cfg(feature = "experimental-h2-async")]
    NativeEvent,
}

impl ParentWaitPolicy {
    pub(super) const fn is_native(self) -> bool {
        match self {
            Self::SyncPoll => false,
            #[cfg(feature = "experimental-h2-async")]
            Self::NativeEvent => true,
        }
    }
}

#[derive(Clone)]
pub(super) struct ParentCancellation {
    pub(super) token: CancellationToken,
    pub(super) policy: ParentWaitPolicy,
    pub(super) counters: Arc<ParentDriverCounters>,
}

#[derive(Default)]
pub(super) struct ParentDriverCounters {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) soak62_tcp: Mutex<Option<crate::h2_legacy_reset_test_proof::TcpTuple>>,
    pub(super) numeric: Arc<crate::h2_numeric::H2NumericCounters>,
    pub(super) control_frames: ControlObserver,
    pub(super) control_owner_id: AtomicU64,
    pub(super) control_connection_id: AtomicU64,
    pub(super) control_last_stream_id: AtomicU32,
    pub(super) streams_opened: AtomicU64,
    pub(super) requests_inflight: std::sync::atomic::AtomicI64,
    pub(super) send_capacity_waits: AtomicU64,
    pub(super) request_tasks_started: AtomicU64,
    pub(super) request_slots_started: AtomicU64,
    pub(super) request_tasks_returned: AtomicU64,
    pub(super) request_tasks_joined: AtomicU64,
    pub(super) request_tasks_cancelled_joined: AtomicU64,
    pub(super) request_tasks_panicked_joined: AtomicU64,
    pub(super) request_owners_created: AtomicU64,
    pub(super) request_owners_dropped: AtomicU64,
    pub(super) connection_tasks_started: AtomicU64,
    pub(super) connection_tasks_joined: AtomicU64,
    pub(super) h2_connections: AtomicU64,
}

impl ParentDriverCounters {
    pub(super) fn begin_response_witness(&self) -> response_complete60::OpenGuard {
        self.control_frames.begin_response_open(
            self.control_owner_id.load(Ordering::Relaxed),
            self.control_connection_id.load(Ordering::Relaxed),
            self.control_last_stream_id.load(Ordering::Relaxed),
        )
    }
    pub(super) fn note_assigned_stream(&self, stream: u32) {
        self.control_last_stream_id.store(stream, Ordering::Relaxed);
        self.control_frames.note_assigned(
            self.control_owner_id.load(Ordering::Relaxed),
            self.control_connection_id.load(Ordering::Relaxed),
            stream,
        );
    }
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn with_numeric(numeric: Arc<crate::h2_numeric::H2NumericCounters>) -> Self {
        Self::with_control_observer(ControlObserver::default(), 0, numeric)
    }
    pub(super) fn with_control_observer(
        control_frames: ControlObserver,
        owner_id: u64,
        numeric: Arc<crate::h2_numeric::H2NumericCounters>,
    ) -> Self {
        Self {
            numeric,
            control_frames,
            control_owner_id: AtomicU64::new(owner_id),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            soak62_tcp: Mutex::new(None),
            control_connection_id: AtomicU64::new(0),
            control_last_stream_id: AtomicU32::new(0),
            streams_opened: AtomicU64::new(0),
            requests_inflight: std::sync::atomic::AtomicI64::new(0),
            send_capacity_waits: AtomicU64::new(0),
            request_tasks_started: AtomicU64::new(0),
            request_slots_started: AtomicU64::new(0),
            request_tasks_returned: AtomicU64::new(0),
            request_tasks_joined: AtomicU64::new(0),
            request_tasks_cancelled_joined: AtomicU64::new(0),
            request_tasks_panicked_joined: AtomicU64::new(0),
            request_owners_created: AtomicU64::new(0),
            request_owners_dropped: AtomicU64::new(0),
            connection_tasks_started: AtomicU64::new(0),
            connection_tasks_joined: AtomicU64::new(0),
            h2_connections: AtomicU64::new(0),
        }
    }
}

pub(super) struct RequestOwnerDrop(pub(super) Arc<ParentDriverCounters>, pub(super) Arc<Notify>);
impl Drop for RequestOwnerDrop {
    fn drop(&mut self) {
        self.0
            .request_owners_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.1.notify_waiters();
    }
}

pub(super) struct NotifyOwnerDrop(pub(super) Arc<Notify>);
impl Drop for NotifyOwnerDrop {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

pub(super) trait ParentJoinRescue: Send + Sync {
    #[cfg(feature = "experimental-h2-async")]
    fn poll_parent_join(&self, id: u64, cx: &mut Context<'_>) -> Poll<()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2RequestJoinOutcome {
    Joined,
    Cancelled,
    Panicked,
    NotStarted,
    #[cfg(feature = "experimental-h2-async")]
    ParentStopped,
    #[cfg(feature = "experimental-h2-async")]
    ParentPanicked,
}
impl H2RequestJoinOutcome {
    #[cfg(feature = "experimental-h2-async")]
    #[must_use]
    pub fn is_panicked(self) -> bool {
        matches!(self, Self::Panicked | Self::ParentPanicked)
    }
}

#[derive(Default)]
// Sync retains the original completion storage, including progress ownership,
// even though only Native H2 consumes its receipt/rescue state.
pub(super) struct ParentCompletion {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_identity: response_observation55::TestParentSerial,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) joined: AtomicBool,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _joined_storage: AtomicBool,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) finished: AtomicBool,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _finished_storage: AtomicBool,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) panicked: AtomicBool,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _panicked_storage: AtomicBool,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) changed: Notify,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _changed_storage: Notify,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) progress: Arc<Notify>,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _progress_owner: Arc<Notify>,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) rescue: Mutex<Option<(std::sync::Weak<dyn ParentJoinRescue>, u64)>>,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _rescue_storage: Mutex<Option<(std::sync::Weak<dyn ParentJoinRescue>, u64)>>,
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[derive(Clone, Debug)]
pub struct TestResponseHeaders {
    pub tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
    pub control_owner_id: u64,
    /// Identity of the held original receipt allocation, not an H2 stream id.
    pub receipt_identity: usize,
    pub parent_identity: usize,
    pub stream_id: u32,
    pub response_path: &'static str,
    pub status: u16,
    pub received_at: Instant,
}

pub(super) struct RequestJoinState {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_long_get_admission: Mutex<Vec<admission_observation86::H2LongGetAdmissionFact>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_receipt_serial: u64,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_response_facts: Mutex<response_observation55::TestResponseFacts>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_expected_responses: AtomicUsize,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_response_headers: Mutex<Vec<TestResponseHeaders>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_headers_invalid: AtomicBool,
    pub(super) outcome: Mutex<Option<H2RequestJoinOutcome>>,
    pub(super) changed: Notify,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) parent: Arc<ParentCompletion>,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _parent_owner: Arc<ParentCompletion>,
}

#[derive(Clone)]
pub struct H2RequestJoinReceipt(pub(super) Arc<RequestJoinState>);

impl H2RequestJoinReceipt {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn test_expect_response(&self) {
        self.0
            .test_expected_responses
            .fetch_add(1, Ordering::AcqRel);
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    #[must_use]
    pub fn test_expected_responses(&self) -> usize {
        self.0.test_expected_responses.load(Ordering::Acquire)
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn test_response_headers_received(
        &self,
        status: u16,
        path: &'static str,
        stream_id: u32,
        control_owner_id: u64,
        tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
    ) {
        let mut events = self.0.test_response_headers.lock().unwrap();
        if events.len() >= 2 || events.iter().any(|event| event.response_path == path) {
            self.0.test_headers_invalid.store(true, Ordering::Release);
        } else {
            events.push(TestResponseHeaders {
                tcp,
                control_owner_id,
                receipt_identity: Arc::as_ptr(&self.0) as usize,
                parent_identity: Arc::as_ptr(&self.0.parent) as usize,
                stream_id,
                response_path: path,
                status,
                received_at: Instant::now(),
            });
        }
        drop(events);
        self.0.changed.notify_waiters();
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub async fn wait_test_response_headers(&self) -> io::Result<Vec<TestResponseHeaders>> {
        loop {
            let changed = self.0.changed.notified();
            let parent = self.0.parent.changed.notified();
            tokio::pin!(changed, parent);
            changed.as_mut().enable();
            parent.as_mut().enable();
            if self.0.test_headers_invalid.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate HTTP response producer observation",
                ));
            }
            let expected = self.test_expected_responses();
            {
                let events = self.0.test_response_headers.lock().unwrap();
                if expected > 0 && events.len() == expected {
                    return Ok(events.clone());
                }
            }
            if expected == 0 || self.join_outcome().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "original request ended without required HTTP HEADERS",
                ));
            }
            tokio::select! { () = &mut changed => (), () = &mut parent => () }
        }
    }

    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn new(parent: Arc<ParentCompletion>) -> Self {
        Self(Arc::new(RequestJoinState {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_long_get_admission: Mutex::new(Vec::new()),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_receipt_serial: Self::test_receipt_serial(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_response_facts: Mutex::new(response_observation55::TestResponseFacts::default()),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_expected_responses: AtomicUsize::new(0),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_response_headers: Mutex::new(Vec::new()),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_headers_invalid: AtomicBool::new(false),
            outcome: Mutex::new(None),
            changed: Notify::new(),
            parent,
        }))
    }
    pub(super) fn publish(&self, outcome: H2RequestJoinOutcome) {
        let mut state = self
            .0
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.is_some() {
            return;
        }
        *state = Some(outcome);
        drop(state);
        self.0.changed.notify_waiters();
    }
    #[cfg(feature = "experimental-h2-async")]
    #[must_use]
    pub fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    #[cfg(feature = "experimental-h2-async")]
    pub fn join_outcome(&self) -> Option<H2RequestJoinOutcome> {
        let outcome = *self
            .0
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        outcome.or_else(|| {
            self.0.parent.joined.load(Ordering::Acquire).then(|| {
                if self.0.parent.panicked.load(Ordering::Acquire) {
                    H2RequestJoinOutcome::ParentPanicked
                } else {
                    H2RequestJoinOutcome::ParentStopped
                }
            })
        })
    }
    #[cfg(feature = "experimental-h2-async")]
    pub async fn wait_joined(&self) -> H2RequestJoinOutcome {
        loop {
            let changed = self.0.changed.notified();
            let parent = self.0.parent.changed.notified();
            tokio::pin!(changed, parent);
            changed.as_mut().enable();
            parent.as_mut().enable();
            if let Some(outcome) = *self
                .0
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                return outcome;
            }
            if self.0.parent.joined.load(Ordering::Acquire) {
                return if self.0.parent.panicked.load(Ordering::Acquire) {
                    H2RequestJoinOutcome::ParentPanicked
                } else {
                    H2RequestJoinOutcome::ParentStopped
                };
            }
            if self.0.parent.finished.load(Ordering::Acquire) {
                let rescue = self
                    .0
                    .parent
                    .rescue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some((rescue, id)) = rescue
                    && let Some(rescue) = rescue.upgrade()
                {
                    let progress = self.0.parent.progress.notified();
                    tokio::pin!(progress);
                    progress.as_mut().enable();
                    tokio::select! {
                        () = progress => {},
                        () = std::future::poll_fn(|cx| rescue.poll_parent_join(id, cx)) => {},
                    }
                    continue;
                }
            }
            tokio::select! { () = changed => {}, () = parent => {} }
        }
    }
}

impl From<CancellationToken> for ParentCancellation {
    fn from(token: CancellationToken) -> Self {
        Self {
            token,
            policy: ParentWaitPolicy::SyncPoll,
            counters: Arc::default(),
        }
    }
}

impl std::ops::Deref for ParentCancellation {
    type Target = CancellationToken;

    fn deref(&self) -> &Self::Target {
        &self.token
    }
}

impl ParentCancellation {
    #[cfg(all(test, feature = "experimental-h2-async"))]
    pub(super) fn native(token: CancellationToken) -> Self {
        Self {
            token,
            policy: ParentWaitPolicy::NativeEvent,
            counters: Arc::default(),
        }
    }
}

pub(super) enum ParentReply<T> {
    Sync(std_mpsc::SyncSender<T>),
    #[cfg(feature = "experimental-h2-async")]
    Native {
        sender: oneshot::Sender<T>,
        receipt: H2RequestJoinReceipt,
    },
}

impl<T> ParentReply<T> {
    pub(super) fn send(self, value: T) -> Result<(), T> {
        match self {
            Self::Sync(reply) => reply.send(value).map_err(|error| error.0),
            #[cfg(feature = "experimental-h2-async")]
            Self::Native { sender, .. } => sender.send(value),
        }
    }
    pub(super) fn receipt(&self) -> Option<H2RequestJoinReceipt> {
        match self {
            Self::Sync(_) => None,
            #[cfg(feature = "experimental-h2-async")]
            Self::Native { receipt, .. } => Some(receipt.clone()),
        }
    }
}

impl<T> From<std_mpsc::SyncSender<T>> for ParentReply<T> {
    fn from(reply: std_mpsc::SyncSender<T>) -> Self {
        Self::Sync(reply)
    }
}

#[must_use]
pub fn reality_h2_alpn_is_compatible(protocol: Option<&[u8]>) -> bool {
    // Reality peers can leave ALPN unselected even though the validated
    // endpoint is H2-only. In that case this adapter uses H2 prior knowledge.
    // An explicit incompatible selection is still a hard preflight failure.
    protocol.is_none_or(|protocol| protocol == H2_ALPN)
}

#[derive(Clone)]
pub struct H2ParentWorkerRegistry {
    pub numeric: Arc<crate::h2_numeric::H2NumericCounters>,
    pub(super) control_frames: ControlObserver,
    pub(super) state: Arc<Mutex<H2ParentWorkerRegistryState>>,
    pub(super) physical_budget: Option<Arc<ConnectionBudget>>,
    pub(super) platform: Option<PlatformNetwork>,
}

pub(super) struct H2ParentSocketPermits {
    pub(super) _pool: Option<ConnectionPermit>,
    pub(super) _instance: Option<ConnectionPermit>,
}

pub(super) struct H2ParentWorkerRegistryState {
    pub(super) accepting: bool,
    pub(super) handles: Vec<JoinHandle<()>>,
    pub(super) admitted: usize,
    pub(super) panicked: bool,
}

impl H2ParentWorkerRegistry {
    #[must_use]
    pub fn control_frame_report(&self) -> H2ControlFrameReport {
        self.control_frames.snapshot()
    }
    #[must_use]
    pub fn new() -> Self {
        Self {
            numeric: Arc::default(),
            control_frames: ControlObserver::default(),
            state: Arc::new(Mutex::new(H2ParentWorkerRegistryState {
                accepting: true,
                handles: Vec::new(),
                admitted: 0,
                panicked: false,
            })),
            physical_budget: None,
            platform: None,
        }
    }

    #[must_use]
    pub fn with_physical_budget(mut self, cap: u32) -> Self {
        self.physical_budget = ConnectionBudget::bounded(cap);
        self
    }

    #[must_use]
    pub fn with_platform(mut self, platform: PlatformNetwork) -> Self {
        self.platform = Some(platform);
        self
    }

    pub(super) fn reserve_physical_parent(&self) -> Result<H2ParentSocketPermits, PacketPreflightFailure> {
        let pool = self.physical_budget
            .as_ref()
            .map(|budget| budget.reserve().ok_or(PacketPreflightFailure::Unavailable))
            .transpose()?;
        let instance = self.platform.as_ref()
            .map(PlatformNetwork::reserve_outbound_socket)
            .transpose()
            .map_err(|_| PacketPreflightFailure::Unavailable)?
            .flatten();
        Ok(H2ParentSocketPermits { _pool: pool, _instance: instance })
    }

    pub(super) fn reap_finished_locked(state: &mut H2ParentWorkerRegistryState) {
        let mut index = 0;
        while let Some(handle) = state.handles.get(index) {
            if handle.is_finished() {
                let handle = state.handles.swap_remove(index);
                if handle.join().is_err() {
                    state.panicked = true;
                }
            } else {
                index += 1;
            }
        }
    }

    pub(super) fn register(&self, handle: JoinHandle<()>) -> Result<(), JoinHandle<()>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::reap_finished_locked(&mut state);
        if !state.accepting {
            return Err(handle);
        }
        state.handles.push(handle);
        state.admitted = state.admitted.saturating_add(1);
        Ok(())
    }

    pub fn close_admission(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.accepting = false;
        Self::reap_finished_locked(&mut state);
    }

    pub fn active_count(&self) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::reap_finished_locked(&mut state);
        state.handles.len()
    }

    pub fn admitted_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admitted
    }

    /// # Errors
    ///
    /// Returns `H2ParentWorkerJoinError` if validation, state transition, or transport execution fails.
    pub fn join_all(
        &self,
        deadline: Instant,
        poll_interval: Duration,
    ) -> Result<(), H2ParentWorkerJoinError> {
        // `deadline` is an overrun-reporting threshold, never permission to
        // detach a still-owned OS thread. This method returns only after every
        // admitted handle has reached a terminal state and has been joined.
        self.close_admission();
        let (handles, previously_panicked) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::reap_finished_locked(&mut guard);
            (std::mem::take(&mut guard.handles), guard.panicked)
        };
        let poll_interval = poll_interval.max(Duration::from_millis(1));
        let mut timed_out = false;
        while handles.iter().any(|handle| !handle.is_finished()) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                timed_out = true;
                thread::sleep(poll_interval);
            } else {
                thread::sleep(poll_interval.min(remaining));
            }
        }
        let mut panicked = previously_panicked;
        for handle in handles {
            if handle.join().is_err() {
                panicked = true;
            }
        }
        if panicked {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .panicked = true;
        }
        if timed_out {
            Err(H2ParentWorkerJoinError::TimedOut)
        } else if panicked {
            Err(H2ParentWorkerJoinError::Panicked)
        } else {
            Ok(())
        }
    }
}

impl Default for H2ParentWorkerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for H2ParentWorkerRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H2ParentWorkerRegistry")
            .field("active", &self.active_count())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2ParentWorkerJoinError {
    /// At least one worker was still running at the reporting threshold; all
    /// workers were nevertheless joined before `join_all` returned.
    TimedOut,
    /// One or more joined workers panicked. The observation remains sticky
    /// even when the finished handle was reaped before endpoint shutdown.
    Panicked,
}

