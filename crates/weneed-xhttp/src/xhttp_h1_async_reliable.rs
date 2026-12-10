// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared native reliable-downlink execution with transport-generic response bodies.
//! The historical module path and H1 type alias preserve existing callers/tests.

use std::future::{Future, pending};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{HeaderMap, Request};
use weneed_reality_server_flight::CancellationToken;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use weneed_transport_core::PacketParent;
use weneed_transport_core::downlink::{
    DownlinkBodyFailure, DownlinkBodyGeneration, DownlinkBodyMode, DownlinkBodyStart, DownlinkClient,
    DownlinkFrameDecoder, DownlinkFrameObservation, DownlinkInterrupt, DownlinkReadDisposition,
    RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT, ReconnectFailure, ReconnectPlan,
};

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use crate::xhttp_ack_observation::{
    AckCheckCause, AckTimingEvent, AckTimingObserver, AckWaitObservation,
};
#[cfg(feature = "experimental-h1-async-client")]
use crate::xhttp_h1_ack_qualification::{
    H1AckQualificationCause, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationSession,
};
use crate::xhttp_h1_async_timer::{AckCheckRegistration, AckCheckTick, AckCheckTimerHandle};
#[cfg(feature = "experimental-h1-async-client")]
use crate::xhttp_h1_client::asynchronous::AsyncH1Body;
use crate::xhttp_native_response::{NativeHttpResponse, NativeResponseBody};
use crate::xhttp_reliable_downlink::{
    ACK_REQUEST_TIMEOUT, AckController, AckControllerSnapshot, AckStageIdentity, AckStageResult,
    CLOSE_REQUEST_TIMEOUT, DownlinkOpenError, DownlinkRequestTemplate, ack_echo_capability,
    capability, client_error, open_error,
};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget};

const READ_CHUNK_SIZE: usize = 32 * 1024;

pub type AsyncDownlinkFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[cfg(feature = "experimental-h2-async")]
pub trait AckHeaderStageObserver: Send + Sync {
    fn header_stage_started(&self, identity: AckStageIdentity);
}

/// The implementation retains the initial XMUX request lease and continuation
/// owner. All subsequent controls use that same parent-pool handle.
pub trait AsyncDownlinkTransport: Send + Sync {
    type Body: NativeResponseBody;
    fn open(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<Self::Body>, DownlinkOpenError>>;

    #[cfg(feature = "experimental-h2-async")]
    fn supports_normal_ack_stop(&self) -> bool { false }

    #[cfg(feature = "experimental-h2-async")]
    fn open_ack(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
        _identity: AckStageIdentity,
        _observer: Arc<dyn AckHeaderStageObserver>,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<Self::Body>, DownlinkOpenError>> {
        self.open(parent, request, timeout)
    }

    fn finish_establishment(&self) {}
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_enabled(&self) -> bool {
        false
    }
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_body(&self, _: u64, _: u64, _: &Self::Body) {}
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_delivered(&self, _: u64) {}
    #[cfg(any(test, feature = "test-support"))]
    fn recovery_frame(&self, _: u64, _: &str, _: u64, _: &str) {}
}

pub trait AsyncDownlinkTasks: Send + Sync {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn spawn(&self, future: AsyncDownlinkFuture<()>) -> io::Result<JoinHandle<()>>;

    /// Retirement remains admitted while this owner exists, even after new
    /// business admissions stop. Driver shutdown must drain these futures.
    fn retire(&self, future: AsyncDownlinkFuture<()>);

    fn cleanup_failed(&self) {}
}

#[derive(Clone, Copy, Debug)]
pub enum AsyncAckCheckCause {
    Initial,
    Timer,
    Progress,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "experimental-h1-async-client", derive(Debug))]
pub enum AsyncAckObservation {
    Check {
        cause: AsyncAckCheckCause,
        at: Instant,
        tick: Option<AckCheckTick>,
        state: AckControllerSnapshot,
    },
    Decision {
        at: Instant,
        stage: AckStageIdentity,
    },
    HttpCompleted {
        at: Instant,
        stage: AckStageIdentity,
        succeeded: bool,
    },
    Stopped {
        at: Instant,
    },
}

// H2-only observers consume counters rather than these detailed H1 events.
// Keep the original sampled data and Debug representation without changing
// field layout, construction or the caller's clock reads.
#[cfg(not(feature = "experimental-h1-async-client"))]
impl std::fmt::Debug for AsyncAckObservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Check { cause, at, tick, state } => formatter
                .debug_struct("Check")
                .field("cause", cause)
                .field("at", at)
                .field("tick", tick)
                .field("state", state)
                .finish(),
            Self::Decision { at, stage } => formatter
                .debug_struct("Decision")
                .field("at", at)
                .field("stage", stage)
                .finish(),
            Self::HttpCompleted { at, stage, succeeded } => formatter
                .debug_struct("HttpCompleted")
                .field("at", at)
                .field("stage", stage)
                .field("succeeded", succeeded)
                .finish(),
            Self::Stopped { at } => formatter.debug_struct("Stopped").field("at", at).finish(),
        }
    }
}

/// Observers must perform bounded, nonblocking recording. Session identity is
/// supplied by their owner; no thread-local or thread-name attribution is used.
pub trait AsyncAckObserver: Send + Sync {
    fn record(&self, observation: AsyncAckObservation);

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn timing_observer(&self) -> Option<Arc<dyn AckTimingObserver>> {
        None
    }

    #[cfg(feature = "experimental-h1-async-client")]
    fn qualification(&self) -> Option<H1AckQualificationSession> {
        None
    }
}

pub struct AsyncReliableDownlinkOptions {
    pub cancellation: XhttpRequestCancellation,
    pub timer: AckCheckTimerHandle,
    pub tasks: Arc<dyn AsyncDownlinkTasks>,
    pub slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>,
    pub worker_budget: Arc<H2XmuxAckWorkerBudget>,
    pub observer: Option<Arc<dyn AsyncAckObserver>>,
}

#[derive(Clone)]
struct AckFailure {
    kind: io::ErrorKind,
    message: String,
}

impl AckFailure {
    fn from_error(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn into_error(self) -> io::Error {
        io::Error::new(self.kind, self.message)
    }
}

struct SharedAcks {
    controller: Mutex<AckController>,
    progress: Notify,
    progress_version: AtomicU64,
    #[cfg(feature = "experimental-h2-async")]
    normal_stop_requested: std::sync::atomic::AtomicBool,
    #[cfg(feature = "experimental-h2-async")]
    normal_stop_changed: Notify,
    #[cfg(feature = "experimental-h2-async")]
    normal_poll: Mutex<()>,
    #[cfg(feature = "experimental-h2-async")]
    header_stage: Mutex<Option<AckStageIdentity>>,
    failure: Mutex<Option<AckFailure>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    failure_observed: std::sync::atomic::AtomicBool,
}

impl SharedAcks {
    fn initial(headers: &HeaderMap, slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>) -> Arc<Self> {
        Arc::new(Self {
            controller: Mutex::new(AckController::new(ack_echo_capability(headers), slow_limiter)),
            progress: Notify::new(),
            progress_version: AtomicU64::new(0),
            #[cfg(feature = "experimental-h2-async")]
            normal_stop_requested: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "experimental-h2-async")]
            normal_stop_changed: Notify::new(),
            #[cfg(feature = "experimental-h2-async")]
            normal_poll: Mutex::new(()),
            #[cfg(feature = "experimental-h2-async")]
            header_stage: Mutex::new(None),
            failure: Mutex::new(None),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            failure_observed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn check(&self) -> io::Result<()> {
        match self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            Some(failure) => Err(failure.into_error()),
            None => Ok(()),
        }
    }

    fn fail(
        &self,
        error: &io::Error,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] timing: Option<&dyn AckTimingObserver>,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] category: &'static str,
    ) {
        let mut failure = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if failure.is_none() {
            *failure = Some(AckFailure::from_error(error));
        }
        drop(failure);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        self.observe_failure(timing, category);
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn observe_failure(&self, timing: Option<&dyn AckTimingObserver>, category: &'static str) {
        if let Some(timing) = timing
            && !self.failure_observed.swap(true, Ordering::AcqRel)
        {
            timing.record(AckTimingEvent::Failed {
                at: Instant::now(),
                category,
            });
        }
    }

    fn note_progress(&self) {
        self.progress_version.fetch_add(1, Ordering::Release);
        self.progress.notify_one();
    }
}

#[cfg(feature = "experimental-h2-async")]
impl SharedAcks {
    fn request_normal_ack_stop(&self) {
        let _poll = self.normal_poll.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _controller = self.controller.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.normal_stop_requested.store(true, Ordering::Release);
        self.normal_stop_changed.notify_waiters();
    }
}

#[cfg(feature = "experimental-h2-async")]
impl AckHeaderStageObserver for SharedAcks {
    fn header_stage_started(&self, identity: AckStageIdentity) {
        *self.header_stage.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(identity);
    }
}

struct AckTaskExit {
    shared: Arc<SharedAcks>,
    observer: Option<Arc<dyn AsyncAckObserver>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    timing: Option<Arc<dyn AckTimingObserver>>,
    completed: bool,
}

impl Drop for AckTaskExit {
    fn drop(&mut self) {
        if !self.completed {
            self.shared.fail(
                &io::Error::other("native reliable ACK task exited unexpectedly"),
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                self.timing.as_deref(),
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                "native_task_unexpected_exit",
            );
        }
        if let Some(observer) = &self.observer {
            observer.record(AsyncAckObservation::Stopped { at: Instant::now() });
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(qualification) = observer.qualification() {
                qualification.event(H1AckQualificationEvent::new(
                    H1AckQualificationEventKind::AckTaskFinished,
                    Instant::now(),
                ));
            }
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::Exited { at: Instant::now() });
        }
    }
}

struct PendingAck {
    prepared_at: Duration,
    identity: AckStageIdentity,
    wait: AsyncDownlinkFuture<(AckStageResult, bool)>,
}

struct AckExecution<B: NativeResponseBody> {
    shared: Arc<SharedAcks>,
    transport: Arc<dyn AsyncDownlinkTransport<Body = B>>,
    template: DownlinkRequestTemplate,
    cancellation: XhttpRequestCancellation,
    timer: AckCheckTimerHandle,
    observer: Option<Arc<dyn AsyncAckObserver>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    timing: Option<Arc<dyn AckTimingObserver>>,
    started: Instant,
}

impl<B: NativeResponseBody> AckExecution<B> {
    #[cfg(feature = "experimental-h1-async-client")]
    fn qualification(&self) -> Option<H1AckQualificationSession> {
        self.observer
            .as_ref()
            .and_then(|observer| observer.qualification())
    }

    fn register_wait(&self) -> io::Result<AckCheckRegistration> {
        let registration = self.timer.register_next_check()?;
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = self.qualification() {
            let deadline = registration.planned_deadline();
            // The timer constructs deadline = registered + this fixed interval
            // under its insertion lock. This is that exact captured Instant.
            let registered = deadline
                .checked_sub(crate::xhttp_h1_async_timer::ACK_CHECK_INTERVAL)
                .unwrap_or(deadline);
            let _ = qualification.wait_registered(registered, deadline);
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::WaitRegistered(AckWaitObservation {
                registered: registration.registered_at(),
                planned: registration.planned_deadline(),
                timer_registration_id: Some(registration.registration_id()),
            }));
        }
        Ok(registration)
    }

    fn prepare(
        &self,
        cause: AsyncAckCheckCause,
        tick: Option<AckCheckTick>,
    ) -> io::Result<Option<PendingAck>> {
        #[cfg(feature = "experimental-h2-async")]
        if self.shared.normal_stop_requested.load(Ordering::Acquire) {
            return Ok(None);
        }
        let at = Instant::now();
        let prepared_at = at.saturating_duration_since(self.started);
        #[cfg(feature = "experimental-h1-async-client")]
        let qualification = self.qualification();
        #[cfg(feature = "experimental-h1-async-client")]
        let qualified_cause = match cause {
            AsyncAckCheckCause::Initial => H1AckQualificationCause::Initial,
            AsyncAckCheckCause::Timer => H1AckQualificationCause::Periodic,
            AsyncAckCheckCause::Progress => H1AckQualificationCause::Progress,
        };
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = &qualification {
            qualification.check_started(qualified_cause, at);
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let timing_cause = match cause {
            AsyncAckCheckCause::Initial => AckCheckCause::Initial,
            AsyncAckCheckCause::Timer => AckCheckCause::Periodic,
            AsyncAckCheckCause::Progress => AckCheckCause::Progress,
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::CheckStarted {
                cause: timing_cause,
                at,
                timer_registration_id: tick.map(|tick| tick.registration_id),
            });
        }
        let (before_poll, stage) = {
            let mut controller = self
                .shared
                .controller
                .lock()
                .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?;
            let before_poll = controller.snapshot();
            #[cfg(feature = "experimental-h2-async")]
            let stage = if self.shared.normal_stop_requested.load(Ordering::Acquire) {
                None
            } else {
                controller.prepare_poll(&self.template, prepared_at)?
            };
            #[cfg(not(feature = "experimental-h2-async"))]
            let stage = controller.prepare_poll(&self.template, prepared_at)?;
            (before_poll, stage)
        };
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = &qualification {
            qualification.check_finished(qualified_cause, Instant::now());
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::CheckFinished {
                cause: timing_cause,
                at: Instant::now(),
            });
        }
        if let Some(observer) = &self.observer {
            observer.record(AsyncAckObservation::Check {
                cause,
                at,
                tick,
                state: before_poll,
            });
        }
        let Some(stage) = stage else {
            return Ok(None);
        };
        let identity = stage.identity();
        #[cfg(feature = "experimental-h1-async-client")]
        let stage = {
            let mut stage = stage;
            if let Some(qualification) = qualification {
                stage.qualify(qualification);
            }
            stage
        };
        if let Some(observer) = &self.observer {
            observer.record(AsyncAckObservation::Decision {
                at,
                stage: identity,
            });
        }
        Ok(Some(self.pending_ack(stage, prepared_at, identity)))
    }

    fn pending_ack(
        &self,
        stage: crate::xhttp_reliable_downlink::AckStage,
        prepared_at: Duration,
        identity: AckStageIdentity,
    ) -> PendingAck {
        let (request, completion) = stage.into_async_request();
        let transport = Arc::clone(&self.transport);
        #[cfg(feature = "experimental-h2-async")]
        let header_observer: Option<Arc<dyn AckHeaderStageObserver>> =
            transport.supports_normal_ack_stop().then(|| {
                Arc::clone(&self.shared) as Arc<dyn AckHeaderStageObserver>
            });
        PendingAck {
            prepared_at,
            identity,
            wait: Box::pin(async move {
                #[cfg(feature = "experimental-h2-async")]
                let response = match header_observer {
                    Some(observer) => transport
                        .open_ack(PacketParent::Existing, request, ACK_REQUEST_TIMEOUT, identity, observer)
                        .await,
                    None => transport.open(PacketParent::Existing, request, ACK_REQUEST_TIMEOUT).await,
                };
                #[cfg(not(feature = "experimental-h2-async"))]
                let response = transport
                    .open(PacketParent::Existing, request, ACK_REQUEST_TIMEOUT)
                    .await;
                let succeeded = response.is_ok();
                let (head, owner) = match response {
                    Ok(response) => (
                        Ok((response.status, response.headers)),
                        Some(Box::new(response.body) as Box<dyn Send>),
                    ),
                    Err(error) => (Err(error), None),
                };
                (completion.finish(head, owner), succeeded)
            }),
        }
    }

    fn apply_completed_header(
        &self, completed: &PendingAck, result: AckStageResult, succeeded: bool,
    ) -> io::Result<()> {
        if let Some(observer) = &self.observer {
            observer.record(AsyncAckObservation::HttpCompleted {
                at: Instant::now(), stage: completed.identity, succeeded,
            });
        }
        self.shared.controller.lock()
            .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
            .finish_stage(result, completed.prepared_at)
    }

    fn observe_started(&self) {
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = self.qualification() {
            qualification.ack_started();
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::Started { at: Instant::now() });
        }
    }

    async fn run(&self) -> io::Result<()> {
        self.observe_started();
        if self.cancellation.is_cancelled() {
            return Ok(());
        }
        #[cfg(feature = "experimental-h2-async")]
        if self.shared.normal_stop_requested.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut inflight = self.prepare(AsyncAckCheckCause::Initial, None)?;
        let mut timer = if inflight.is_none() {
            Some(self.register_wait()?)
        } else {
            None
        };
        let mut observed_progress = 0;
        loop {
            enum Event {
                Cancelled,
                #[cfg(feature = "experimental-h2-async")]
                NormalStop,
                Tick(io::Result<AckCheckTick>),
                Progress,
                Completed(AckStageResult, bool),
            }
            #[cfg(feature = "experimental-h2-async")]
            let event = if self.transport.supports_normal_ack_stop() {
                tokio::select! {
                biased;
                () = self.cancellation.cancelled() => Event::Cancelled,
                () = wait_normal_ack_stop(&self.shared) => Event::NormalStop,
                tick = wait_tick(&mut timer) => Event::Tick(tick),
                (result, succeeded) = wait_ack_observed(&mut inflight, &self.shared, self.transport.supports_normal_ack_stop()) => Event::Completed(result, succeeded),
                () = self.shared.progress.notified() => Event::Progress,
            }
            } else {
                tokio::select! {
                biased;
                () = self.cancellation.cancelled() => Event::Cancelled,
                tick = wait_tick(&mut timer) => Event::Tick(tick),
                (result, succeeded) = wait_ack(&mut inflight) => Event::Completed(result, succeeded),
                () = self.shared.progress.notified() => Event::Progress,
            }
            };
            #[cfg(not(feature = "experimental-h2-async"))]
            let event = tokio::select! {
                biased;
                () = self.cancellation.cancelled() => Event::Cancelled,
                tick = wait_tick(&mut timer) => Event::Tick(tick),
                (result, succeeded) = wait_ack(&mut inflight) => Event::Completed(result, succeeded),
                () = self.shared.progress.notified() => Event::Progress,
            };
            match event {
                Event::Cancelled => return Ok(()),
                #[cfg(feature = "experimental-h2-async")]
                Event::NormalStop => {
                    drop(timer.take());
                    return self.finish_existing_header_stage(&mut inflight).await;
                }
                Event::Tick(tick) => {
                    timer = None;
                    let stage = self.prepare(AsyncAckCheckCause::Timer, Some(tick?))?;
                    if let Some(stage) = stage {
                        // Resume may have invalidated an older stage while
                        // its transport future remained outstanding. Replacing
                        // that future drops its lease and slow-probe permit.
                        inflight = Some(stage);
                        // The old timer worker sleeps after its HTTP stage.
                        // Reader-triggered stages retain the independent timer.
                    } else {
                        timer = Some(self.register_wait()?);
                    }
                }
                Event::Progress => {
                    let version = self.shared.progress_version.load(Ordering::Acquire);
                    if version == observed_progress {
                        continue;
                    }
                    observed_progress = version;
                    if let Some(stage) = self.prepare(AsyncAckCheckCause::Progress, None)? {
                        inflight = Some(stage);
                    }
                }
                Event::Completed(result, succeeded) => {
                    let completed = inflight
                        .take()
                        .ok_or_else(|| io::Error::other("native ACK completion lost its stage"))?;
                    // Poll HTTP ahead of progress so a fast reader cannot
                    // starve it. Consume any co-ready progress while this
                    // completion is still staged, then ignore its stale Notify
                    // permit. It must not become a post-completion ACK check.
                    let version = self.shared.progress_version.load(Ordering::Acquire);
                    if version != observed_progress {
                        observed_progress = version;
                        inflight = self.prepare(AsyncAckCheckCause::Progress, None)?;
                    }
                    self.apply_completed_header(&completed, result, succeeded)?;
                    // Completion publishes readiness only. No prepare_poll is
                    // introduced here, and an existing deadline is untouched.
                    if timer.is_none() {
                        timer = Some(self.register_wait()?);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "experimental-h2-async")]
async fn wait_ack_observed(
    inflight: &mut Option<PendingAck>,
    shared: &SharedAcks,
    enabled: bool,
) -> (AckStageResult, bool) {
    if !enabled {
        return wait_ack(inflight).await;
    }
    std::future::poll_fn(|cx| {
        let Some(stage) = inflight.as_mut() else {
            return std::task::Poll::Pending;
        };
        let started = *shared.header_stage.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) == Some(stage.identity);
        if started {
            return stage.wait.as_mut().poll(cx);
        }
        // Only this synchronous poll holds the gate; never retain it on Pending.
        let _poll = shared.normal_poll.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if shared.normal_stop_requested.load(Ordering::Acquire) {
            return std::task::Poll::Pending;
        }
        stage.wait.as_mut().poll(cx)
    }).await
}

#[cfg(feature = "experimental-h2-async")]
impl<B: NativeResponseBody> AckExecution<B> {
    async fn finish_existing_header_stage(&self, inflight: &mut Option<PendingAck>) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            return Ok(());
        }
        if let Some(stage) = inflight.as_ref() {
            let started = *self.shared.header_stage.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) == Some(stage.identity);
            if !started {
                // No deadline/commit fact: never poll it merely to start a drain.
                drop(inflight.take());
                return Ok(());
            }
            let (result, succeeded) = tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Ok(()),
                result = wait_ack(inflight) => result,
            };
            let completed = inflight.take()
                .ok_or_else(|| io::Error::other("native ACK completion lost its stage"))?;
            if let Some(observer) = &self.observer {
                observer.record(AsyncAckObservation::HttpCompleted {
                    at: Instant::now(), stage: completed.identity, succeeded,
                });
            }
            self.shared.controller.lock()
                .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
                .finish_stage(result, completed.prepared_at)?;
        }
        // Reuse header classification only; no new stage, body read or EOS gate.
        self.shared.controller.lock()
            .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
            .consume_completed_response(Instant::now().saturating_duration_since(self.started))?;
        Ok(())
    }
}

#[cfg(feature = "experimental-h2-async")]
async fn wait_normal_ack_stop(shared: &SharedAcks) {
    loop {
        let changed = shared.normal_stop_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if shared.normal_stop_requested.load(Ordering::Acquire) {
            return;
        }
        changed.await;
    }
}

async fn wait_tick(timer: &mut Option<AckCheckRegistration>) -> io::Result<AckCheckTick> {
    match timer {
        Some(timer) => timer.await,
        None => pending().await,
    }
}

async fn wait_ack(inflight: &mut Option<PendingAck>) -> (AckStageResult, bool) {
    match inflight {
        Some(inflight) => inflight.wait.as_mut().await,
        None => pending().await,
    }
}

struct ActiveBody<B: NativeResponseBody> {
    generation: DownlinkBodyGeneration,
    body: B,
    decoder: DownlinkFrameDecoder,
    buffered: Vec<u8>,
    offset: usize,
    #[cfg(any(test, feature = "test-support"))]
    protocol_received: usize,
}

impl<B: NativeResponseBody> ActiveBody<B> {
    fn new(generation: DownlinkBodyGeneration, body: B) -> Self {
        Self {
            generation,
            body,
            decoder: DownlinkFrameDecoder::new(),
            buffered: Vec::new(),
            offset: 0,
            #[cfg(any(test, feature = "test-support"))]
            protocol_received: 0,
        }
    }
}

struct PendingReconnect<B: NativeResponseBody> {
    epoch: u64,
    plan: ReconnectPlan,
    ready_at: Instant,
    wait: Option<AsyncDownlinkFuture<Result<NativeHttpResponse<B>, DownlinkOpenError>>>,
}

impl<B: NativeResponseBody> PendingReconnect<B> {
    fn new(epoch: u64, plan: ReconnectPlan) -> Self {
        Self {
            epoch,
            plan,
            ready_at: Instant::now() + plan.after(),
            wait: None,
        }
    }
}

/// Existing H1 callers retain their original concrete reader name.
#[cfg(feature = "experimental-h1-async-client")]
pub type AsyncReliableDownlinkReader = NativeReliableDownlinkReader<AsyncH1Body>;

pub struct NativeReliableDownlinkReader<B: NativeResponseBody> {
    transport: Arc<dyn AsyncDownlinkTransport<Body = B>>,
    template: DownlinkRequestTemplate,
    cancellation: XhttpRequestCancellation,
    tasks: Arc<dyn AsyncDownlinkTasks>,
    started: Instant,
    state: DownlinkClient,
    legacy: Option<B>,
    active: Option<ActiveBody<B>>,
    reconnect: Option<PendingReconnect<B>>,
    epoch: u64,
    acks: Arc<SharedAcks>,
    ack_stop: CancellationToken,
    ack_task: Option<JoinHandle<()>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    timing: Option<Arc<dyn AckTimingObserver>>,
    retirement: Option<AsyncDownlinkFuture<io::Result<()>>>,
    closed: bool,
}

impl<B: NativeResponseBody> NativeReliableDownlinkReader<B> {
    fn initial_bodies(start: DownlinkBodyStart, body: B) -> (Option<B>, Option<ActiveBody<B>>) {
        match start.mode() {
            DownlinkBodyMode::LegacyRaw => (Some(body), None),
            DownlinkBodyMode::ReliableFramed => (None, Some(ActiveBody::new(start.generation(), body))),
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn open(
        transport: Arc<dyn AsyncDownlinkTransport<Body = B>>,
        request: Request<()>,
        options: AsyncReliableDownlinkOptions,
    ) -> io::Result<Self> {
        let started = Instant::now();
        let template = DownlinkRequestTemplate::from_request(request)?;
        let response = tokio::select! {
            biased;
            () = options.cancellation.cancelled() => return Err(cancelled()),
            response = transport.open(
                PacketParent::Existing,
                template.initial()?,
                RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT,
            ) => response.map_err(open_error)?,
        };
        if response.status != 200 {
            return Err(io::Error::other(format!(
                "initial reliable-downlink GET returned HTTP {}",
                response.status
            )));
        }
        let mut state = DownlinkClient::new();
        let start = state
            .start_initial(capability(&response.headers))
            .map_err(client_error)?;
        let acks = SharedAcks::initial(&response.headers, options.slow_limiter);
        #[cfg(any(test, feature = "test-support"))]
        if start.mode() == DownlinkBodyMode::ReliableFramed {
            transport.recovery_body(
                start.generation().get(),
                state.delivered_offset(),
                &response.body,
            );
        }
        let (legacy, active) = Self::initial_bodies(start, response.body);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let timing = options
            .observer
            .as_ref()
            .and_then(|observer| observer.timing_observer());
        let mut reader = Self {
            transport,
            template,
            cancellation: options.cancellation,
            tasks: options.tasks,
            started,
            state,
            legacy,
            active,
            reconnect: None,
            epoch: 1,
            acks,
            ack_stop: CancellationToken::new(),
            ack_task: None,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            timing: timing.clone(),
            retirement: None,
            closed: false,
        };
        if reader.active.is_some() {
            let permit = options.worker_budget.try_acquire().ok_or_else(|| {
                io::Error::other("reliable-downlink ACK worker budget is exhausted")
            })?;
            let execution = AckExecution {
                shared: Arc::clone(&reader.acks),
                transport: Arc::clone(&reader.transport),
                template: reader.template.clone(),
                cancellation: reader
                    .cancellation
                    .with_authorities([reader.ack_stop.clone()]),
                timer: options.timer,
                observer: options.observer,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                timing,
                started,
            };
            reader.ack_task = Some(reader.tasks.spawn(Box::pin(async move {
                let _permit = permit;
                let mut exit = AckTaskExit {
                    shared: Arc::clone(&execution.shared),
                    observer: execution.observer.clone(),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    timing: execution.timing.clone(),
                    completed: false,
                };
                if let Err(error) = execution.run().await {
                    execution.shared.fail(
                        &error,
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        execution.timing.as_deref(),
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        "native_task_error",
                    );
                }
                exit.completed = true;
            }))?);
        }
        Ok(reader)
    }

    pub fn finish_establishment(&mut self) {
        self.transport.finish_establishment();
        if let Some(legacy) = &mut self.legacy {
            legacy.finish_establishment();
        }
        if let Some(active) = &mut self.active {
            active.body.finish_establishment();
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(cancelled());
        }
        self.acks.check()?;
        if self.ack_task.as_ref().is_some_and(JoinHandle::is_finished) {
            return Err(io::Error::other(
                "native reliable ACK task stopped unexpectedly",
            ));
        }
        Ok(())
    }

    /// Receive only until a framed payload or natural EOF is ready. This
    /// method never copies application data or advances delivered ACK state.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ensure_read_ready(&mut self) -> io::Result<()> {
        use weneed_transport_core::downlink::DownlinkReadStatus;

        if self.closed {
            return Ok(());
        }
        self.check()?;
        if let Some(legacy) = &mut self.legacy {
            return legacy.ensure_read_ready().await;
        }
        loop {
            self.check()?;
            if self.reconnect.is_some() {
                self.reconnect_once().await?;
                continue;
            }
            match self.state.read_status().map_err(client_error)? {
                DownlinkReadStatus::Ready | DownlinkReadStatus::Eof => return Ok(()),
                DownlinkReadStatus::Pending => self.receive_frame().await?,
            }
        }
    }

    /// Copy ready bytes in the caller's actual poll. None requires another
    /// readiness operation; Some(0) is natural EOF. There is no await or
    /// fallible adapter operation after a successful data copy.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        if output.is_empty() || self.closed {
            return Ok(Some(0));
        }
        self.check()?;
        if let Some(legacy) = &mut self.legacy {
            return legacy.consume_ready(output);
        }
        if self.reconnect.is_some() {
            return Ok(None);
        }
        let now = self.started.elapsed();
        let read = {
            let mut acks = self
                .acks
                .controller
                .lock()
                .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?;
            let read = self.state.read(output, now).map_err(client_error)?;
            if let Some(offset) = read.ack_offset() {
                acks.note_delivered(offset, now);
            }
            read
        };
        if let DownlinkReadDisposition::Reconnect(plan) = read.disposition() {
            self.reconnect = Some(PendingReconnect::new(self.epoch, plan));
        }
        if read.copied() > 0 {
            #[cfg(any(test, feature = "test-support"))]
            self.transport
                .recovery_delivered(self.state.delivered_offset());
            self.acks.note_progress();
            return Ok(Some(read.copied()));
        }
        match read.disposition() {
            DownlinkReadDisposition::Eof => Ok(Some(0)),
            DownlinkReadDisposition::Pending | DownlinkReadDisposition::Reconnect(_) => Ok(None),
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.closed {
            return Ok(0);
        }
        loop {
            self.ensure_read_ready().await?;
            if let Some(read) = self.consume_ready(output)? {
                return Ok(read);
            }
        }
    }

    async fn receive_frame(&mut self) -> io::Result<()> {
        let Some(active) = &mut self.active else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "reliable downlink has no active response body",
            ));
        };
        if let Some(pending) = active.buffered.get(active.offset..)
            && !pending.is_empty()
        {
            let progress = match active.decoder.push(pending) {
                Ok(progress) => progress,
                Err(error) => {
                    let generation = active.generation;
                    self.active = None;
                    let _ = self.state.body_failed(
                        generation,
                        DownlinkBodyFailure::Protocol,
                        self.started.elapsed(),
                    );
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            };
            active.offset += progress.consumed();
            if active.offset == active.buffered.len() {
                active.buffered.clear();
                active.offset = 0;
            }
            if let Some(frame) = progress.into_frame() {
                #[cfg(any(test, feature = "test-support"))]
                let observed = self
                    .transport
                    .recovery_enabled()
                    .then(|| (format!("{:?}", frame.kind()), frame.value()));
                let result = self.state.observe_frame(active.generation, frame);
                #[cfg(any(test, feature = "test-support"))]
                if let Some((kind, value)) = observed {
                    self.transport.recovery_frame(
                        active.generation.get(),
                        &kind,
                        value,
                        &format!("{result:?}"),
                    );
                }
                if result.map_err(client_error)? == DownlinkFrameObservation::CleanEof {
                    self.active = None;
                }
            }
            return Ok(());
        }
        let mut buffer = vec![0; READ_CHUNK_SIZE];
        match active.body.read(&mut buffer).await {
            Ok(0) | Err(_) => {
                let generation = active.generation;
                self.active = None;
                if self.cancellation.is_cancelled() {
                    return Err(cancelled());
                }
                match self
                    .state
                    .body_failed(
                        generation,
                        DownlinkBodyFailure::Interrupted,
                        self.started.elapsed(),
                    )
                    .map_err(client_error)?
                {
                    DownlinkInterrupt::Reconnect(plan) => {
                        self.reconnect = Some(PendingReconnect::new(self.epoch, plan));
                    }
                    DownlinkInterrupt::DeferredUntilDelivered | DownlinkInterrupt::StaleBody => {}
                }
            }
            Ok(read) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    active.protocol_received += read;
                }
                buffer.truncate(read);
                active.buffered = buffer;
                active.offset = 0;
            }
        }
        Ok(())
    }

    /// Test-only observation at the actual body-to-frame-decoder seam.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    pub fn test_read_snapshot(&self) -> (u64, Option<DownlinkBodyGeneration>, usize, usize) {
        match &self.active {
            Some(active) => (
                self.state.delivered_offset(),
                Some(active.generation),
                active.protocol_received,
                active.buffered.len() - active.offset,
            ),
            None => (self.state.delivered_offset(), None, 0, 0),
        }
    }

    async fn reconnect_once(&mut self) -> io::Result<()> {
        let pending = self
            .reconnect
            .as_mut()
            .ok_or_else(|| io::Error::other("native downlink reconnect lost its operation"))?;
        if pending.wait.is_none() {
            let request = self.template.reconnect(pending.plan.resume_offset())?;
            let transport = Arc::clone(&self.transport);
            let cancellation = self.cancellation.clone();
            let ready_at = pending.ready_at;
            let timeout = pending.plan.attempt_timeout();
            pending.wait = Some(Box::pin(async move {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Err(DownlinkOpenError::Cancelled),
                    () = tokio::time::sleep_until(ready_at.into()) => {}
                }
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => Err(DownlinkOpenError::Cancelled),
                    response = transport.open(PacketParent::Existing, request, timeout) => response,
                }
            }));
        }
        let result = pending
            .wait
            .as_mut()
            .ok_or_else(|| io::Error::other("native downlink reconnect lost its future"))?
            .as_mut()
            .await;
        // The owned future remains in self across cancellation of read().
        // Take its completed result only now, before any further await.
        let pending = self
            .reconnect
            .take()
            .ok_or_else(|| io::Error::other("native downlink reconnect lost its completion"))?;
        if self.closed || pending.epoch != self.epoch || self.cancellation.is_cancelled() {
            return Err(cancelled());
        }
        let plan = pending.plan;
        let now = self.started.elapsed();
        match result {
            Ok(response) if response.status == 200 => {
                let mut acks =
                    self.acks.controller.lock().map_err(|_| {
                        io::Error::other("reliable-downlink ACK state was poisoned")
                    })?;
                // Validate both operation and capability in the shared core
                // before allowing any response evidence to mutate ACK state.
                let generation =
                    accept_reconnect(&mut self.state, &mut acks, plan, &response.headers, now)?;
                #[cfg(any(test, feature = "test-support"))]
                self.transport.recovery_body(
                    generation.get(),
                    self.state.delivered_offset(),
                    &response.body,
                );
                self.active = Some(ActiveBody::new(generation, response.body));
                Ok(())
            }
            Ok(response) if response.status == 409 => {
                let _ = self
                    .state
                    .reconnect_failed(plan.operation(), ReconnectFailure::Fatal, now);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reliable-downlink reconnect was rejected with HTTP 409",
                ))
            }
            Err(error @ (DownlinkOpenError::Cancelled | DownlinkOpenError::LocalConstruction)) => {
                let _ = self
                    .state
                    .reconnect_failed(plan.operation(), ReconnectFailure::Fatal, now);
                Err(open_error(error))
            }
            Ok(_) | Err(_) => {
                let plan = self
                    .state
                    .reconnect_failed(plan.operation(), ReconnectFailure::Transient, now)
                    .map_err(client_error)?;
                self.reconnect = Some(PendingReconnect::new(self.epoch, plan));
                Ok(())
            }
        }
    }

    #[cfg(feature = "experimental-h2-async")]
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_normal_ack_header_stage(&self) -> Option<AckStageIdentity> {
        *self.acks.header_stage.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(feature = "experimental-h2-async")]
    pub fn request_normal_ack_stop(&self) {
        if !self.transport.supports_normal_ack_stop() {
            return;
        }
        self.acks.request_normal_ack_stop();
    }

    #[cfg(feature = "experimental-h2-async")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn await_existing_ack_stage(&mut self) -> io::Result<()> {
        if !self.transport.supports_normal_ack_stop() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "normal ACK stop requires native H2"));
        }
        self.request_normal_ack_stop();
        let Some(task) = self.ack_task.as_mut() else {
            return self.acks.check();
        };
        // If this waiter is dropped, the reader still owns the same JoinHandle.
        let joined = task.await;
        self.ack_task = None;
        #[cfg(any(test, feature = "test-support"))]
        if joined.is_err() {
            self.acks.observe_failure(self.timing.as_deref(), "native_task_join_failed");
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(timing) = &self.timing {
            timing.record(AckTimingEvent::Joined {
                at: Instant::now(),
                panicked: joined.as_ref().err().is_some_and(tokio::task::JoinError::is_panic),
            });
        }
        joined.map_err(|error| io::Error::other(format!("native reliable ACK task join failed: {error}")))?;
        self.acks.check()
    }

    fn prepare_retirement(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.epoch += 1;
        self.legacy = None;
        self.active = None;
        self.reconnect = None;
        self.ack_stop.cancel();
        self.acks
            .controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close();
        let close = self.state.close();
        let ack_task = self.ack_task.take();
        if ack_task.is_none() && !close.notify_server() {
            return;
        }
        let request = close
            .notify_server()
            .then(|| self.template.close(close.offset()));
        let transport = Arc::clone(&self.transport);
        let acks = Arc::clone(&self.acks);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let timing = self.timing.clone();
        self.retirement = Some(Box::pin(async move {
            let joined = match ack_task {
                Some(task) => {
                    let result = task.await;
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    if result.is_err() {
                        acks.observe_failure(timing.as_deref(), "native_task_join_failed");
                    }

                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    if let Some(timing) = &timing {
                        timing.record(AckTimingEvent::Joined {
                            at: Instant::now(),
                            panicked: result
                                .as_ref()
                                .err()
                                .is_some_and(tokio::task::JoinError::is_panic),
                        });
                    }
                    result.map_err(|error| {
                        io::Error::other(format!("native reliable ACK task join failed: {error}"))
                    })
                }
                None => Ok(()),
            };
            if let Some(request) = request {
                // Close deliberately uses the transport-provided close
                // authority, excluding local reader and ACK stop cancellation;
                // each transport chooses that authority (the Native H2
                // transport excludes caller so caller cancellation still
                let _ = transport
                    .open(PacketParent::Existing, request?, CLOSE_REQUEST_TIMEOUT)
                    .await;
            }
            joined.and_then(|()| acks.check())
        }));
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn close(&mut self) -> io::Result<()> {
        self.prepare_retirement();
        let result = match &mut self.retirement {
            Some(retirement) => retirement.as_mut().await,
            None => return Ok(()),
        };
        self.retirement = None;
        if result.is_err() {
            self.tasks.cleanup_failed();
        }
        result
    }
}

impl<B: NativeResponseBody> NativeResponseBody for NativeReliableDownlinkReader<B> {
    fn finish_establishment(&mut self) {
        Self::finish_establishment(self);
    }

    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        Self::ensure_read_ready(self).await
    }

    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        Self::consume_ready(self, output)
    }

    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        Self::read(self, output).await
    }
}

impl<B: NativeResponseBody> Drop for NativeReliableDownlinkReader<B> {
    fn drop(&mut self) {
        self.prepare_retirement();
        if let Some(retirement) = self.retirement.take() {
            let tasks = Arc::clone(&self.tasks);
            self.tasks.retire(Box::pin(async move {
                if retirement.await.is_err() {
                    tasks.cleanup_failed();
                }
            }));
        }
    }
}

fn accept_reconnect(
    state: &mut DownlinkClient,
    acks: &mut AckController,
    plan: ReconnectPlan,
    headers: &HeaderMap,
    now: Duration,
) -> io::Result<DownlinkBodyGeneration> {
    let start = state
        .reconnect_response(plan.operation(), capability(headers), now)
        .map_err(client_error)?;
    acks.resume_succeeded(plan.resume_offset(), headers, now)?;
    Ok(start.generation())
}

fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "reliable downlink was cancelled",
    )
}

#[cfg(all(test, feature = "experimental-h2-async"))]
#[path = "unit_tests/inline/xhttp_h1_async_reliable_timing_tests.rs"]
mod timing_tests;

#[cfg(all(test, feature = "experimental-h1-async-client"))]
#[path = "unit_tests/inline/xhttp_h1_async_reliable_tests.rs"]
mod tests;

#[cfg(all(test, feature = "experimental-h2-async"))]
#[path = "unit_tests/xhttp_h1_async_reliable_policy155_tests.rs"]
mod policy155_tests;
