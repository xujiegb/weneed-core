// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACK_WORKER_STACK_BYTES, AckController, Arc, CANCELLATION_POLL_INTERVAL,
    CLOSE_REQUEST_TIMEOUT, CancellationToken, DownlinkBodyFailure, DownlinkBodyMode,
    DownlinkClient, DownlinkClientError, DownlinkFrameObservation, DownlinkInterrupt,
    DownlinkOpenError, DownlinkReadDisposition, DownlinkRequestTemplate, Duration,
    H2RequestCancellation, H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget,
    H2XmuxAckWorkerPermit, JoinHandle, Mutex, PacketParent, READ_CHUNK_SIZE,
    RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT, Read, ReconnectFailure, ReconnectPlan, Request,
    ack_echo_capability, capability, io, thread,
};
#[cfg(any(
    feature = "experimental-h1-async-client",
    all(any(test, feature = "test-support"), feature = "experimental-h2-async")
))]
use super::Instant;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{AckCheckCause, AckTimingEvent, AckTimingObserver, capture_sync_ack_observation};
#[cfg(feature = "experimental-h1-async-client")]
use super::{
    H1AckQualificationCause, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationSession, capture_sync_h1_ack_qualification,
};
use super::ack_controller::{AckWorkerFailure, ActiveReliableBody, poll_ack_controller};
#[cfg(any(
    feature = "experimental-h1-async-client",
    all(any(test, feature = "test-support"), feature = "experimental-h2-async")
))]
use super::ack_controller::poll_ack_controller_after_prepare;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::ack_controller::{AckWorkerFailureTiming, poll_ack_controller_with_timing};
use super::readers_h1_h2::{ReliableReadCancellationPoint, reliable_read_cancelled};
use super::transports::{DownlinkClock, DownlinkHttpTransport, PendingDownlinkResponse};

pub(super) struct AckWorker {
    pub(super) stop: CancellationToken,
    pub(super) handle: Option<JoinHandle<()>>,
    pub(super) failure: Arc<Mutex<Option<AckWorkerFailure>>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) failure_timing: Option<Arc<AckWorkerFailureTiming>>,
    pub(super) _budget: H2XmuxAckWorkerPermit,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationSession>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) timing: Option<Arc<dyn AckTimingObserver>>,
}

impl AckWorker {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep worker thread, stop token, permit ownership, and panic finalization together"
    )]
    pub(super) fn spawn(
        acks: Arc<Mutex<AckController>>,
        transport: Arc<dyn DownlinkHttpTransport>,
        template: DownlinkRequestTemplate,
        session_cancellation: H2RequestCancellation,
        clock: Arc<dyn DownlinkClock>,
        budget: &Arc<H2XmuxAckWorkerBudget>,
    ) -> io::Result<Self> {
        let budget = budget
            .try_acquire()
            .ok_or_else(|| io::Error::other("reliable-downlink ACK worker budget is exhausted"))?;
        let stop = CancellationToken::new();
        let thread_stop = stop.clone();
        let failure = Arc::new(Mutex::new(None));
        let thread_failure = Arc::clone(&failure);
        let wait_cancellation = H2RequestCancellation::single(thread_stop.clone());
        #[cfg(feature = "experimental-h1-async")]
        let observation = crate::xhttp_h1_close_observation::current();
        #[cfg(feature = "experimental-h1-async-client")]
        let qualification = capture_sync_h1_ack_qualification();
        #[cfg(feature = "experimental-h1-async-client")]
        let thread_qualification = qualification.clone();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let timing = capture_sync_ack_observation();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let thread_timing = timing.clone();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let failure_timing = timing.as_ref().map(|observer| {
            Arc::new(AckWorkerFailureTiming {
                observer: Arc::clone(observer),
                recorded: std::sync::atomic::AtomicBool::new(false),
                cancellation: session_cancellation.with_authorities([stop.clone()]),
            })
        });
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let thread_failure_timing = failure_timing.clone();
        let handle = thread::Builder::new()
            .name("weneed-reliable-ack".to_owned())
            .stack_size(ACK_WORKER_STACK_BYTES)
            .spawn(move || {
                #[cfg(feature = "experimental-h1-async")]
                let _observation = observation.as_ref().map(|trace| trace.inherit("ack"));
                #[cfg(feature = "experimental-h1-async-client")]
                let _qualification_scope = thread_qualification
                    .as_ref()
                    .map(H1AckQualificationSession::enter_sync_scope);
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(qualification) = &thread_qualification {
                    qualification.ack_started();
                }
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(timing) = &thread_timing {
                    timing.record(AckTimingEvent::Started { at: Instant::now() });
                }
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(feature = "experimental-h1-async-client")]
                    let mut cause = H1AckQualificationCause::Initial;
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    let mut timing_cause = AckCheckCause::Initial;
                    loop {
                        if thread_stop.is_cancelled() || session_cancellation.is_cancelled() {
                            break;
                        }
                        #[cfg(feature = "experimental-h1-async-client")]
                        if let Some(qualification) = &thread_qualification {
                            qualification.check_started(cause, Instant::now());
                        }
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        if let Some(timing) = &thread_timing {
                            timing.record(AckTimingEvent::CheckStarted {
                                cause: timing_cause,
                                at: Instant::now(),
                                timer_registration_id: None,
                            });
                        }
                        #[cfg(not(any(
                            feature = "experimental-h1-async-client",
                            all(any(test, feature = "test-support"), feature = "experimental-h2-async")
                        )))]
                        let result =
                            poll_ack_controller(&acks, &*transport, &template, clock.now());
                        #[cfg(any(
                            feature = "experimental-h1-async-client",
                            all(any(test, feature = "test-support"), feature = "experimental-h2-async")
                        ))]
                        let result = poll_ack_controller_after_prepare(
                            &acks,
                            &*transport,
                            &template,
                            clock.now(),
                            || {
                                #[cfg(feature = "experimental-h1-async-client")]
                                if let Some(qualification) = &thread_qualification {
                                    qualification.check_finished(cause, Instant::now());
                                }
                                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                                if let Some(timing) = &thread_timing {
                                    timing.record(AckTimingEvent::CheckFinished {
                                        cause: timing_cause,
                                        at: Instant::now(),
                                    });
                                }
                            },
                        );
                        if let Err(error) = result {
                            *thread_failure
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(AckWorkerFailure::from_error(&error));
                            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                            if let Some(timing) = &thread_failure_timing {
                                timing.record("sync_worker_error");
                            }
                            break;
                        }
                        #[cfg(feature = "experimental-h1-async")]
                        crate::xhttp_h1_close_observation::record("ack_wait_begin");
                        #[cfg(not(any(
                            feature = "experimental-h1-async-client",
                            all(any(test, feature = "test-support"), feature = "experimental-h2-async")
                        )))]
                        let keep_running =
                            clock.wait(CANCELLATION_POLL_INTERVAL, &wait_cancellation);
                        #[cfg(all(
                            feature = "experimental-h1-async-client",
                            not(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))
                        ))]
                        let keep_running = clock.wait_observed(
                            CANCELLATION_POLL_INTERVAL,
                            &wait_cancellation,
                            thread_qualification.as_ref(),
                        );
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        let keep_running = clock.wait_timing_observed(
                            CANCELLATION_POLL_INTERVAL,
                            &wait_cancellation,
                            thread_timing.as_deref(),
                            #[cfg(feature = "experimental-h1-async-client")]
                            thread_qualification.as_ref(),
                        );
                        #[cfg(feature = "experimental-h1-async")]
                        crate::xhttp_h1_close_observation::record("ack_wait_end");
                        if !keep_running {
                            break;
                        }
                        #[cfg(feature = "experimental-h1-async-client")]
                        {
                            cause = H1AckQualificationCause::Periodic;
                        }
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        {
                            timing_cause = AckCheckCause::Periodic;
                        }
                    }
                }));
                #[cfg(feature = "experimental-h1-async")]
                crate::xhttp_h1_close_observation::record("ack_worker_exit");
                if run.is_err() {
                    *thread_failure
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(AckWorkerFailure {
                            kind: io::ErrorKind::Other,
                            message: "reliable-downlink ACK worker panicked".to_owned(),
                        });
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    if let Some(timing) = &thread_failure_timing {
                        timing.record("sync_worker_caught_panic");
                    }
                }
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(timing) = &thread_failure_timing
                    && run.is_ok() && !timing.cancellation.is_cancelled()
                {
                    timing.record("sync_worker_unexpected_exit");
                }
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(qualification) = &thread_qualification {
                    qualification.event(H1AckQualificationEvent::new(
                        H1AckQualificationEventKind::AckTaskFinished,
                        Instant::now(),
                    ));
                }
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(timing) = &thread_timing {
                    timing.record(AckTimingEvent::Exited { at: Instant::now() });
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
            failure,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            failure_timing,
            _budget: budget,
            #[cfg(feature = "experimental-h1-async-client")]
            qualification,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            timing,
        })
    }

    pub(super) fn check(&mut self) -> io::Result<()> {
        if let Some(failure) = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Err(failure.into_error());
        }
        if self.handle.as_ref().is_some_and(JoinHandle::is_finished) {
            let handle = self
                .handle
                .take()
                .ok_or_else(|| io::Error::other("reliable-downlink ACK worker handle was lost"))?;
            let joined = handle.join();
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if joined.is_err()
                && let Some(timing) = &self.failure_timing
            {
                timing.record("sync_worker_join_failed");
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(timing) = &self.failure_timing {
                // check() keeps its existing return category. A completed
                // cooperative cancellation is not a new observation failure.
                if joined.is_ok() && !timing.cancellation.is_cancelled() {
                    timing.record("sync_worker_unexpected_exit");
                }
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(timing) = &self.timing {
                timing.record(AckTimingEvent::Joined {
                    at: Instant::now(),
                    panicked: joined.is_err(),
                });
            }
            joined.map_err(|_| io::Error::other("reliable-downlink ACK worker join failed"))?;
            return Err(io::Error::other(
                "reliable-downlink ACK worker stopped unexpectedly",
            ));
        }
        Ok(())
    }

    pub(super) fn stop_and_join(&mut self) -> io::Result<()> {
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("ack_stop_begin");
        #[cfg(feature = "experimental-h1-async-client")]
        let invoked = Instant::now();
        self.stop.cancel();
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = &self.qualification {
            let returned = Instant::now();
            let mut event = H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationInvoked,
                invoked,
            );
            "ack_stop".clone_into(&mut event.detail);
            qualification.event(event);
            qualification.event(H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationReturned,
                returned,
            ));
        }
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("ack_stop_cancelled");
        if let Some(handle) = self.handle.take() {
            #[cfg(feature = "experimental-h1-async")]
            crate::xhttp_h1_close_observation::record("ack_join_begin");
            let joined = handle.join();
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if joined.is_err()
                && let Some(timing) = &self.failure_timing
            {
                timing.record("sync_worker_join_failed");
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(timing) = &self.failure_timing {
                // check() keeps its existing return category. A completed
                // cooperative cancellation is not a new observation failure.
                if joined.is_ok() && !timing.cancellation.is_cancelled() {
                    timing.record("sync_worker_unexpected_exit");
                }
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(timing) = &self.timing {
                timing.record(AckTimingEvent::Joined {
                    at: Instant::now(),
                    panicked: joined.is_err(),
                });
            }
            joined.map_err(|_| io::Error::other("reliable-downlink ACK worker join failed"))?;
            #[cfg(feature = "experimental-h1-async")]
            crate::xhttp_h1_close_observation::record("ack_join_end");
        }
        if let Some(failure) = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Err(failure.into_error());
        }
        Ok(())
    }
}

pub(super) struct ReliableDownlinkReader {
    pub(super) transport: Arc<dyn DownlinkHttpTransport>,
    pub(super) template: DownlinkRequestTemplate,
    pub(super) cancellation: H2RequestCancellation,
    pub(super) clock: Arc<dyn DownlinkClock>,
    pub(super) state: DownlinkClient,
    pub(super) legacy: Option<Box<dyn Read + Send>>,
    pub(super) active: Option<ActiveReliableBody>,
    pub(super) pending_reconnect: Option<ReconnectPlan>,
    pub(super) acks: Arc<Mutex<AckController>>,
    pub(super) ack_worker: Option<AckWorker>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) timing: Option<Arc<dyn AckTimingObserver>>,
    pub(super) closed: bool,
}

impl ReliableDownlinkReader {
    #[cfg(test)]
    pub(super) fn open(
        transport: Arc<dyn DownlinkHttpTransport>,
        request: Request<()>,
        cancellation: H2RequestCancellation,
        clock: Arc<dyn DownlinkClock>,
    ) -> io::Result<Self> {
        Self::open_with_ack_limiter(
            transport,
            request,
            cancellation,
            clock,
            Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            &Arc::new(H2XmuxAckWorkerBudget::new(1)),
        )
    }

    pub(super) fn open_with_ack_limiter(
        transport: Arc<dyn DownlinkHttpTransport>,
        request: Request<()>,
        cancellation: H2RequestCancellation,
        clock: Arc<dyn DownlinkClock>,
        slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>,
        worker_budget: &Arc<H2XmuxAckWorkerBudget>,
    ) -> io::Result<Self> {
        Self::open_inner_with_ack_limiter(
            transport,
            request,
            cancellation,
            clock,
            true,
            slow_limiter,
            worker_budget,
        )
    }

    #[cfg(test)]
    pub(super) fn open_inner(
        transport: Arc<dyn DownlinkHttpTransport>,
        request: Request<()>,
        cancellation: H2RequestCancellation,
        clock: Arc<dyn DownlinkClock>,
        start_ack_worker: bool,
    ) -> io::Result<Self> {
        Self::open_inner_with_ack_limiter(
            transport,
            request,
            cancellation,
            clock,
            start_ack_worker,
            Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            &Arc::new(H2XmuxAckWorkerBudget::new(1)),
        )
    }

    pub(super) fn open_inner_with_ack_limiter(
        transport: Arc<dyn DownlinkHttpTransport>,
        request: Request<()>,
        cancellation: H2RequestCancellation,
        clock: Arc<dyn DownlinkClock>,
        start_ack_worker: bool,
        slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>,
        worker_budget: &Arc<H2XmuxAckWorkerBudget>,
    ) -> io::Result<Self> {
        let template = DownlinkRequestTemplate::from_request(request)?;
        let response = transport
            .stage(
                PacketParent::Existing,
                template.initial()?,
                RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT,
            )
            .map_err(open_error)?
            .wait()
            .map_err(open_error)?;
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
        let (legacy, active) = match start.mode() {
            DownlinkBodyMode::LegacyRaw => (Some(response.body), None),
            DownlinkBodyMode::ReliableFramed => (
                None,
                Some(ActiveReliableBody::new(start.generation(), response.body)),
            ),
        };
        let reliable = active.is_some();
        let acks = Arc::new(Mutex::new(AckController::new(
            ack_echo_capability(&response.headers),
            slow_limiter,
        )));
        #[cfg(feature = "experimental-h3")]
        {
            acks.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .control_diagnostics = transport.control_diagnostics();
        }
        let ack_worker = if reliable && start_ack_worker {
            Some(AckWorker::spawn(
                Arc::clone(&acks),
                Arc::clone(&transport),
                template.clone(),
                cancellation.clone(),
                Arc::clone(&clock),
                worker_budget,
            )?)
        } else {
            None
        };
        Ok(Self {
            transport,
            template,
            cancellation,
            clock,
            state,
            legacy,
            active,
            pending_reconnect: None,
            acks,
            ack_worker,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            timing: capture_sync_ack_observation(),
            closed: false,
        })
    }

    pub(super) fn check_ack_worker(&mut self) -> io::Result<()> {
        if let Some(worker) = self.ack_worker.as_mut() {
            worker.check()?;
        }
        Ok(())
    }

    pub(super) fn poll_acks(&mut self, now: Duration) -> io::Result<()> {
        self.check_ack_worker()?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(timing) = &self.timing {
            return poll_ack_controller_with_timing(
                &self.acks,
                &*self.transport,
                &self.template,
                now,
                Some(timing.as_ref()),
            );
        }
        poll_ack_controller(&self.acks, &*self.transport, &self.template, now)
    }

    pub(super) fn stop_ack_worker(&mut self) -> io::Result<()> {
        if let Some(mut worker) = self.ack_worker.take() {
            worker.stop_and_join()?;
        }
        Ok(())
    }

    pub(super) fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.closed {
            return Ok(0);
        }
        if let Some(legacy) = self.legacy.as_mut() {
            return legacy.read(output);
        }

        loop {
            if self.cancellation.is_cancelled() {
                if let Some(error) = self.retained_read_failure() {
                    return Err(error);
                }
                return Err(reliable_read_cancelled(
                    &self.cancellation,
                    ReliableReadCancellationPoint::ReadCheckpoint,
                    "reliable downlink was cancelled",
                ));
            }
            let now = self.clock.now();
            self.poll_acks(now)?;

            if let Some(plan) = self.pending_reconnect.take() {
                self.reconnect(plan)?;
                continue;
            }

            let read = self.state.read(output, now).map_err(client_error)?;
            if read.copied() > 0 {
                if let Some(offset) = read.ack_offset() {
                    self.acks
                        .lock()
                        .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
                        .note_delivered(offset, now);
                }
                if let DownlinkReadDisposition::Reconnect(plan) = read.disposition() {
                    self.pending_reconnect = Some(plan);
                }
                self.poll_acks(now)?;
                return Ok(read.copied());
            }
            match read.disposition() {
                DownlinkReadDisposition::Eof => return Ok(0),
                DownlinkReadDisposition::Reconnect(plan) => {
                    self.reconnect(plan)?;
                    continue;
                }
                DownlinkReadDisposition::Pending => {}
            }

            self.receive_frame_or_interrupt()?;
        }
    }

    pub(super) fn receive_frame_or_interrupt(&mut self) -> io::Result<()> {
        let Some(active) = self.active.as_mut() else {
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
                        self.clock.now(),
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
                match self
                    .state
                    .observe_frame(active.generation, frame)
                    .map_err(client_error)?
                {
                    DownlinkFrameObservation::CleanEof => {
                        self.active = None;
                    }
                    DownlinkFrameObservation::Accepted
                    | DownlinkFrameObservation::Ignored
                    | DownlinkFrameObservation::StaleBody => {}
                }
            }
            return Ok(());
        }

        let mut buffer = vec![0u8; READ_CHUNK_SIZE];
        match active.body.read(&mut buffer) {
            Ok(0) | Err(_) => {
                let generation = active.generation;
                self.active = None;
                match self
                    .state
                    .body_failed(
                        generation,
                        DownlinkBodyFailure::Interrupted,
                        self.clock.now(),
                    )
                    .map_err(client_error)?
                {
                    DownlinkInterrupt::Reconnect(plan) => self.pending_reconnect = Some(plan),
                    DownlinkInterrupt::DeferredUntilDelivered | DownlinkInterrupt::StaleBody => {}
                }
            }
            Ok(read) => {
                buffer.truncate(read);
                active.buffered = buffer;
                active.offset = 0;
            }
        }
        Ok(())
    }

    /// Cancellation must not relabel an already-published controller or ACK
    /// worker failure. Merely observing a stopped worker is insufficient here:
    /// it may have stopped because of this same legitimate cancellation.
    pub(super) fn retained_read_failure(&self) -> Option<io::Error> {
        if matches!(self.state.read_status(), Err(DownlinkClientError::Failed)) {
            return Some(client_error(DownlinkClientError::Failed));
        }
        self.ack_worker.as_ref().and_then(|worker| {
            worker
                .failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .map(AckWorkerFailure::into_error)
        })
    }

    pub(super) fn reconnect(&mut self, mut plan: ReconnectPlan) -> io::Result<()> {
        loop {
            if !self.clock.wait(plan.after(), &self.cancellation) {
                if let Some(error) = self.retained_read_failure() {
                    return Err(error);
                }
                let _ = self.state.reconnect_failed(
                    plan.operation(),
                    ReconnectFailure::Fatal,
                    self.clock.now(),
                );
                return Err(reliable_read_cancelled(
                    &self.cancellation,
                    ReliableReadCancellationPoint::ReconnectWait,
                    "reliable-downlink reconnect was cancelled",
                ));
            }
            let request = self.template.reconnect(plan.resume_offset())?;
            let response = self
                .transport
                .stage(PacketParent::Existing, request, plan.attempt_timeout())
                .and_then(PendingDownlinkResponse::wait);
            let now = self.clock.now();
            match response {
                Ok(response) if response.status == 200 => {
                    self.acks
                        .lock()
                        .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
                        .resume_succeeded(plan.resume_offset(), &response.headers, now)?;
                    let start = self
                        .state
                        .reconnect_response(plan.operation(), capability(&response.headers), now)
                        .map_err(client_error)?;
                    self.active = Some(ActiveReliableBody::new(start.generation(), response.body));
                    return Ok(());
                }
                Ok(response) if response.status == 409 => {
                    let _ =
                        self.state
                            .reconnect_failed(plan.operation(), ReconnectFailure::Fatal, now);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reliable-downlink reconnect was rejected with HTTP 409",
                    ));
                }
                Err(DownlinkOpenError::Cancelled) => {
                    if let Some(error) = self.retained_read_failure() {
                        return Err(error);
                    }
                    let _ =
                        self.state
                            .reconnect_failed(plan.operation(), ReconnectFailure::Fatal, now);
                    return Err(reliable_read_cancelled(
                        &self.cancellation,
                        ReliableReadCancellationPoint::ReconnectRequest,
                        "reliable-downlink reconnect cannot continue",
                    ));
                }
                Err(DownlinkOpenError::LocalConstruction) => {
                    let _ =
                        self.state
                            .reconnect_failed(plan.operation(), ReconnectFailure::Fatal, now);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "reliable-downlink reconnect cannot continue",
                    ));
                }
                Ok(_) | Err(_) => {
                    plan = self
                        .state
                        .reconnect_failed(plan.operation(), ReconnectFailure::Transient, now)
                        .map_err(client_error)?;
                }
            }
        }
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("reader_close_begin");
        self.legacy = None;
        self.active = None;
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("reader_active_dropped");
        let worker_result = self.stop_ack_worker();
        {
            let mut acks = self
                .acks
                .lock()
                .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?;
            acks.inflight = None;
            acks.staging = None;
        }
        let close = self.state.close();
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("reader_state_closed");
        if !close.notify_server() {
            #[cfg(feature = "experimental-h1-async")]
            crate::xhttp_h1_close_observation::record("reader_close_no_notify");
            return worker_result;
        }
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("close_control_begin");
        let response = self.transport.stage(
            PacketParent::Existing,
            self.template.close(close.offset())?,
            CLOSE_REQUEST_TIMEOUT,
        );
        if let Ok(response) = response {
            let _ = response.wait();
        }
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("close_control_end");
        worker_result
    }
}

impl Read for ReliableDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        ReliableDownlinkReader::read(self, output)
    }
}

impl Drop for ReliableDownlinkReader {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.legacy = None;
        self.active = None;
        let _ = self.stop_ack_worker();
        {
            let mut acks = self
                .acks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            acks.inflight = None;
            acks.staging = None;
        }
        let close = self.state.close();
        if close.notify_server()
            && let Ok(request) = self.template.close(close.offset())
        {
            let _ = self
                .transport
                .stage(PacketParent::Existing, request, CLOSE_REQUEST_TIMEOUT);
        }
    }
}

#[must_use]
pub fn open_error(error: DownlinkOpenError) -> io::Error {
    let kind = match error {
        DownlinkOpenError::Cancelled => io::ErrorKind::ConnectionAborted,
        DownlinkOpenError::TimedOut => io::ErrorKind::TimedOut,
        DownlinkOpenError::ConnectionLost => io::ErrorKind::ConnectionReset,
        DownlinkOpenError::Transport => io::ErrorKind::Other,
        DownlinkOpenError::LocalConstruction => io::ErrorKind::InvalidInput,
    };
    io::Error::new(
        kind,
        format!("reliable-downlink HTTP open failed: {error:?}"),
    )
}

#[must_use]
pub fn client_error(error: DownlinkClientError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

