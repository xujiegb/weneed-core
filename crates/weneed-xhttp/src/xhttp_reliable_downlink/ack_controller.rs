// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACK_FLUSH_BYTES, ACK_FLUSH_DELAY, ACK_INITIAL_BACKOFF, ACK_MAX_ATTEMPTS, ACK_MAX_BACKOFF,
    ACK_MAX_ELAPSED, ACK_MIN_INTERVAL, ACK_REQUEST_TIMEOUT, ACK_SLOW_INITIAL, ACK_SLOW_MAX, Arc,
    DownlinkBodyGeneration, DownlinkFrameDecoder, DownlinkOpenError, DownlinkRequestTemplate,
    Duration, H2XmuxAckSlowProbeLimiter, H2XmuxAckSlowProbePermit, H2XmuxAckSlowProbeTicket,
    HeaderMap, Mutex, PacketParent, Read, Request, ack_echo_capability, io,
};
#[cfg(any(
    feature = "experimental-h1-async-client",
    all(any(test, feature = "test-support"), feature = "experimental-h2-async")
))]
use super::Instant;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{AckCheckCause, AckTimingEvent, AckTimingObserver, H2RequestCancellation};
#[cfg(feature = "experimental-h1-async-client")]
use super::{
    H1AckQualificationCause, H1AckQualificationEventKind, H1AckQualificationRequest,
    H1AckQualificationSession, capture_sync_h1_ack_qualification,
};
#[cfg(feature = "experimental-h3")]
use super::{H3ControlResponseDiagnostics, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME};
use super::transports::{
    DownlinkHttpResponse, DownlinkHttpTransport, PendingDownlinkResponse, applied_ack,
};
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use super::transports::H1ReadyDownlinkResponse;

pub(super) struct ActiveReliableBody {
    pub(super) generation: DownlinkBodyGeneration,
    pub(super) body: Box<dyn Read + Send>,
    pub(super) decoder: DownlinkFrameDecoder,
    pub(super) buffered: Vec<u8>,
    pub(super) offset: usize,
}

impl ActiveReliableBody {
    pub(super) fn new(generation: DownlinkBodyGeneration, body: Box<dyn Read + Send>) -> Self {
        Self {
            generation,
            body,
            decoder: DownlinkFrameDecoder::new(),
            buffered: Vec::new(),
            offset: 0,
        }
    }
}

pub(super) struct AckInFlight {
    pub(super) offset: u64,
    pub(super) generation: u64,
    pub(super) response: Box<dyn PendingDownlinkResponse>,
    pub(super) _slow_probe: Option<H2XmuxAckSlowProbePermit>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationRequest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AckStageToken(pub(super) u64);

pub struct AckStage {
    pub(super) token: AckStageToken,
    pub(super) offset: u64,
    pub(super) generation: u64,
    pub(super) request: Request<()>,
    pub(super) slow_probe: Option<H2XmuxAckSlowProbePermit>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationRequest>,
}

pub struct AckStageResult {
    pub(super) token: AckStageToken,
    pub(super) offset: u64,
    pub(super) generation: u64,
    pub(super) response: Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError>,
    pub(super) slow_probe: Option<H2XmuxAckSlowProbePermit>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationRequest>,
}

impl AckStage {
    pub(super) fn execute(self, transport: &dyn DownlinkHttpTransport) -> AckStageResult {
        #[cfg(feature = "experimental-h1-async-client")]
        let mut stage = self;
        #[cfg(not(feature = "experimental-h1-async-client"))]
        let stage = self;
        #[cfg(feature = "experimental-h1-async-client")]
        if stage.qualification.is_none()
            && let Some(qualification) = capture_sync_h1_ack_qualification()
        {
            stage.qualify(qualification);
        }
        AckStageResult {
            token: stage.token,
            offset: stage.offset,
            generation: stage.generation,
            response: transport.stage(PacketParent::Existing, stage.request, ACK_REQUEST_TIMEOUT),
            slow_probe: stage.slow_probe,
            #[cfg(feature = "experimental-h1-async-client")]
            qualification: stage.qualification,
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    pub fn qualify(&mut self, session: H1AckQualificationSession) {
        let qualification = H1AckQualificationRequest {
            session,
            operation: self.token.0,
            generation: self.generation,
            offset: self.offset,
        };
        qualification.event(
            H1AckQualificationEventKind::Decision,
            Instant::now(),
            None,
            "prepared_by_common_controller",
        );
        self.request.extensions_mut().insert(qualification.clone());
        self.qualification = Some(qualification);
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub fn identity(&self) -> AckStageIdentity {
        AckStageIdentity {
            token: self.token.0,
            generation: self.generation,
            offset: self.offset,
        }
    }

    /// Move the wire request to the async transport without surrendering the
    /// stage's original generation, offset, token or slow-probe permit.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub fn into_async_request(self) -> (Request<()>, AckStageCompletion) {
        (
            self.request,
            AckStageCompletion {
                token: self.token,
                offset: self.offset,
                generation: self.generation,
                slow_probe: self.slow_probe,
                #[cfg(feature = "experimental-h1-async-client")]
                qualification: self.qualification,
            },
        )
    }
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckStageIdentity {
    pub token: u64,
    pub generation: u64,
    pub offset: u64,
}

/// The async transport owns this value until its ACK request finishes. Dropping
/// it releases a slow-probe permit even when its controller has been retired.
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub struct AckStageCompletion {
    pub(super) token: AckStageToken,
    pub(super) offset: u64,
    pub(super) generation: u64,
    pub(super) slow_probe: Option<H2XmuxAckSlowProbePermit>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationRequest>,
}

/// A native response's body can own an async physical lease, but the shared
/// controller only retains and drops it. It never performs blocking body I/O.
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub(super) struct RetainedAsyncAckBody {
    pub(super) _owner: Option<Box<dyn Send>>,
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
impl Read for RetainedAsyncAckBody {
    fn read(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
impl AckStageCompletion {
    /// A successful HTTP open becomes a ready response, exactly as in the H1
    /// synchronous transport. `finish_stage` publishes it; only the next
    /// reader-progress or scheduled `prepare_poll` consumes the ACK evidence.
    #[must_use]
    pub fn finish(
        self,
        response: Result<(u16, HeaderMap), DownlinkOpenError>,
        retained_owner: Option<Box<dyn Send>>,
    ) -> AckStageResult {
        let response = response.map(|(status, headers)| {
            Box::new(H1ReadyDownlinkResponse {
                response: Some(DownlinkHttpResponse {
                    status,
                    headers,
                    body: Box::new(RetainedAsyncAckBody {
                        _owner: retained_owner,
                    }),
                    #[cfg(feature = "experimental-h3")]
                    control_completion: None,
                }),
            }) as Box<dyn PendingDownlinkResponse>
        });
        AckStageResult {
            token: self.token,
            offset: self.offset,
            generation: self.generation,
            response,
            slow_probe: self.slow_probe,
            #[cfg(feature = "experimental-h1-async-client")]
            qualification: self.qualification,
        }
    }
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckControllerSnapshot {
    pub acknowledged: u64,
    pub target: u64,
    pub generation: u64,
    pub staging: bool,
    pub inflight: bool,
    pub parked: bool,
    pub fast_attempts: u8,
    pub last_attempt: Option<Duration>,
    pub next_attempt: Option<Duration>,
}

pub struct AckController {
    pub(super) acknowledged: u64,
    pub(super) target: u64,
    pub(super) generation: u64,
    pub(super) echo: bool,
    pub(super) pending_since: Option<Duration>,
    pub(super) last_attempt: Option<Duration>,
    pub(super) next_attempt: Option<Duration>,
    pub(super) episode_started: Option<Duration>,
    pub(super) retry_backoff: Duration,
    pub(super) fast_attempts: u8,
    pub(super) parked: bool,
    pub(super) slow_backoff: Duration,
    pub(super) terminal_generation: Option<u64>,
    pub(super) inflight: Option<AckInFlight>,
    pub(super) next_stage: u64,
    pub(super) staging: Option<AckStageToken>,
    pub(super) slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>,
    pub(super) slow_ticket: Option<H2XmuxAckSlowProbeTicket>,
    #[cfg(feature = "experimental-h3")]
    pub(super) control_diagnostics: Option<Arc<Mutex<H3ControlResponseDiagnostics>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AckAttemptOutcome {
    Confirmed,
    Retryable,
    Terminal,
}

impl AckController {
    pub fn new(echo: bool, slow_limiter: Arc<H2XmuxAckSlowProbeLimiter>) -> Self {
        Self {
            acknowledged: 0,
            target: 0,
            generation: 1,
            echo,
            pending_since: None,
            last_attempt: None,
            next_attempt: None,
            episode_started: None,
            retry_backoff: Duration::ZERO,
            fast_attempts: 0,
            parked: false,
            slow_backoff: Duration::ZERO,
            terminal_generation: None,
            inflight: None,
            next_stage: 0,
            staging: None,
            slow_limiter,
            slow_ticket: None,
            #[cfg(feature = "experimental-h3")]
            control_diagnostics: None,
        }
    }

    pub fn note_delivered(&mut self, offset: u64, now: Duration) {
        if offset > self.target {
            self.target = offset;
        }
        if self.target > self.acknowledged && self.pending_since.is_none() {
            self.pending_since = Some(now);
        }
    }

    /// Consume only the existing response using the original classification.
    /// Does not reserve a retry, stage or timer, and does not read a body.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn consume_completed_response(&mut self, now: Duration) -> io::Result<bool> {
        let completed = if let Some(inflight) = self.inflight.as_mut() {
            match inflight.response.try_wait() {
                Ok(Some(response)) => Some(Ok(response)),
                Err(error) => Some(Err(error)),
                Ok(None) => return Ok(false),
            }
        } else {
            None
        };
        if let Some(completed) = completed {
            let inflight = self.inflight.take().ok_or_else(|| {
                io::Error::other("reliable-downlink ACK completion lost its request")
            })?;
            if inflight.generation == self.generation {
                let outcome = match completed {
                    Ok(response) => self.response_outcome(inflight.offset, &response),
                    Err(_) => AckAttemptOutcome::Retryable,
                };
                self.finish_attempt(outcome, now);
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(qualification) = &inflight.qualification {
                    qualification.event(
                        H1AckQualificationEventKind::ControllerApplied,
                        Instant::now(),
                        None,
                        &format!("{outcome:?}; {:?}", self.snapshot()),
                    );
                }
            }
            #[cfg(feature = "experimental-h1-async-client")]
            if inflight.generation != self.generation
                && let Some(qualification) = &inflight.qualification
            {
                qualification.event(
                    H1AckQualificationEventKind::ControllerRejected,
                    Instant::now(),
                    None,
                    "stale_inflight_generation",
                );
            }
        }

        Ok(true)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep response consumption, due selection, and stage reservation in one controller transition"
    )]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn prepare_poll(
        &mut self,
        template: &DownlinkRequestTemplate,
        now: Duration,
    ) -> io::Result<Option<AckStage>> {
        if !self.consume_completed_response(now)? {
            return Ok(None);
        }

        if self.inflight.is_some()
            || self.staging.is_some()
            || self.target <= self.acknowledged
            || self.terminal_generation == Some(self.generation)
        {
            return Ok(None);
        }
        if !self.parked
            && (self.fast_attempts >= ACK_MAX_ATTEMPTS
                || self
                    .episode_started
                    .is_some_and(|started| now.saturating_sub(started) >= ACK_MAX_ELAPSED))
        {
            self.enter_parked(now);
        }
        if now < self.attempt_due(now) {
            return Ok(None);
        }

        let slow_probe = if self.parked {
            if self.slow_ticket.is_none() {
                self.slow_ticket = Some(
                    self.slow_limiter
                        .register()
                        .map_err(|error| io::Error::other(error.to_string()))?,
                );
            }
            let permit = self
                .slow_ticket
                .as_mut()
                .ok_or_else(|| io::Error::other("reliable-downlink ACK ticket disappeared"))?
                .try_acquire()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let Some(permit) = permit else {
                return Ok(None);
            };
            self.slow_ticket = None;
            Some(permit)
        } else {
            None
        };

        let offset = self.target;
        let request = template.ack_only(offset)?;
        if self.parked {
            self.next_attempt = None;
        } else {
            if self.episode_started.is_none() {
                self.episode_started = Some(now);
            }
            self.fast_attempts = self.fast_attempts.saturating_add(1);
        }
        self.last_attempt = Some(now);
        let next_stage = self
            .next_stage
            .checked_add(1)
            .ok_or_else(|| io::Error::other("reliable-downlink ACK stage sequence exhausted"))?;
        self.next_stage = next_stage;
        let token = AckStageToken(next_stage);
        self.staging = Some(token);
        Ok(Some(AckStage {
            token,
            offset,
            generation: self.generation,
            request,
            slow_probe,
            #[cfg(feature = "experimental-h1-async-client")]
            qualification: None,
        }))
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn finish_stage(&mut self, stage: AckStageResult, now: Duration) -> io::Result<()> {
        if self.staging != Some(stage.token) {
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(qualification) = &stage.qualification {
                qualification.event(
                    H1AckQualificationEventKind::ControllerRejected,
                    Instant::now(),
                    None,
                    "stale_stage_token",
                );
            }
            return Ok(());
        }
        self.staging = None;
        if stage.generation != self.generation {
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(qualification) = &stage.qualification {
                qualification.event(
                    H1AckQualificationEventKind::ControllerRejected,
                    Instant::now(),
                    None,
                    "stale_stage_generation",
                );
            }
            return Ok(());
        }
        if self.inflight.is_some() {
            return Err(io::Error::other(
                "reliable-downlink ACK stage raced an active request",
            ));
        }
        if let Ok(response) = stage.response {
            self.inflight = Some(AckInFlight {
                offset: stage.offset,
                generation: stage.generation,
                response,
                _slow_probe: stage.slow_probe,
                #[cfg(feature = "experimental-h1-async-client")]
                qualification: stage.qualification,
            });
        } else {
            drop(stage.slow_probe);
            self.finish_attempt(AckAttemptOutcome::Retryable, now);
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(qualification) = &stage.qualification {
                qualification.event(
                    H1AckQualificationEventKind::ControllerApplied,
                    Instant::now(),
                    None,
                    &format!("HTTP_open_failed; {:?}", self.snapshot()),
                );
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn poll(
        &mut self,
        transport: &dyn DownlinkHttpTransport,
        template: &DownlinkRequestTemplate,
        now: Duration,
    ) -> io::Result<()> {
        let Some(stage) = self.prepare_poll(template, now)? else {
            return Ok(());
        };
        self.finish_stage(stage.execute(transport), now)
    }

    pub(super) fn attempt_due(&self, now: Duration) -> Duration {
        if self.parked {
            return self.next_attempt.unwrap_or(now);
        }
        let pending_since = self.pending_since.unwrap_or(now);
        let mut due = pending_since.saturating_add(ACK_FLUSH_DELAY);
        if self.target.saturating_sub(self.acknowledged) >= ACK_FLUSH_BYTES {
            due = now;
        }
        if let Some(last) = self.last_attempt {
            due = due.max(last.saturating_add(ACK_MIN_INTERVAL));
        }
        if let Some(retry) = self.next_attempt {
            due = due.max(retry);
        }
        if let Some(started) = self.episode_started {
            due = due.min(started.saturating_add(ACK_MAX_ELAPSED));
        }
        due
    }

    pub(super) fn response_outcome(
        &mut self,
        requested: u64,
        response: &DownlinkHttpResponse,
    ) -> AckAttemptOutcome {
        let success = if self.echo {
            (200..300).contains(&response.status)
        } else {
            response.status == 200
        };
        if success {
            return if self.confirm_response(requested, &response.headers) {
                AckAttemptOutcome::Confirmed
            } else {
                AckAttemptOutcome::Retryable
            };
        }
        if matches!(response.status, 408 | 429) || response.status >= 500 {
            AckAttemptOutcome::Retryable
        } else {
            AckAttemptOutcome::Terminal
        }
    }

    pub(super) fn confirm_response(&mut self, requested: u64, headers: &HeaderMap) -> bool {
        let confirmed = if self.echo {
            applied_ack(headers).ok().flatten().filter(|applied| {
                ack_echo_capability(headers)
                    && *applied >= requested
                    && *applied >= self.acknowledged
                    && *applied <= self.target
            })
        } else {
            Some(requested)
        };
        if let Some(confirmed) = confirmed {
            self.acknowledged = confirmed;
            #[cfg(feature = "experimental-h3")]
            if self.echo
                && let Some(diagnostics) = &self.control_diagnostics
            {
                let mut diagnostics = diagnostics
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                diagnostics.confirmed_ack_offset = Some(confirmed);
                diagnostics.confirmed_ack_source = Some(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME);
            }
            true
        } else {
            false
        }
    }

    pub(super) fn finish_attempt(&mut self, outcome: AckAttemptOutcome, now: Duration) {
        match outcome {
            AckAttemptOutcome::Confirmed => {
                self.reset_retry_state();
                self.pending_since = (self.target > self.acknowledged).then_some(now);
            }
            AckAttemptOutcome::Terminal => {
                self.terminal_generation = Some(self.generation);
                self.next_attempt = None;
                self.episode_started = None;
                self.retry_backoff = Duration::ZERO;
                self.fast_attempts = 0;
                self.parked = false;
                self.slow_backoff = Duration::ZERO;
            }
            AckAttemptOutcome::Retryable if self.parked => {
                self.slow_backoff = if self.slow_backoff.is_zero() {
                    ACK_SLOW_INITIAL
                } else {
                    self.slow_backoff.saturating_mul(2).min(ACK_SLOW_MAX)
                };
                self.next_attempt = Some(now.saturating_add(self.slow_backoff));
            }
            AckAttemptOutcome::Retryable => {
                let elapsed_exhausted = self
                    .episode_started
                    .is_some_and(|started| now.saturating_sub(started) >= ACK_MAX_ELAPSED);
                if self.fast_attempts >= ACK_MAX_ATTEMPTS || elapsed_exhausted {
                    self.enter_parked(now);
                    return;
                }
                self.retry_backoff = if self.retry_backoff.is_zero() {
                    ACK_INITIAL_BACKOFF
                } else {
                    self.retry_backoff.saturating_mul(2).min(ACK_MAX_BACKOFF)
                };
                let mut next = now.saturating_add(self.retry_backoff);
                if let Some(started) = self.episode_started {
                    next = next.min(started.saturating_add(ACK_MAX_ELAPSED));
                }
                self.next_attempt = Some(next);
            }
        }
    }

    pub(super) fn enter_parked(&mut self, now: Duration) {
        self.parked = true;
        self.episode_started = None;
        self.retry_backoff = Duration::ZERO;
        self.fast_attempts = 0;
        self.slow_backoff = ACK_SLOW_INITIAL;
        self.next_attempt = Some(now.saturating_add(ACK_SLOW_INITIAL));
    }

    pub(super) fn reset_retry_state(&mut self) {
        self.staging = None;
        self.slow_ticket = None;
        self.next_attempt = None;
        self.episode_started = None;
        self.retry_backoff = Duration::ZERO;
        self.fast_attempts = 0;
        self.parked = false;
        self.slow_backoff = Duration::ZERO;
        self.terminal_generation = None;
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn resume_succeeded(
        &mut self,
        requested: u64,
        headers: &HeaderMap,
        now: Duration,
    ) -> io::Result<()> {
        self.confirm_response(requested, headers);
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("reliable-downlink ACK generation exhausted"))?;
        self.inflight = None;
        self.reset_retry_state();
        self.last_attempt = None;
        self.pending_since = (self.target > self.acknowledged).then_some(now);
        Ok(())
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    #[must_use]
    pub fn snapshot(&self) -> AckControllerSnapshot {
        AckControllerSnapshot {
            acknowledged: self.acknowledged,
            target: self.target,
            generation: self.generation,
            staging: self.staging.is_some(),
            inflight: self.inflight.is_some(),
            parked: self.parked,
            fast_attempts: self.fast_attempts,
            last_attempt: self.last_attempt,
            next_attempt: self.next_attempt,
        }
    }

    /// Retire the local ACK owner. Its executor must already be stopped, and
    /// any late stage completion is rejected by the cleared stage token.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub fn close(&mut self) {
        self.inflight = None;
        self.staging = None;
        self.slow_ticket = None;
        self.terminal_generation = Some(self.generation);
    }
}

#[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
pub(super) fn poll_ack_controller(
    acks: &Mutex<AckController>,
    transport: &dyn DownlinkHttpTransport,
    template: &DownlinkRequestTemplate,
    now: Duration,
) -> io::Result<()> {
    #[cfg(feature = "experimental-h1-async-client")]
    let qualification = capture_sync_h1_ack_qualification();
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(qualification) = &qualification {
        qualification.check_started(H1AckQualificationCause::Progress, Instant::now());
    }
    poll_ack_controller_after_prepare(acks, transport, template, now, || {
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = &qualification {
            qualification.check_finished(H1AckQualificationCause::Progress, Instant::now());
        }
    })
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn poll_ack_controller(
    acks: &Mutex<AckController>,
    transport: &dyn DownlinkHttpTransport,
    template: &DownlinkRequestTemplate,
    now: Duration,
) -> io::Result<()> {
    poll_ack_controller_with_timing(acks, transport, template, now, None)
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn poll_ack_controller_with_timing(
    acks: &Mutex<AckController>,
    transport: &dyn DownlinkHttpTransport,
    template: &DownlinkRequestTemplate,
    now: Duration,
    timing: Option<&dyn AckTimingObserver>,
) -> io::Result<()> {
    #[cfg(feature = "experimental-h1-async-client")]
    let qualification = capture_sync_h1_ack_qualification();
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(qualification) = &qualification {
        qualification.check_started(H1AckQualificationCause::Progress, Instant::now());
    }
    if let Some(timing) = timing {
        timing.record(AckTimingEvent::CheckStarted {
            cause: AckCheckCause::Progress,
            at: Instant::now(),
            timer_registration_id: None,
        });
    }
    poll_ack_controller_after_prepare(acks, transport, template, now, || {
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = &qualification {
            qualification.check_finished(H1AckQualificationCause::Progress, Instant::now());
        }
        if let Some(timing) = timing {
            timing.record(AckTimingEvent::CheckFinished {
                cause: AckCheckCause::Progress,
                at: Instant::now(),
            });
        }
    })
}

pub(super) fn poll_ack_controller_after_prepare(
    acks: &Mutex<AckController>,
    transport: &dyn DownlinkHttpTransport,
    template: &DownlinkRequestTemplate,
    now: Duration,
    on_prepared: impl FnOnce(),
) -> io::Result<()> {
    let stage = {
        let mut controller = acks
            .lock()
            .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?;
        controller.prepare_poll(template, now)
    };
    on_prepared();
    let Some(stage) = stage? else {
        return Ok(());
    };
    let result = stage.execute(transport);
    acks.lock()
        .map_err(|_| io::Error::other("reliable-downlink ACK state was poisoned"))?
        .finish_stage(result, now)
}

#[derive(Clone)]
pub(super) struct AckWorkerFailure {
    pub(super) kind: io::ErrorKind,
    pub(super) message: String,
}

impl AckWorkerFailure {
    pub(super) fn from_error(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    pub(super) fn into_error(self) -> io::Error {
        io::Error::new(self.kind, self.message)
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) struct AckWorkerFailureTiming {
    pub(super) observer: Arc<dyn AckTimingObserver>,
    pub(super) recorded: std::sync::atomic::AtomicBool,
    pub(super) cancellation: H2RequestCancellation,
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
impl AckWorkerFailureTiming {
    pub(super) fn record(&self, category: &'static str) {
        if !self
            .recorded
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.observer.record(AckTimingEvent::Failed {
                at: Instant::now(),
                category,
            });
        }
    }
}

