// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use super::RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD;

pub const RELIABLE_DOWNLINK_REPLAY_BYTES: usize = 16 << 20;
pub const RELIABLE_DOWNLINK_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Fencing metadata already classified at the HTTP request boundary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DownlinkAttachFencing {
    #[default]
    Legacy,
    Offer,
    Attempt(u64),
}

/// Negotiation and attempt state shared by every physical downlink transport.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DownlinkFencingState {
    offered: bool,
    required: bool,
    last_attempt: u64,
}

impl DownlinkFencingState {
    #[must_use]
    pub const fn offered(self) -> bool {
        self.offered
    }

    #[must_use]
    pub const fn required(self) -> bool {
        self.required
    }

    #[must_use]
    pub const fn last_attempt(self) -> u64 {
        self.last_attempt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkSinkGeneration(u64);

impl DownlinkSinkGeneration {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkAttachOperation(u64);

impl DownlinkAttachOperation {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkRecoveryGeneration(u64);

impl DownlinkRecoveryGeneration {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownlinkReplaySlice {
    offset: u64,
    bytes: Arc<[u8]>,
    range: Range<usize>,
}

impl DownlinkReplaySlice {
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.bytes.get(self.range.clone()).unwrap_or(&[])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ReplayChunk {
    offset: u64,
    bytes: Arc<[u8]>,
    range: Range<usize>,
}

impl ReplayChunk {
    fn end_offset(&self) -> Result<u64, DownlinkServerError> {
        self.offset
            .checked_add(
                u64::try_from(self.range.len()).map_err(|_| DownlinkServerError::OffsetOverflow)?,
            )
            .ok_or(DownlinkServerError::OffsetOverflow)
    }

    fn as_slice(&self) -> DownlinkReplaySlice {
        DownlinkReplaySlice {
            offset: self.offset,
            bytes: Arc::clone(&self.bytes),
            range: self.range.clone(),
        }
    }

    fn slice_from(&self, offset: u64) -> Result<DownlinkReplaySlice, DownlinkServerError> {
        if offset <= self.offset {
            return Ok(self.as_slice());
        }
        let skipped = usize::try_from(offset - self.offset)
            .map_err(|_| DownlinkServerError::OffsetOverflow)?;
        let start = self
            .range
            .start
            .checked_add(skipped)
            .ok_or(DownlinkServerError::OffsetOverflow)?;
        Ok(DownlinkReplaySlice {
            offset,
            bytes: Arc::clone(&self.bytes),
            range: start..self.range.end,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownlinkServerWrite {
    sink: Option<DownlinkSinkGeneration>,
    frames: Vec<DownlinkReplaySlice>,
}

impl DownlinkServerWrite {
    #[must_use]
    pub const fn sink(&self) -> Option<DownlinkSinkGeneration> {
        self.sink
    }

    #[must_use]
    pub fn frames(&self) -> &[DownlinkReplaySlice] {
        &self.frames
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReliableDownlinkAttachPlan {
    operation: DownlinkAttachOperation,
    sink: DownlinkSinkGeneration,
    hello_offset: u64,
    replay: Vec<DownlinkReplaySlice>,
}

impl ReliableDownlinkAttachPlan {
    #[must_use]
    pub const fn operation(&self) -> DownlinkAttachOperation {
        self.operation
    }

    #[must_use]
    pub const fn sink(&self) -> DownlinkSinkGeneration {
        self.sink
    }

    #[must_use]
    pub const fn hello_offset(&self) -> u64 {
        self.hello_offset
    }

    #[must_use]
    pub fn replay(&self) -> &[DownlinkReplaySlice] {
        &self.replay
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachOutcome {
    Ready,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachCompletion {
    Committed {
        sink: DownlinkSinkGeneration,
        replaced: Option<DownlinkSinkGeneration>,
    },
    PreservedPrevious {
        sink: Option<DownlinkSinkGeneration>,
        recovery: Option<DownlinkRecoveryGeneration>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryObservation {
    Started {
        generation: DownlinkRecoveryGeneration,
        deadline: Duration,
    },
    AlreadyPending {
        generation: DownlinkRecoveryGeneration,
        deadline: Duration,
    },
    StaleSink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryExpiry {
    Stale,
    Early { deadline: Duration },
    DeferredByAttach,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkServerClose {
    sink: Option<DownlinkSinkGeneration>,
    offset: u64,
}

impl DownlinkServerClose {
    #[must_use]
    pub const fn sink(self) -> Option<DownlinkSinkGeneration> {
        self.sink
    }

    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryWindow {
    generation: DownlinkRecoveryGeneration,
    deadline: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingAttach {
    operation: DownlinkAttachOperation,
    sink: DownlinkSinkGeneration,
}

/// Single-owner server state for one logical reliable-downlink session.
///
/// HTTP adapters execute returned plans but cannot mutate the session with a
/// late completion: every attach, sink, and recovery callback is generation
/// checked. Data admission is deliberately paused while an attach plan is in
/// flight so the replay snapshot cannot develop a gap.
pub struct DownlinkServer {
    replay_limit: usize,
    recovery_timeout: Duration,
    replay_bytes: usize,
    ack_offset: u64,
    next_offset: u64,
    chunks: VecDeque<ReplayChunk>,
    active_sink: Option<DownlinkSinkGeneration>,
    pending_attach: Option<PendingAttach>,
    recovery: Option<RecoveryWindow>,
    next_sink_generation: u64,
    next_attach_operation: u64,
    next_recovery_generation: u64,
    fencing: DownlinkFencingState,
    closed: bool,
    expired: bool,
}

impl DownlinkServer {
    /// Creates a session with an explicit replay-byte budget.
    ///
    /// # Errors
    ///
    /// A zero replay budget is rejected.
    pub fn new(replay_limit: usize) -> Result<Self, DownlinkServerError> {
        if replay_limit == 0 {
            return Err(DownlinkServerError::ZeroReplayLimit);
        }
        Ok(Self::with_replay_limit(replay_limit))
    }

    fn with_replay_limit(replay_limit: usize) -> Self {
        Self {
            replay_limit,
            recovery_timeout: RELIABLE_DOWNLINK_RECOVERY_TIMEOUT,
            replay_bytes: 0,
            ack_offset: 0,
            next_offset: 0,
            chunks: VecDeque::new(),
            active_sink: None,
            pending_attach: None,
            recovery: None,
            next_sink_generation: 0,
            next_attach_operation: 0,
            next_recovery_generation: 0,
            fencing: DownlinkFencingState::default(),
            closed: false,
            expired: false,
        }
    }

    /// Creates the Xray-compatible 16 MiB replay window.
    #[must_use]
    pub fn v9d() -> Self {
        Self::with_replay_limit(RELIABLE_DOWNLINK_REPLAY_BYTES)
    }

    /// Test fixture hook for exercising the real recovery timer with a short
    /// interval. Production construction retains the fixed 30-second policy.
    #[doc(hidden)]
    #[must_use]
    pub fn with_recovery_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.recovery_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn recovery_timeout(&self) -> Duration {
        self.recovery_timeout
    }

    /// Atomically retains application bytes and returns frames for the active
    /// sink, if one exists.
    ///
    /// # Errors
    ///
    /// Rejects writes to a closed/expired session, writes during a two-phase
    /// attach, replay-window exhaustion, offset overflow, or allocation
    /// reservation failure. No bytes are retained on error.
    pub fn push_data(&mut self, input: &[u8]) -> Result<DownlinkServerWrite, DownlinkServerError> {
        self.ensure_open()?;
        if self.pending_attach.is_some() {
            return Err(DownlinkServerError::AttachInProgress);
        }
        if input.is_empty() {
            return Ok(DownlinkServerWrite {
                sink: self.active_sink,
                frames: Vec::new(),
            });
        }
        let new_replay_bytes = self
            .replay_bytes
            .checked_add(input.len())
            .ok_or(DownlinkServerError::ReplayWindowFull)?;
        if new_replay_bytes > self.replay_limit {
            return Err(DownlinkServerError::ReplayWindowFull);
        }
        let input_len =
            u64::try_from(input.len()).map_err(|_| DownlinkServerError::OffsetOverflow)?;
        self.next_offset
            .checked_add(input_len)
            .ok_or(DownlinkServerError::OffsetOverflow)?;

        let frame_count = input.len().div_ceil(RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD);
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(frame_count)
            .map_err(|_| DownlinkServerError::AllocationFailed)?;
        let mut offset = self.next_offset;
        for piece in input.chunks(RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD) {
            let bytes: Arc<[u8]> = Arc::from(piece);
            let length = bytes.len();
            prepared.push(ReplayChunk {
                offset,
                bytes,
                range: 0..length,
            });
            offset = offset
                .checked_add(
                    u64::try_from(length).map_err(|_| DownlinkServerError::OffsetOverflow)?,
                )
                .ok_or(DownlinkServerError::OffsetOverflow)?;
        }

        let mut frames = Vec::new();
        frames
            .try_reserve_exact(prepared.len())
            .map_err(|_| DownlinkServerError::AllocationFailed)?;
        frames.extend(prepared.iter().map(ReplayChunk::as_slice));
        self.chunks.extend(prepared);
        self.replay_bytes = new_replay_bytes;
        self.next_offset = offset;
        Ok(DownlinkServerWrite {
            sink: self.active_sink,
            frames,
        })
    }

    /// Starts a two-phase sink attach and snapshots replay from `resume_offset`.
    ///
    /// The adapter writes preface, Hello, and the returned replay before it
    /// calls [`Self::complete_attach`]. Application writes remain backpressured
    /// until that completion.
    ///
    /// # Errors
    ///
    /// Rejects closed/expired state, concurrent attach, expired recovery,
    /// offsets outside retained replay, identifier overflow, and allocation
    /// failure.
    pub fn begin_attach(
        &mut self,
        resume_offset: u64,
        now: Duration,
    ) -> Result<ReliableDownlinkAttachPlan, DownlinkServerError> {
        self.prepare_attach(resume_offset, DownlinkAttachFencing::Legacy, false, now)
    }

    /// Validates and prepares a resume ACK and sink attach as one transaction.
    ///
    /// Like legacy Xray `prepareAttachLocked`, preparation records an offer
    /// or consumes a valid attempt and applies its ACK before candidate I/O.
    /// A later failed candidate preserves those changes and the previous sink;
    /// only successful completion publishes the candidate sink. Validation
    /// errors cannot trim replay, consume an attempt, or replace a sink.
    ///
    /// # Errors
    ///
    /// Rejects invalid offsets or fencing, concurrent attach, closed/expired
    /// state, identifier overflow, and allocation failure before preparation.
    pub fn begin_attach_with_ack(
        &mut self,
        resume_offset: u64,
        fencing: DownlinkAttachFencing,
        now: Duration,
    ) -> Result<ReliableDownlinkAttachPlan, DownlinkServerError> {
        self.prepare_attach(resume_offset, fencing, true, now)
    }

    fn prepare_attach(
        &mut self,
        resume_offset: u64,
        fencing: DownlinkAttachFencing,
        apply_ack: bool,
        now: Duration,
    ) -> Result<ReliableDownlinkAttachPlan, DownlinkServerError> {
        self.ensure_open()?;
        if self.pending_attach.is_some() {
            return Err(DownlinkServerError::AttachInProgress);
        }
        let first = self.first_replay_offset();
        if resume_offset < first || resume_offset > self.next_offset {
            return Err(DownlinkServerError::ResumeOutOfRange {
                requested: resume_offset,
                first,
                next: self.next_offset,
            });
        }
        self.validate_fencing(fencing)?;
        if self.recovery_is_expired(now) {
            // Admission itself cannot discard replay. The lifecycle owner
            // performs terminal cleanup, or explicitly expires this window.
            return Err(DownlinkServerError::RecoveryExpired);
        }
        let operation = DownlinkAttachOperation(
            self.next_attach_operation
                .checked_add(1)
                .ok_or(DownlinkServerError::IdentifierExhausted)?,
        );
        let sink = DownlinkSinkGeneration(
            self.next_sink_generation
                .checked_add(1)
                .ok_or(DownlinkServerError::IdentifierExhausted)?,
        );
        let replay = self.snapshot_from(resume_offset)?;

        // All admission checks and fallible snapshot allocation precede the
        // prepare boundary. ACK-only operations may subsequently trim the
        // live queue, while the plan retains stable replay slice references.
        if apply_ack {
            self.acknowledge_applied(resume_offset)?;
        }
        match fencing {
            DownlinkAttachFencing::Legacy => {}
            DownlinkAttachFencing::Offer => self.fencing.offered = true,
            DownlinkAttachFencing::Attempt(attempt) => {
                self.fencing.required = true;
                self.fencing.last_attempt = attempt;
            }
        }
        self.next_attach_operation = operation.0;
        self.next_sink_generation = sink.0;
        self.pending_attach = Some(PendingAttach { operation, sink });
        Ok(ReliableDownlinkAttachPlan {
            operation,
            sink,
            hello_offset: self.next_offset,
            replay,
        })
    }

    /// Commits or rolls back a matching two-phase attach.
    ///
    /// # Errors
    ///
    /// A stale/unknown operation, a closed session, time overflow while
    /// starting recovery, or an attach completion after recovery expiry is
    /// rejected.
    pub fn complete_attach(
        &mut self,
        operation: DownlinkAttachOperation,
        outcome: AttachOutcome,
        now: Duration,
    ) -> Result<AttachCompletion, DownlinkServerError> {
        self.ensure_open()?;
        let pending = self
            .pending_attach
            .filter(|pending| pending.operation == operation)
            .ok_or(DownlinkServerError::StaleAttachOperation)?;
        self.pending_attach = None;
        match outcome {
            AttachOutcome::Ready => {
                if self.recovery_is_expired(now) {
                    self.expire_session();
                    return Err(DownlinkServerError::RecoveryExpired);
                }
                let replaced = self.active_sink.replace(pending.sink);
                self.recovery = None;
                Ok(AttachCompletion::Committed {
                    sink: pending.sink,
                    replaced,
                })
            }
            AttachOutcome::Failed => {
                let recovery = if self.active_sink.is_none() {
                    Some(self.ensure_recovery(now)?.generation)
                } else {
                    self.recovery.map(|window| window.generation)
                };
                if self.recovery_is_expired(now) {
                    self.expire_session();
                    return Err(DownlinkServerError::RecoveryExpired);
                }
                Ok(AttachCompletion::PreservedPrevious {
                    sink: self.active_sink,
                    recovery,
                })
            }
        }
    }

    /// Applies an application-delivery ACK and trims retained replay.
    ///
    /// # Errors
    ///
    /// Rejects closed/expired state, ACKs beyond produced data, and impossible
    /// offset/accounting invariants.
    pub fn acknowledge(&mut self, offset: u64) -> Result<(), DownlinkServerError> {
        self.acknowledge_applied(offset).map(|_| ())
    }

    /// Applies an ACK and returns the true monotonic applied floor.
    ///
    /// A stale cumulative ACK is harmless but returns the newer floor already
    /// held by the server. Callers use that value for legacy Xray authoritative
    /// `Ack-Applied` response instead of echoing untrusted request input.
    ///
    /// # Errors
    ///
    /// Rejects closed/expired state, future ACKs, and accounting failures.
    pub fn acknowledge_applied(&mut self, offset: u64) -> Result<u64, DownlinkServerError> {
        self.ensure_open()?;
        if offset < self.ack_offset {
            return Ok(self.ack_offset);
        }
        if offset > self.next_offset {
            return Err(DownlinkServerError::AckBeyondProduced {
                acknowledged: offset,
                produced: self.next_offset,
            });
        }
        self.ack_offset = offset;
        self.trim_acknowledged()?;
        Ok(self.ack_offset)
    }

    /// Detaches a matching sink and starts (or observes) its non-refreshing
    /// recovery window.
    ///
    /// # Errors
    ///
    /// Rejects closed/expired state or monotonic-time overflow.
    pub fn sink_lost(
        &mut self,
        sink: DownlinkSinkGeneration,
        now: Duration,
    ) -> Result<RecoveryObservation, DownlinkServerError> {
        self.ensure_open()?;
        if self.active_sink != Some(sink) {
            return Ok(RecoveryObservation::StaleSink);
        }
        self.active_sink = None;
        let existing = self.recovery;
        let window = self.ensure_recovery(now)?;
        Ok(if existing.is_some() {
            RecoveryObservation::AlreadyPending {
                generation: window.generation,
                deadline: window.deadline,
            }
        } else {
            RecoveryObservation::Started {
                generation: window.generation,
                deadline: window.deadline,
            }
        })
    }

    /// Applies a timer callback for one recovery generation.
    ///
    /// # Errors
    ///
    /// Rejects already closed/expired state.
    pub fn expire_recovery(
        &mut self,
        generation: DownlinkRecoveryGeneration,
        now: Duration,
    ) -> Result<RecoveryExpiry, DownlinkServerError> {
        self.ensure_open()?;
        let Some(window) = self.recovery else {
            return Ok(RecoveryExpiry::Stale);
        };
        if window.generation != generation || self.active_sink.is_some() {
            return Ok(RecoveryExpiry::Stale);
        }
        if now < window.deadline {
            return Ok(RecoveryExpiry::Early {
                deadline: window.deadline,
            });
        }
        if self.pending_attach.is_some() {
            return Ok(RecoveryExpiry::DeferredByAttach);
        }
        self.expire_session();
        Ok(RecoveryExpiry::Expired)
    }

    /// Closes the logical stream and returns the active sink/close offset the
    /// adapter should notify.
    ///
    /// Repeated closes are idempotent and return no active sink.
    #[must_use]
    pub fn close(&mut self) -> DownlinkServerClose {
        if self.closed || self.expired {
            return DownlinkServerClose {
                sink: None,
                offset: self.next_offset,
            };
        }
        self.closed = true;
        self.pending_attach = None;
        self.recovery = None;
        self.chunks.clear();
        self.replay_bytes = 0;
        DownlinkServerClose {
            sink: self.active_sink.take(),
            offset: self.next_offset,
        }
    }

    #[must_use]
    pub const fn next_offset(&self) -> u64 {
        self.next_offset
    }

    #[must_use]
    pub const fn acknowledged_offset(&self) -> u64 {
        self.ack_offset
    }

    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.replay_bytes
    }

    #[must_use]
    pub const fn active_sink(&self) -> Option<DownlinkSinkGeneration> {
        self.active_sink
    }

    #[must_use]
    pub const fn fencing_state(&self) -> DownlinkFencingState {
        self.fencing
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    #[must_use]
    pub const fn is_expired(&self) -> bool {
        self.expired
    }

    fn ensure_open(&self) -> Result<(), DownlinkServerError> {
        if self.expired {
            return Err(DownlinkServerError::RecoveryExpired);
        }
        if self.closed {
            return Err(DownlinkServerError::Closed);
        }
        Ok(())
    }

    fn validate_fencing(&self, fencing: DownlinkAttachFencing) -> Result<(), DownlinkServerError> {
        let DownlinkAttachFencing::Attempt(attempt) = fencing else {
            return if self.fencing.required {
                Err(DownlinkServerError::FencingRequired)
            } else {
                Ok(())
            };
        };
        if attempt == 0 {
            return Err(DownlinkServerError::ZeroAttempt);
        }
        if !self.fencing.offered && !self.fencing.required {
            return Err(DownlinkServerError::FencingNotOffered);
        }
        if attempt <= self.fencing.last_attempt {
            return Err(DownlinkServerError::StaleAttempt {
                attempted: attempt,
                last_attempt: self.fencing.last_attempt,
            });
        }
        Ok(())
    }

    fn ensure_recovery(&mut self, now: Duration) -> Result<RecoveryWindow, DownlinkServerError> {
        if let Some(window) = self.recovery {
            return Ok(window);
        }
        let deadline = now
            .checked_add(self.recovery_timeout)
            .ok_or(DownlinkServerError::TimeOverflow)?;
        let generation =
            DownlinkRecoveryGeneration(Self::next_id(&mut self.next_recovery_generation)?);
        let window = RecoveryWindow {
            generation,
            deadline,
        };
        self.recovery = Some(window);
        Ok(window)
    }

    fn recovery_is_expired(&self, now: Duration) -> bool {
        self.recovery.is_some_and(|window| now >= window.deadline)
    }

    fn expire_session(&mut self) {
        self.expired = true;
        self.pending_attach = None;
        self.active_sink = None;
        self.recovery = None;
        self.chunks.clear();
        self.replay_bytes = 0;
    }

    fn first_replay_offset(&self) -> u64 {
        self.chunks
            .front()
            .map_or(self.next_offset, |chunk| chunk.offset)
    }

    fn snapshot_from(&self, offset: u64) -> Result<Vec<DownlinkReplaySlice>, DownlinkServerError> {
        let mut replay = Vec::new();
        replay
            .try_reserve_exact(self.chunks.len())
            .map_err(|_| DownlinkServerError::AllocationFailed)?;
        for chunk in &self.chunks {
            if chunk.end_offset()? <= offset {
                continue;
            }
            replay.push(chunk.slice_from(offset)?);
        }
        Ok(replay)
    }

    fn trim_acknowledged(&mut self) -> Result<(), DownlinkServerError> {
        while let Some(front) = self.chunks.front() {
            if front.end_offset()? > self.ack_offset {
                break;
            }
            let removed = self
                .chunks
                .pop_front()
                .ok_or(DownlinkServerError::InvariantViolation)?;
            self.replay_bytes = self
                .replay_bytes
                .checked_sub(removed.range.len())
                .ok_or(DownlinkServerError::InvariantViolation)?;
        }
        if let Some(front) = self.chunks.front_mut()
            && self.ack_offset > front.offset
        {
            let trim = usize::try_from(self.ack_offset - front.offset)
                .map_err(|_| DownlinkServerError::OffsetOverflow)?;
            if trim > front.range.len() {
                return Err(DownlinkServerError::InvariantViolation);
            }
            front.offset = self.ack_offset;
            front.range.start = front
                .range
                .start
                .checked_add(trim)
                .ok_or(DownlinkServerError::OffsetOverflow)?;
            self.replay_bytes = self
                .replay_bytes
                .checked_sub(trim)
                .ok_or(DownlinkServerError::InvariantViolation)?;
        }
        Ok(())
    }

    fn next_id(counter: &mut u64) -> Result<u64, DownlinkServerError> {
        *counter = counter
            .checked_add(1)
            .ok_or(DownlinkServerError::IdentifierExhausted)?;
        Ok(*counter)
    }
}

impl Default for DownlinkServer {
    fn default() -> Self {
        Self::v9d()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownlinkServerError {
    ZeroReplayLimit,
    Closed,
    RecoveryExpired,
    AttachInProgress,
    FencingRequired,
    FencingNotOffered,
    ZeroAttempt,
    StaleAttempt {
        attempted: u64,
        last_attempt: u64,
    },
    ReplayWindowFull,
    ResumeOutOfRange {
        requested: u64,
        first: u64,
        next: u64,
    },
    AckBeyondProduced {
        acknowledged: u64,
        produced: u64,
    },
    StaleAttachOperation,
    OffsetOverflow,
    TimeOverflow,
    IdentifierExhausted,
    AllocationFailed,
    InvariantViolation,
}

impl fmt::Display for DownlinkServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroReplayLimit => formatter.write_str("downlink replay limit must be non-zero"),
            Self::Closed => formatter.write_str("reliable-downlink session is closed"),
            Self::RecoveryExpired => formatter.write_str("reliable-downlink recovery expired"),
            Self::AttachInProgress => formatter.write_str("downlink attach is already in progress"),
            Self::FencingRequired => formatter.write_str("reliable downlink fencing required"),
            Self::FencingNotOffered => formatter.write_str("reliable downlink fencing not offered"),
            Self::ZeroAttempt => formatter.write_str("reliable downlink attempt is zero"),
            Self::StaleAttempt {
                attempted,
                last_attempt,
            } => write!(
                formatter,
                "reliable downlink stale attempt: {attempted} <= {last_attempt}"
            ),
            Self::ReplayWindowFull => formatter.write_str("downlink replay window is full"),
            Self::ResumeOutOfRange {
                requested,
                first,
                next,
            } => write!(
                formatter,
                "downlink resume {requested} is outside retained range [{first}, {next}]"
            ),
            Self::AckBeyondProduced {
                acknowledged,
                produced,
            } => write!(
                formatter,
                "downlink ACK {acknowledged} exceeds produced offset {produced}"
            ),
            Self::StaleAttachOperation => formatter.write_str("stale downlink attach completion"),
            Self::OffsetOverflow => formatter.write_str("downlink byte offset overflow"),
            Self::TimeOverflow => formatter.write_str("downlink recovery deadline overflow"),
            Self::IdentifierExhausted => formatter.write_str("downlink generation exhausted"),
            Self::AllocationFailed => formatter.write_str("downlink state allocation failed"),
            Self::InvariantViolation => formatter.write_str("downlink state invariant violated"),
        }
    }
}

impl std::error::Error for DownlinkServerError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn attach(server: &mut DownlinkServer, offset: u64, now: Duration) -> DownlinkSinkGeneration {
        let plan = server.begin_attach(offset, now).unwrap();
        let completion = server
            .complete_attach(plan.operation(), AttachOutcome::Ready, now)
            .unwrap();
        match completion {
            AttachCompletion::Committed { sink, .. } => sink,
            AttachCompletion::PreservedPrevious { .. } => panic!("attach was not committed"),
        }
    }

    #[test]
    fn replay_is_split_bounded_and_trimmed_without_copying_payloads() {
        let mut server = DownlinkServer::new(RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD + 8).unwrap();
        let payload = vec![0x5a; RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD + 8];
        let write = server.push_data(&payload).unwrap();
        assert_eq!(write.frames().len(), 2);
        assert_eq!(write.frames()[0].offset(), 0);
        assert_eq!(write.frames()[1].offset(), 1 << 20);
        assert_eq!(server.retained_bytes(), payload.len());

        server.acknowledge(3).unwrap();
        assert_eq!(server.retained_bytes(), payload.len() - 3);
        let plan = server.begin_attach(3, Duration::ZERO).unwrap();
        assert_eq!(plan.replay()[0].offset(), 3);
        assert_eq!(plan.replay()[0].payload(), &payload[3..1 << 20]);
        assert_eq!(plan.replay()[1].payload(), &payload[1 << 20..]);
    }

    #[test]
    fn applied_ack_returns_the_true_floor_and_rejects_the_future() {
        let mut server = DownlinkServer::v9d();
        server.push_data(b"abcdef").unwrap();

        assert_eq!(server.acknowledge_applied(4).unwrap(), 4);
        assert_eq!(server.acknowledge_applied(2).unwrap(), 4);
        assert_eq!(server.acknowledged_offset(), 4);
        assert_eq!(server.retained_bytes(), 2);
        assert_eq!(
            server.acknowledge_applied(7).unwrap_err(),
            DownlinkServerError::AckBeyondProduced {
                acknowledged: 7,
                produced: 6,
            }
        );
        assert_eq!(server.acknowledged_offset(), 4);
    }

    #[test]
    fn two_phase_attach_preserves_old_sink_on_failure_and_replaces_on_success() {
        let mut server = DownlinkServer::v9d();
        let first = attach(&mut server, 0, Duration::ZERO);
        let failed = server.begin_attach(0, Duration::from_secs(1)).unwrap();
        assert_eq!(
            server.push_data(b"blocked").unwrap_err(),
            DownlinkServerError::AttachInProgress
        );
        assert_eq!(
            server
                .complete_attach(
                    failed.operation(),
                    AttachOutcome::Failed,
                    Duration::from_secs(1)
                )
                .unwrap(),
            AttachCompletion::PreservedPrevious {
                sink: Some(first),
                recovery: None,
            }
        );

        let replacement = server.begin_attach(0, Duration::from_secs(2)).unwrap();
        let replacement_sink = replacement.sink();
        assert_eq!(
            server
                .complete_attach(
                    replacement.operation(),
                    AttachOutcome::Ready,
                    Duration::from_secs(2)
                )
                .unwrap(),
            AttachCompletion::Committed {
                sink: replacement_sink,
                replaced: Some(first),
            }
        );
        assert_eq!(
            server.sink_lost(first, Duration::from_secs(3)).unwrap(),
            RecoveryObservation::StaleSink
        );
        assert_eq!(server.active_sink(), Some(replacement_sink));
    }

    #[test]
    fn recovery_generation_blocks_stale_timeout_and_never_refreshes() {
        let mut server = DownlinkServer::v9d();
        let first = attach(&mut server, 0, Duration::ZERO);
        let started = server.sink_lost(first, Duration::from_secs(5)).unwrap();
        let (generation, deadline) = match started {
            RecoveryObservation::Started {
                generation,
                deadline,
            } => (generation, deadline),
            other => panic!("unexpected recovery observation: {other:?}"),
        };
        assert_eq!(deadline, Duration::from_secs(35));
        assert_eq!(
            server
                .expire_recovery(generation, Duration::from_secs(34))
                .unwrap(),
            RecoveryExpiry::Early { deadline }
        );

        let plan = server.begin_attach(0, Duration::from_secs(10)).unwrap();
        assert_eq!(
            server
                .expire_recovery(generation, Duration::from_secs(35))
                .unwrap(),
            RecoveryExpiry::DeferredByAttach
        );
        assert_eq!(
            server
                .complete_attach(
                    plan.operation(),
                    AttachOutcome::Failed,
                    Duration::from_secs(35)
                )
                .unwrap_err(),
            DownlinkServerError::RecoveryExpired
        );
        assert!(server.is_expired());
    }

    #[test]
    fn successful_reconnect_invalidates_old_recovery_timer() {
        let mut server = DownlinkServer::v9d();
        let first = attach(&mut server, 0, Duration::ZERO);
        let generation = match server.sink_lost(first, Duration::from_secs(1)).unwrap() {
            RecoveryObservation::Started { generation, .. } => generation,
            other => panic!("unexpected recovery observation: {other:?}"),
        };
        let second = attach(&mut server, 0, Duration::from_secs(2));
        assert_eq!(server.active_sink(), Some(second));
        assert_eq!(
            server
                .expire_recovery(generation, Duration::from_secs(40))
                .unwrap(),
            RecoveryExpiry::Stale
        );
    }

    #[test]
    fn replay_full_and_bad_offsets_are_fail_closed_without_partial_state() {
        let mut server = DownlinkServer::new(4).unwrap();
        server.push_data(b"1234").unwrap();
        assert_eq!(
            server.push_data(b"5").unwrap_err(),
            DownlinkServerError::ReplayWindowFull
        );
        assert_eq!(server.next_offset(), 4);
        assert_eq!(server.retained_bytes(), 4);
        assert!(matches!(
            server.begin_attach(5, Duration::ZERO),
            Err(DownlinkServerError::ResumeOutOfRange { .. })
        ));
        assert_eq!(
            server.acknowledge(5).unwrap_err(),
            DownlinkServerError::AckBeyondProduced {
                acknowledged: 5,
                produced: 4,
            }
        );
    }

    #[test]
    fn close_is_idempotent_and_returns_only_the_current_sink() {
        let mut server = DownlinkServer::v9d();
        let sink = attach(&mut server, 0, Duration::ZERO);
        server.push_data(b"abc").unwrap();
        let close = server.close();
        assert_eq!(close.sink(), Some(sink));
        assert_eq!(close.offset(), 3);
        assert_eq!(server.retained_bytes(), 0);
        assert_eq!(server.close().sink(), None);
        assert_eq!(
            server.push_data(b"x").unwrap_err(),
            DownlinkServerError::Closed
        );
    }
}
