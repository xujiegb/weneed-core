// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::time::Duration;

use super::{DownlinkFrame, DownlinkFrameType, RELIABLE_DOWNLINK_RECOVERY_TIMEOUT};

pub const RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
pub const RELIABLE_DOWNLINK_RECONNECT_DELAY: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkCapability {
    ExactV1,
    MissingOrInvalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkBodyGeneration(u64);

impl DownlinkBodyGeneration {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectOperation(u64);

impl ReconnectOperation {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkBodyMode {
    LegacyRaw,
    ReliableFramed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkBodyStart {
    generation: DownlinkBodyGeneration,
    mode: DownlinkBodyMode,
    resume_offset: u64,
}

impl DownlinkBodyStart {
    #[must_use]
    pub const fn generation(self) -> DownlinkBodyGeneration {
        self.generation
    }

    #[must_use]
    pub const fn mode(self) -> DownlinkBodyMode {
        self.mode
    }

    #[must_use]
    pub const fn resume_offset(self) -> u64 {
        self.resume_offset
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectPlan {
    operation: ReconnectOperation,
    resume_offset: u64,
    after: Duration,
    attempt_timeout: Duration,
    recovery_deadline: Duration,
}

impl ReconnectPlan {
    #[must_use]
    pub const fn operation(self) -> ReconnectOperation {
        self.operation
    }

    #[must_use]
    pub const fn resume_offset(self) -> u64 {
        self.resume_offset
    }

    #[must_use]
    pub const fn after(self) -> Duration {
        self.after
    }

    #[must_use]
    pub const fn attempt_timeout(self) -> Duration {
        self.attempt_timeout
    }

    #[must_use]
    pub const fn recovery_deadline(self) -> Duration {
        self.recovery_deadline
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkInterrupt {
    StaleBody,
    DeferredUntilDelivered,
    Reconnect(ReconnectPlan),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkReadDisposition {
    Pending,
    Reconnect(ReconnectPlan),
    Eof,
}

/// A non-consuming view of the next framed application read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkReadStatus {
    Pending,
    Ready,
    Eof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkClientRead {
    copied: usize,
    ack_offset: Option<u64>,
    disposition: DownlinkReadDisposition,
}

impl DownlinkClientRead {
    #[must_use]
    pub const fn copied(self) -> usize {
        self.copied
    }

    #[must_use]
    pub const fn ack_offset(self) -> Option<u64> {
        self.ack_offset
    }

    #[must_use]
    pub const fn disposition(self) -> DownlinkReadDisposition {
        self.disposition
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkFrameObservation {
    Accepted,
    Ignored,
    CleanEof,
    StaleBody,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkBodyFailure {
    Interrupted,
    Protocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconnectFailure {
    Transient,
    Fatal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownlinkClientClose {
    body: Option<DownlinkBodyGeneration>,
    notify_server: bool,
    offset: u64,
}

impl DownlinkClientClose {
    #[must_use]
    pub const fn body(self) -> Option<DownlinkBodyGeneration> {
        self.body
    }

    #[must_use]
    pub const fn notify_server(self) -> bool {
        self.notify_server
    }

    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryWindow {
    deadline: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActiveBody {
    generation: DownlinkBodyGeneration,
    hello_seen: bool,
    recovery: Option<RecoveryWindow>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Recovering {
    window: RecoveryWindow,
    operation: Option<ReconnectOperation>,
    waiting_for_delivery: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientPhase {
    AwaitInitial,
    Legacy { generation: DownlinkBodyGeneration },
    Active(ActiveBody),
    Recovering(Recovering),
    Closed,
    Failed,
}

struct PendingData {
    bytes: Vec<u8>,
    offset: usize,
}

/// Single-owner reliable-downlink client state.
///
/// The HTTP adapter owns response bodies, decoders, timers, and cancellation.
/// It feeds exact capability observations, decoded frames, and matching
/// generation completions into this state machine. ACK offsets advance only
/// when [`Self::read`] copies bytes to the application.
pub struct DownlinkClient {
    phase: ClientPhase,
    delivered_offset: u64,
    pending: Option<PendingData>,
    next_body_generation: u64,
    next_reconnect_operation: u64,
}

impl DownlinkClient {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: ClientPhase::AwaitInitial,
            delivered_offset: 0,
            pending: None,
            next_body_generation: 0,
            next_reconnect_operation: 0,
        }
    }

    /// Classifies the initial response body.
    ///
    /// Missing/non-exact capability is the one allowed downgrade point and
    /// selects legacy raw mode. Exact capability permanently selects framed
    /// mode for this logical stream.
    ///
    /// # Errors
    ///
    /// Rejects repeated initialization and generation exhaustion.
    pub fn start_initial(
        &mut self,
        capability: DownlinkCapability,
    ) -> Result<DownlinkBodyStart, DownlinkClientError> {
        if self.phase != ClientPhase::AwaitInitial {
            return Err(DownlinkClientError::AlreadyInitialized);
        }
        let generation = self.next_body()?;
        let (mode, phase) = match capability {
            DownlinkCapability::ExactV1 => (
                DownlinkBodyMode::ReliableFramed,
                ClientPhase::Active(ActiveBody {
                    generation,
                    hello_seen: false,
                    recovery: None,
                }),
            ),
            DownlinkCapability::MissingOrInvalid => (
                DownlinkBodyMode::LegacyRaw,
                ClientPhase::Legacy { generation },
            ),
        };
        self.phase = phase;
        Ok(DownlinkBodyStart {
            generation,
            mode,
            resume_offset: 0,
        })
    }

    /// Applies one decoded frame from a matching response generation.
    ///
    /// # Errors
    ///
    /// Rejects frames outside reliable mode, frames before/after invalid
    /// lifecycle states, missing/duplicate Hello, offset mismatch, overlapping
    /// application payload, Reset, and offset overflow. Protocol failures make
    /// the logical stream permanently failed.
    pub fn observe_frame(
        &mut self,
        generation: DownlinkBodyGeneration,
        frame: DownlinkFrame,
    ) -> Result<DownlinkFrameObservation, DownlinkClientError> {
        let ClientPhase::Active(mut active) = self.phase else {
            return match self.phase {
                ClientPhase::Legacy { .. } => Err(DownlinkClientError::LegacyMode),
                ClientPhase::Closed => Err(DownlinkClientError::Closed),
                ClientPhase::Failed => Err(DownlinkClientError::Failed),
                _ => Err(DownlinkClientError::NoActiveBody),
            };
        };
        if active.generation != generation {
            return Ok(DownlinkFrameObservation::StaleBody);
        }

        let (kind, value, payload) = frame.into_parts();
        if !active.hello_seen && kind != DownlinkFrameType::Hello {
            return self.protocol_failure(DownlinkClientError::HelloRequired);
        }
        if self.pending.is_some() {
            return self.protocol_failure(DownlinkClientError::FrameBeforePendingDelivery);
        }
        let observation = match kind {
            DownlinkFrameType::Hello => {
                if active.hello_seen {
                    return self.protocol_failure(DownlinkClientError::DuplicateHello);
                }
                if value < self.delivered_offset {
                    return self.protocol_failure(DownlinkClientError::HelloBehindResume {
                        hello: value,
                        resume: self.delivered_offset,
                    });
                }
                active.hello_seen = true;
                active.recovery = None;
                DownlinkFrameObservation::Accepted
            }
            DownlinkFrameType::Data => {
                if value != self.delivered_offset {
                    return self.protocol_failure(DownlinkClientError::OffsetMismatch {
                        received: value,
                        expected: self.delivered_offset,
                    });
                }
                if payload.is_empty() {
                    DownlinkFrameObservation::Ignored
                } else {
                    self.pending = Some(PendingData {
                        bytes: payload,
                        offset: 0,
                    });
                    DownlinkFrameObservation::Accepted
                }
            }
            DownlinkFrameType::Ping | DownlinkFrameType::Pong | DownlinkFrameType::Pad => {
                DownlinkFrameObservation::Ignored
            }
            DownlinkFrameType::Close => {
                if value != self.delivered_offset {
                    return self.protocol_failure(DownlinkClientError::CloseOffsetMismatch {
                        received: value,
                        expected: self.delivered_offset,
                    });
                }
                self.phase = ClientPhase::Closed;
                return Ok(DownlinkFrameObservation::CleanEof);
            }
            DownlinkFrameType::Reset => {
                return self.protocol_failure(DownlinkClientError::PeerReset(value));
            }
        };
        self.phase = ClientPhase::Active(active);
        Ok(observation)
    }

    /// Reports physical-body completion.
    ///
    /// An interrupted framed body starts or continues one non-refreshing
    /// recovery window. A decoder/protocol failure is terminal.
    ///
    /// # Errors
    ///
    /// Rejects calls outside active framed mode, time/identifier overflow, and
    /// protocol failure. A stale generation is reported without mutation.
    pub fn body_failed(
        &mut self,
        generation: DownlinkBodyGeneration,
        failure: DownlinkBodyFailure,
        now: Duration,
    ) -> Result<DownlinkInterrupt, DownlinkClientError> {
        let ClientPhase::Active(active) = self.phase else {
            return match self.phase {
                ClientPhase::Legacy { .. } => Err(DownlinkClientError::LegacyMode),
                ClientPhase::Closed => Err(DownlinkClientError::Closed),
                ClientPhase::Failed => Err(DownlinkClientError::Failed),
                _ => Err(DownlinkClientError::NoActiveBody),
            };
        };
        if active.generation != generation {
            return Ok(DownlinkInterrupt::StaleBody);
        }
        if failure == DownlinkBodyFailure::Protocol {
            return self.protocol_failure(DownlinkClientError::MalformedBody);
        }

        let window = match active.recovery {
            Some(window) => window,
            None => RecoveryWindow {
                deadline: now
                    .checked_add(RELIABLE_DOWNLINK_RECOVERY_TIMEOUT)
                    .ok_or(DownlinkClientError::TimeOverflow)?,
            },
        };
        if now >= window.deadline {
            return self.protocol_failure(DownlinkClientError::RecoveryExpired);
        }
        let waiting_for_delivery = self.pending.is_some();
        self.phase = ClientPhase::Recovering(Recovering {
            window,
            operation: None,
            waiting_for_delivery,
        });
        if waiting_for_delivery {
            Ok(DownlinkInterrupt::DeferredUntilDelivered)
        } else {
            self.make_reconnect_plan(now, Duration::ZERO)
                .map(DownlinkInterrupt::Reconnect)
        }
    }

    /// Inspect read readiness without consuming data, advancing delivery or
    /// creating a reconnect operation. Recovery timing is still validated by
    /// the original read when it actually copies the final pending bytes.
    ///
    /// # Errors
    ///
    /// Returns the same lifecycle errors as a nonempty framed read.
    pub fn read_status(&self) -> Result<DownlinkReadStatus, DownlinkClientError> {
        match self.phase {
            ClientPhase::AwaitInitial => return Err(DownlinkClientError::NotInitialized),
            ClientPhase::Legacy { .. } => return Err(DownlinkClientError::LegacyMode),
            ClientPhase::Closed => return Ok(DownlinkReadStatus::Eof),
            ClientPhase::Failed => return Err(DownlinkClientError::Failed),
            ClientPhase::Recovering(Recovering {
                operation: Some(_), ..
            }) if self.pending.is_none() => {
                return Err(DownlinkClientError::ReconnectAlreadyPending);
            }
            _ => {}
        }
        Ok(if self.pending.is_some() {
            DownlinkReadStatus::Ready
        } else {
            DownlinkReadStatus::Pending
        })
    }

    /// Copies pending framed payload to the application and emits its exact ACK
    /// offset. Network receipt alone never advances this offset.
    ///
    /// # Errors
    ///
    /// Rejects empty output, legacy/uninitialized/failed state, offset
    /// overflow, or an attempt to read while a reconnect operation is already
    /// outstanding.
    pub fn read(
        &mut self,
        output: &mut [u8],
        now: Duration,
    ) -> Result<DownlinkClientRead, DownlinkClientError> {
        if output.is_empty() {
            return Err(DownlinkClientError::EmptyReadBuffer);
        }
        match self.read_status()? {
            DownlinkReadStatus::Eof => {
                return Ok(DownlinkClientRead {
                    copied: 0,
                    ack_offset: None,
                    disposition: DownlinkReadDisposition::Eof,
                });
            }
            DownlinkReadStatus::Pending | DownlinkReadStatus::Ready => {}
        }

        let Some(pending) = self.pending.as_ref() else {
            return Ok(DownlinkClientRead {
                copied: 0,
                ack_offset: None,
                disposition: DownlinkReadDisposition::Pending,
            });
        };
        let remaining = pending
            .bytes
            .get(pending.offset..)
            .ok_or(DownlinkClientError::Failed)?;
        let copied = remaining.len().min(output.len());
        let delivered_offset = self
            .delivered_offset
            .checked_add(u64::try_from(copied).map_err(|_| DownlinkClientError::OffsetOverflow)?)
            .ok_or(DownlinkClientError::OffsetOverflow)?;
        let fully_delivered = copied == remaining.len();
        // Complete fallible offset/recovery planning before exposing bytes.
        // A failed final pending read must not advance delivered ACK state or
        // modify the caller's output while returning only an error.
        let disposition = if fully_delivered
            && matches!(
                self.phase,
                ClientPhase::Recovering(Recovering {
                    waiting_for_delivery: true,
                    ..
                })
            ) {
            let mut plan = self.make_reconnect_plan(now, Duration::ZERO)?;
            plan.resume_offset = delivered_offset;
            DownlinkReadDisposition::Reconnect(plan)
        } else {
            DownlinkReadDisposition::Pending
        };
        let pending = self
            .pending
            .as_mut()
            .ok_or(DownlinkClientError::Failed)?;
        let (dst, _) = output
            .split_at_mut_checked(copied)
            .ok_or(DownlinkClientError::Failed)?;
        let src = pending
            .bytes
            .get(pending.offset..pending.offset + copied)
            .ok_or(DownlinkClientError::Failed)?;
        dst.copy_from_slice(src);
        pending.offset += copied;
        self.delivered_offset = delivered_offset;
        if fully_delivered {
            self.pending = None;
        }
        Ok(DownlinkClientRead {
            copied,
            ack_offset: Some(self.delivered_offset),
            disposition,
        })
    }

    /// Applies the HTTP response for a matching reconnect operation.
    ///
    /// Exact capability starts a fresh framed body but does not finish recovery
    /// until that body supplies a valid Hello. Missing capability is terminal;
    /// a framed stream can never downgrade to raw mode.
    ///
    /// # Errors
    ///
    /// Rejects stale operations, expired recovery, capability loss, lifecycle
    /// misuse, and identifier exhaustion.
    pub fn reconnect_response(
        &mut self,
        operation: ReconnectOperation,
        capability: DownlinkCapability,
        now: Duration,
    ) -> Result<DownlinkBodyStart, DownlinkClientError> {
        let ClientPhase::Recovering(recovering) = self.phase else {
            return Err(self.current_state_error());
        };
        if recovering.operation != Some(operation) {
            return Err(DownlinkClientError::StaleReconnectOperation);
        }
        if now >= recovering.window.deadline {
            return self.protocol_failure(DownlinkClientError::RecoveryExpired);
        }
        if capability != DownlinkCapability::ExactV1 {
            return self.protocol_failure(DownlinkClientError::CapabilityLost);
        }
        let generation = self.next_body()?;
        self.phase = ClientPhase::Active(ActiveBody {
            generation,
            hello_seen: false,
            recovery: Some(recovering.window),
        });
        Ok(DownlinkBodyStart {
            generation,
            mode: DownlinkBodyMode::ReliableFramed,
            resume_offset: self.delivered_offset,
        })
    }

    /// Applies a matching reconnect-attempt failure and, for transient errors,
    /// returns the next bounded attempt within the original recovery deadline.
    ///
    /// # Errors
    ///
    /// Rejects stale operations, fatal failure, expired recovery, and
    /// identifier exhaustion.
    pub fn reconnect_failed(
        &mut self,
        operation: ReconnectOperation,
        failure: ReconnectFailure,
        now: Duration,
    ) -> Result<ReconnectPlan, DownlinkClientError> {
        let ClientPhase::Recovering(recovering) = self.phase else {
            return Err(self.current_state_error());
        };
        if recovering.operation != Some(operation) {
            return Err(DownlinkClientError::StaleReconnectOperation);
        }
        if failure == ReconnectFailure::Fatal {
            return self.protocol_failure(DownlinkClientError::FatalReconnect);
        }
        if now >= recovering.window.deadline {
            return self.protocol_failure(DownlinkClientError::RecoveryExpired);
        }
        self.phase = ClientPhase::Recovering(Recovering {
            operation: None,
            waiting_for_delivery: false,
            ..recovering
        });
        self.make_reconnect_plan(now, RELIABLE_DOWNLINK_RECONNECT_DELAY)
    }

    /// Closes the local logical stream and reports whether the adapter should
    /// send the reliable close control request.
    #[must_use]
    pub fn close(&mut self) -> DownlinkClientClose {
        let (body, notify_server) = match self.phase {
            ClientPhase::Active(active) => (Some(active.generation), true),
            ClientPhase::Legacy { generation } => (Some(generation), false),
            ClientPhase::Recovering(_) => (None, true),
            ClientPhase::AwaitInitial | ClientPhase::Closed | ClientPhase::Failed => (None, false),
        };
        self.phase = ClientPhase::Closed;
        self.pending = None;
        DownlinkClientClose {
            body,
            notify_server,
            offset: self.delivered_offset,
        }
    }

    #[must_use]
    pub const fn delivered_offset(&self) -> u64 {
        self.delivered_offset
    }

    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        matches!(self.phase, ClientPhase::Legacy { .. })
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, ClientPhase::Closed)
    }

    fn make_reconnect_plan(
        &mut self,
        now: Duration,
        requested_delay: Duration,
    ) -> Result<ReconnectPlan, DownlinkClientError> {
        let ClientPhase::Recovering(recovering) = self.phase else {
            return Err(self.current_state_error());
        };
        if recovering.operation.is_some() {
            return Err(DownlinkClientError::ReconnectAlreadyPending);
        }
        if now >= recovering.window.deadline {
            return self.protocol_failure(DownlinkClientError::RecoveryExpired);
        }
        let remaining = recovering
            .window
            .deadline
            .checked_sub(now)
            .ok_or(DownlinkClientError::RecoveryExpired)?;
        let after = requested_delay.min(remaining);
        let attempt_budget = remaining
            .checked_sub(after)
            .ok_or(DownlinkClientError::RecoveryExpired)?;
        if attempt_budget.is_zero() {
            return self.protocol_failure(DownlinkClientError::RecoveryExpired);
        }
        let operation = self.next_reconnect()?;
        let plan = ReconnectPlan {
            operation,
            resume_offset: self.delivered_offset,
            after,
            attempt_timeout: RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT.min(attempt_budget),
            recovery_deadline: recovering.window.deadline,
        };
        self.phase = ClientPhase::Recovering(Recovering {
            operation: Some(operation),
            waiting_for_delivery: false,
            ..recovering
        });
        Ok(plan)
    }

    fn next_body(&mut self) -> Result<DownlinkBodyGeneration, DownlinkClientError> {
        self.next_body_generation = self
            .next_body_generation
            .checked_add(1)
            .ok_or(DownlinkClientError::IdentifierExhausted)?;
        Ok(DownlinkBodyGeneration(self.next_body_generation))
    }

    fn next_reconnect(&mut self) -> Result<ReconnectOperation, DownlinkClientError> {
        self.next_reconnect_operation = self
            .next_reconnect_operation
            .checked_add(1)
            .ok_or(DownlinkClientError::IdentifierExhausted)?;
        Ok(ReconnectOperation(self.next_reconnect_operation))
    }

    fn protocol_failure<T>(
        &mut self,
        error: DownlinkClientError,
    ) -> Result<T, DownlinkClientError> {
        self.phase = ClientPhase::Failed;
        self.pending = None;
        Err(error)
    }

    const fn current_state_error(&self) -> DownlinkClientError {
        match self.phase {
            ClientPhase::AwaitInitial => DownlinkClientError::NotInitialized,
            ClientPhase::Legacy { .. } => DownlinkClientError::LegacyMode,
            ClientPhase::Active(_) => DownlinkClientError::NoActiveBody,
            ClientPhase::Recovering(_) => DownlinkClientError::ReconnectAlreadyPending,
            ClientPhase::Closed => DownlinkClientError::Closed,
            ClientPhase::Failed => DownlinkClientError::Failed,
        }
    }
}

impl Default for DownlinkClient {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownlinkClientError {
    NotInitialized,
    AlreadyInitialized,
    LegacyMode,
    NoActiveBody,
    ReconnectAlreadyPending,
    StaleReconnectOperation,
    HelloRequired,
    DuplicateHello,
    HelloBehindResume { hello: u64, resume: u64 },
    FrameBeforePendingDelivery,
    OffsetMismatch { received: u64, expected: u64 },
    CloseOffsetMismatch { received: u64, expected: u64 },
    PeerReset(u64),
    MalformedBody,
    CapabilityLost,
    FatalReconnect,
    RecoveryExpired,
    EmptyReadBuffer,
    OffsetOverflow,
    TimeOverflow,
    IdentifierExhausted,
    Closed,
    Failed,
}

impl fmt::Display for DownlinkClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => formatter.write_str("downlink client is not initialized"),
            Self::AlreadyInitialized => {
                formatter.write_str("downlink client is already initialized")
            }
            Self::LegacyMode => formatter.write_str("downlink client selected legacy raw mode"),
            Self::NoActiveBody => formatter.write_str("downlink client has no active body"),
            Self::ReconnectAlreadyPending => {
                formatter.write_str("downlink reconnect is already pending")
            }
            Self::StaleReconnectOperation => {
                formatter.write_str("stale downlink reconnect operation")
            }
            Self::HelloRequired => formatter.write_str("downlink Hello frame is required"),
            Self::DuplicateHello => formatter.write_str("duplicate downlink Hello frame"),
            Self::HelloBehindResume { hello, resume } => write!(
                formatter,
                "downlink Hello offset {hello} is behind resume offset {resume}"
            ),
            Self::FrameBeforePendingDelivery => {
                formatter.write_str("downlink frame arrived before pending data was delivered")
            }
            Self::OffsetMismatch { received, expected } => write!(
                formatter,
                "downlink data offset {received} does not match delivered offset {expected}"
            ),
            Self::CloseOffsetMismatch { received, expected } => write!(
                formatter,
                "downlink close offset {received} does not match delivered offset {expected}"
            ),
            Self::PeerReset(offset) => write!(formatter, "peer reset downlink at offset {offset}"),
            Self::MalformedBody => formatter.write_str("malformed reliable-downlink body"),
            Self::CapabilityLost => formatter.write_str("reliable-downlink capability was lost"),
            Self::FatalReconnect => formatter.write_str("fatal downlink reconnect failure"),
            Self::RecoveryExpired => formatter.write_str("downlink recovery window expired"),
            Self::EmptyReadBuffer => formatter.write_str("downlink read buffer is empty"),
            Self::OffsetOverflow => formatter.write_str("downlink delivered offset overflow"),
            Self::TimeOverflow => formatter.write_str("downlink recovery deadline overflow"),
            Self::IdentifierExhausted => formatter.write_str("downlink identifier exhausted"),
            Self::Closed => formatter.write_str("downlink client is closed"),
            Self::Failed => formatter.write_str("downlink client has failed"),
        }
    }
}

impl std::error::Error for DownlinkClientError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: DownlinkFrameType, value: u64, payload: &[u8]) -> DownlinkFrame {
        DownlinkFrame::new(kind, value, payload.to_vec()).unwrap()
    }

    fn reliable_client() -> (DownlinkClient, DownlinkBodyGeneration) {
        let mut client = DownlinkClient::new();
        let start = client.start_initial(DownlinkCapability::ExactV1).unwrap();
        (client, start.generation())
    }

    fn hello(client: &mut DownlinkClient, generation: DownlinkBodyGeneration, value: u64) {
        assert_eq!(
            client
                .observe_frame(generation, frame(DownlinkFrameType::Hello, value, &[]))
                .unwrap(),
            DownlinkFrameObservation::Accepted
        );
    }

    #[test]
    fn initial_response_is_the_only_legacy_downgrade_point() {
        let mut legacy = DownlinkClient::new();
        let start = legacy
            .start_initial(DownlinkCapability::MissingOrInvalid)
            .unwrap();
        assert_eq!(start.mode(), DownlinkBodyMode::LegacyRaw);
        assert!(legacy.is_legacy());
        assert_eq!(
            legacy.read(&mut [0u8; 1], Duration::ZERO).unwrap_err(),
            DownlinkClientError::LegacyMode
        );

        let (mut reliable, generation) = reliable_client();
        assert_eq!(
            reliable
                .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"x"))
                .unwrap_err(),
            DownlinkClientError::HelloRequired
        );
    }

    #[test]
    fn ack_offset_advances_only_as_application_reads() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 5);
        client
            .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"hello"))
            .unwrap();
        assert_eq!(client.delivered_offset(), 0);

        let mut first = [0u8; 2];
        let read = client.read(&mut first, Duration::ZERO).unwrap();
        assert_eq!(&first, b"he");
        assert_eq!(read.copied(), 2);
        assert_eq!(read.ack_offset(), Some(2));
        assert_eq!(client.delivered_offset(), 2);

        let mut rest = [0u8; 8];
        let read = client.read(&mut rest, Duration::ZERO).unwrap();
        assert_eq!(&rest[..3], b"llo");
        assert_eq!(read.ack_offset(), Some(5));
        assert_eq!(client.delivered_offset(), 5);
    }

    #[test]
    fn interruption_waits_for_pending_delivery_before_reconnect() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 4);
        client
            .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"data"))
            .unwrap();
        assert_eq!(
            client
                .body_failed(
                    generation,
                    DownlinkBodyFailure::Interrupted,
                    Duration::from_secs(7)
                )
                .unwrap(),
            DownlinkInterrupt::DeferredUntilDelivered
        );
        let mut output = [0u8; 4];
        let read = client.read(&mut output, Duration::from_secs(8)).unwrap();
        let DownlinkReadDisposition::Reconnect(plan) = read.disposition() else {
            panic!("final pending read did not request reconnect");
        };
        assert_eq!(plan.resume_offset(), 4);
        assert_eq!(plan.after(), Duration::ZERO);
        assert_eq!(plan.recovery_deadline(), Duration::from_secs(37));
    }

    #[test]
    fn read_status_never_consumes_data_or_starts_deferred_recovery() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        assert_eq!(client.read_status().unwrap(), DownlinkReadStatus::Pending);
        client
            .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"data"))
            .unwrap();
        client
            .body_failed(generation, DownlinkBodyFailure::Interrupted, Duration::ZERO)
            .unwrap();
        for _ in 0..3 {
            assert_eq!(client.read_status().unwrap(), DownlinkReadStatus::Ready);
            assert_eq!(client.delivered_offset(), 0);
            assert_eq!(client.pending.as_ref().unwrap().offset, 0);
            assert_eq!(client.next_reconnect_operation, 0);
        }
        let mut prefix = [0; 2];
        let read = client.read(&mut prefix, Duration::ZERO).unwrap();
        assert_eq!(&prefix, b"da");
        assert_eq!(read.ack_offset(), Some(2));
        assert_eq!(client.read_status().unwrap(), DownlinkReadStatus::Ready);
        let mut tail = [0; 2];
        let read = client.read(&mut tail, Duration::ZERO).unwrap();
        assert_eq!(&tail, b"ta");
        assert_eq!(read.ack_offset(), Some(4));
        assert!(matches!(
            read.disposition(),
            DownlinkReadDisposition::Reconnect(_)
        ));
        assert_eq!(
            client.read_status().unwrap_err(),
            DownlinkClientError::ReconnectAlreadyPending
        );
        let _ = client.close();
        assert_eq!(client.read_status().unwrap(), DownlinkReadStatus::Eof);
    }

    #[test]
    fn expired_recovery_read_error_does_not_copy_or_ack_pending_bytes() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        client
            .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"data"))
            .unwrap();
        let mut prefix = [0; 2];
        assert_eq!(
            client.read(&mut prefix, Duration::ZERO).unwrap().copied(),
            2
        );
        assert_eq!(&prefix, b"da");
        assert_eq!(
            client
                .body_failed(
                    generation,
                    DownlinkBodyFailure::Interrupted,
                    Duration::from_secs(7)
                )
                .unwrap(),
            DownlinkInterrupt::DeferredUntilDelivered
        );
        let mut output = [0xA5; 2];
        assert_eq!(
            client
                .read(&mut output, Duration::from_secs(37))
                .unwrap_err(),
            DownlinkClientError::RecoveryExpired
        );
        assert_eq!(
            output, [0xA5; 2],
            "an errored read must not modify application output"
        );
        assert_eq!(
            client.delivered_offset(),
            2,
            "only the successful prefix was delivered"
        );
        assert_eq!(
            client
                .read(&mut output, Duration::from_secs(37))
                .unwrap_err(),
            DownlinkClientError::Failed
        );
    }

    #[test]
    fn exhausted_reconnect_read_error_keeps_pending_delivery_unconsumed() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        client
            .observe_frame(generation, frame(DownlinkFrameType::Data, 0, b"data"))
            .unwrap();
        client
            .body_failed(generation, DownlinkBodyFailure::Interrupted, Duration::ZERO)
            .unwrap();
        client.next_reconnect_operation = u64::MAX;
        let mut output = [0xA5; 4];
        assert_eq!(
            client.read(&mut output, Duration::ZERO).unwrap_err(),
            DownlinkClientError::IdentifierExhausted
        );
        assert_eq!(output, [0xA5; 4]);
        assert_eq!(client.delivered_offset(), 0);
        assert_eq!(client.pending.as_ref().unwrap().offset, 0);
        assert!(matches!(
            client.phase,
            ClientPhase::Recovering(Recovering {
                waiting_for_delivery: true,
                ..
            })
        ));
    }

    #[test]
    fn transient_retries_keep_one_deadline_and_bound_attempt_time() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        let first = match client
            .body_failed(
                generation,
                DownlinkBodyFailure::Interrupted,
                Duration::from_secs(10),
            )
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        assert_eq!(first.attempt_timeout(), Duration::from_secs(10));
        assert_eq!(first.recovery_deadline(), Duration::from_secs(40));

        let second = client
            .reconnect_failed(
                first.operation(),
                ReconnectFailure::Transient,
                Duration::from_secs(35),
            )
            .unwrap();
        assert_eq!(second.after(), Duration::from_millis(200));
        assert_eq!(second.attempt_timeout(), Duration::from_millis(4800));
        assert_eq!(second.recovery_deadline(), first.recovery_deadline());
        assert_eq!(
            client
                .reconnect_failed(
                    first.operation(),
                    ReconnectFailure::Transient,
                    Duration::from_secs(36)
                )
                .unwrap_err(),
            DownlinkClientError::StaleReconnectOperation
        );
    }

    #[test]
    fn reconnect_needs_exact_capability_and_hello_before_recovery_ends() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        let plan = match client
            .body_failed(
                generation,
                DownlinkBodyFailure::Interrupted,
                Duration::from_secs(1),
            )
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        let body = client
            .reconnect_response(
                plan.operation(),
                DownlinkCapability::ExactV1,
                Duration::from_secs(2),
            )
            .unwrap();
        let second_plan = match client
            .body_failed(
                body.generation(),
                DownlinkBodyFailure::Interrupted,
                Duration::from_secs(3),
            )
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        assert_eq!(second_plan.recovery_deadline(), Duration::from_secs(31));

        let second_body = client
            .reconnect_response(
                second_plan.operation(),
                DownlinkCapability::ExactV1,
                Duration::from_secs(4),
            )
            .unwrap();
        hello(&mut client, second_body.generation(), 0);
        let fresh = match client
            .body_failed(
                second_body.generation(),
                DownlinkBodyFailure::Interrupted,
                Duration::from_secs(5),
            )
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        assert_eq!(fresh.recovery_deadline(), Duration::from_secs(35));
    }

    #[test]
    fn reconnect_capability_loss_is_terminal_without_raw_downgrade() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        let plan = match client
            .body_failed(generation, DownlinkBodyFailure::Interrupted, Duration::ZERO)
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        assert_eq!(
            client
                .reconnect_response(
                    plan.operation(),
                    DownlinkCapability::MissingOrInvalid,
                    Duration::from_secs(1)
                )
                .unwrap_err(),
            DownlinkClientError::CapabilityLost
        );
        assert!(!client.is_legacy());
        assert_eq!(
            client.read(&mut [0u8; 1], Duration::ZERO).unwrap_err(),
            DownlinkClientError::Failed
        );
    }

    #[test]
    fn clean_close_is_eof_and_never_reconnects() {
        let (mut client, generation) = reliable_client();
        hello(&mut client, generation, 0);
        assert_eq!(
            client
                .observe_frame(generation, frame(DownlinkFrameType::Close, 0, &[]))
                .unwrap(),
            DownlinkFrameObservation::CleanEof
        );
        assert_eq!(
            client
                .read(&mut [0u8; 1], Duration::ZERO)
                .unwrap()
                .disposition(),
            DownlinkReadDisposition::Eof
        );
        assert!(!client.close().notify_server());
    }

    #[test]
    fn stale_body_callbacks_cannot_mutate_new_generation() {
        let (mut client, first_generation) = reliable_client();
        hello(&mut client, first_generation, 0);
        let plan = match client
            .body_failed(
                first_generation,
                DownlinkBodyFailure::Interrupted,
                Duration::ZERO,
            )
            .unwrap()
        {
            DownlinkInterrupt::Reconnect(plan) => plan,
            other => panic!("unexpected interruption: {other:?}"),
        };
        let second = client
            .reconnect_response(
                plan.operation(),
                DownlinkCapability::ExactV1,
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            client
                .body_failed(
                    first_generation,
                    DownlinkBodyFailure::Protocol,
                    Duration::from_secs(2)
                )
                .unwrap(),
            DownlinkInterrupt::StaleBody
        );
        hello(&mut client, second.generation(), 0);
    }

    #[test]
    fn reset_offset_mismatch_and_malformed_body_fail_closed() {
        for (frame, expected) in [
            (
                frame(DownlinkFrameType::Reset, 9, &[]),
                DownlinkClientError::PeerReset(9),
            ),
            (
                frame(DownlinkFrameType::Data, 1, b"x"),
                DownlinkClientError::OffsetMismatch {
                    received: 1,
                    expected: 0,
                },
            ),
        ] {
            let (mut client, generation) = reliable_client();
            hello(&mut client, generation, 0);
            assert_eq!(
                client.observe_frame(generation, frame).unwrap_err(),
                expected
            );
        }

        let (mut client, generation) = reliable_client();
        assert_eq!(
            client
                .body_failed(generation, DownlinkBodyFailure::Protocol, Duration::ZERO)
                .unwrap_err(),
            DownlinkClientError::MalformedBody
        );
    }
}
