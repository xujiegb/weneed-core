// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};

pub const PACKET_ACK_HEADER_NAME: &str = "X-XHTTP-Packet-Ack";

const PACKET_ACK_MAX_ATTEMPTS: u8 = 3;
const PACKET_ACK_MIN_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const PACKET_ACK_MAX_WRITE_TIMEOUT: Duration = Duration::from_mins(1);
const PACKET_ACK_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const PACKET_ACK_RETRY_DELAY: Duration = Duration::from_millis(200);
const PACKET_ACK_MIN_WRITE_BYTES_PER_SECOND: usize = 32 * 1024;
const PACKET_ACK_MIN_TRACKED_SEQUENCES: usize = 128;
const PACKET_ACK_MAX_TRACKED_SEQUENCES: usize = 8192;
const PACKET_ACK_TRACKED_SEQUENCES_PER_QUEUE_SLOT: usize = 64;

/// Positive ACK capability is scoped by the adapter to one homogeneous peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PacketAckCapability {
    Unknown = 0,
    Supported = 1,
    LegacyOrMixed = 2,
}

/// Concurrent capability evidence for one adapter-defined peer generation.
///
/// Missing ACK is a conservative, irreversible downgrade. Rediscovery requires
/// constructing a new scope, which prevents mixed old/new backends from making
/// ambiguous retries unsafe.
pub struct PacketAckScope {
    state: AtomicU8,
    inspect_exact_ack: bool,
}

impl PacketAckScope {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(PacketAckCapability::Unknown as u8),
            inspect_exact_ack: true,
        }
    }

    /// Ordinary packet-up never negotiates or retries using an exact ACK.
    #[must_use]
    pub const fn without_exact_ack() -> Self {
        Self {
            state: AtomicU8::new(PacketAckCapability::LegacyOrMixed as u8),
            inspect_exact_ack: false,
        }
    }

    #[must_use]
    pub fn capability(&self) -> PacketAckCapability {
        match self.state.load(Ordering::Acquire) {
            value if value == PacketAckCapability::Unknown as u8 => PacketAckCapability::Unknown,
            value if value == PacketAckCapability::Supported as u8 => {
                PacketAckCapability::Supported
            }
            value if value == PacketAckCapability::LegacyOrMixed as u8 => {
                PacketAckCapability::LegacyOrMixed
            }
            _ => unreachable!("PacketAckScope stores only valid discriminants"),
        }
    }

    fn observe_exact_ack(&self) {
        let _ = self.state.compare_exchange(
            PacketAckCapability::Unknown as u8,
            PacketAckCapability::Supported as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    fn observe_missing_or_inconsistent_ack(&self) {
        self.state
            .store(PacketAckCapability::LegacyOrMixed as u8, Ordering::Release);
    }
}

impl Default for PacketAckScope {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod conventional_packet_tests {
    use super::*;

    #[test]
    fn conventional_packets_ignore_ack_and_never_retry_an_uncertain_post() {
        let scope = Arc::new(PacketAckScope::without_exact_ack());
        let (packet, attempt) = PacketReady::new(Arc::clone(&scope), 0, vec![1])
            .unwrap()
            .begin();
        assert!(!attempt.inspect_exact_ack());
        let delivered = packet.complete(PacketAttemptOutcome::Response {
            status: 200,
            ack: PacketAckHeader::Value(attempt.expected_ack()),
        });
        assert!(matches!(delivered, PacketProgress::Delivered(delivery)
            if delivery.mode() == PacketDeliveryMode::LegacyWithoutAck));
        let (packet, _) = PacketReady::new(scope, 1, vec![2]).unwrap().begin();
        assert!(matches!(
            packet.complete(PacketAttemptOutcome::Ambiguous(
                AmbiguousPacketFailure::ConnectionLost
            )),
            PacketProgress::Failed(PacketSendError::AmbiguousWithoutCapability(
                AmbiguousPacketFailure::ConnectionLost
            ))
        ));
    }
}

impl fmt::Debug for PacketAckScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketAckScope")
            .field("capability", &self.capability())
            .finish()
    }
}

/// Xray-compatible retry timing without owning timers or a clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketRetryPolicy {
    max_attempts: u8,
    min_write_timeout: Duration,
    max_write_timeout: Duration,
    response_timeout: Duration,
    retry_delay: Duration,
    min_write_bytes_per_second: usize,
}

impl PacketRetryPolicy {
    #[must_use]
    pub const fn v9d() -> Self {
        Self {
            max_attempts: PACKET_ACK_MAX_ATTEMPTS,
            min_write_timeout: PACKET_ACK_MIN_WRITE_TIMEOUT,
            max_write_timeout: PACKET_ACK_MAX_WRITE_TIMEOUT,
            response_timeout: PACKET_ACK_RESPONSE_TIMEOUT,
            retry_delay: PACKET_ACK_RETRY_DELAY,
            min_write_bytes_per_second: PACKET_ACK_MIN_WRITE_BYTES_PER_SECOND,
        }
    }

    #[must_use]
    pub const fn max_attempts(self) -> u8 {
        self.max_attempts
    }

    #[must_use]
    pub fn write_timeout(self, payload_bytes: usize) -> Duration {
        let whole_seconds = payload_bytes / self.min_write_bytes_per_second;
        let payload_time = Duration::from_secs(u64::try_from(whole_seconds).unwrap_or(u64::MAX));
        self.min_write_timeout
            .saturating_add(payload_time)
            .min(self.max_write_timeout)
    }

    #[must_use]
    pub const fn response_timeout(self) -> Duration {
        self.response_timeout
    }

    fn delay_after(self, failed_attempt: u8) -> Duration {
        self.retry_delay.saturating_mul(u32::from(failed_attempt))
    }
}

impl Default for PacketRetryPolicy {
    fn default() -> Self {
        Self::v9d()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketParent {
    Existing,
    Fresh,
}

/// An immutable request plan. Owning `Arc` payload bytes permits a fresh HTTP
/// request body without copying or exposing mutable retry data.
pub struct PacketAttempt {
    sequence: u64,
    payload: Arc<[u8]>,
    digest: [u8; 32],
    expected_ack: Arc<[u8]>,
    attempt: u8,
    parent: PacketParent,
    write_timeout: Duration,
    response_timeout: Duration,
    inspect_exact_ack: bool,
}

impl PacketAttempt {
    /// Whether this attempt uses the historical exact-ACK extension.
    #[must_use]
    pub const fn inspect_exact_ack(&self) -> bool {
        self.inspect_exact_ack
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub fn payload(&self) -> Arc<[u8]> {
        Arc::clone(&self.payload)
    }

    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    #[must_use]
    pub fn expected_ack(&self) -> &[u8] {
        &self.expected_ack
    }

    #[must_use]
    pub const fn attempt(&self) -> u8 {
        self.attempt
    }

    #[must_use]
    pub const fn parent(&self) -> PacketParent {
        self.parent
    }

    #[must_use]
    pub const fn write_timeout(&self) -> Duration {
        self.write_timeout
    }

    #[must_use]
    pub const fn response_timeout(&self) -> Duration {
        self.response_timeout
    }
}

impl fmt::Debug for PacketAttempt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketAttempt")
            .field("sequence", &self.sequence)
            .field("payload_bytes", &self.payload.len())
            .field("attempt", &self.attempt)
            .field("parent", &self.parent)
            .field("write_timeout", &self.write_timeout)
            .field("response_timeout", &self.response_timeout)
            .finish_non_exhaustive()
    }
}

/// A packet operation ready to begin exactly one HTTP attempt.
pub struct PacketReady {
    scope: Arc<PacketAckScope>,
    sequence: u64,
    payload: Arc<[u8]>,
    digest: [u8; 32],
    expected_ack: Arc<[u8]>,
    attempt: u8,
    ambiguous_retry_snapshot: bool,
    policy: PacketRetryPolicy,
}

impl PacketReady {
    /// Creates a packet operation and snapshots positive ACK evidence.
    ///
    /// # Errors
    ///
    /// Sequence `u64::MAX` is rejected because advancing it would wrap the
    /// ordered server stream to zero.
    pub fn new(
        scope: Arc<PacketAckScope>,
        sequence: u64,
        payload: Vec<u8>,
    ) -> Result<Self, PacketSendError> {
        if sequence == u64::MAX {
            return Err(PacketSendError::SequenceExhausted);
        }
        let payload: Arc<[u8]> = Arc::from(payload.into_boxed_slice());
        let digest = packet_payload_digest(&payload);
        let expected_ack: Arc<[u8]> = Arc::from(sequence.to_string().into_bytes());
        let ambiguous_retry_snapshot = scope.capability() == PacketAckCapability::Supported;
        Ok(Self {
            scope,
            sequence,
            payload,
            digest,
            expected_ack,
            attempt: 1,
            ambiguous_retry_snapshot,
            policy: PacketRetryPolicy::v9d(),
        })
    }

    #[must_use]
    pub fn begin(self) -> (PacketInFlight, PacketAttempt) {
        let plan = PacketAttempt {
            inspect_exact_ack: self.scope.inspect_exact_ack,
            sequence: self.sequence,
            payload: Arc::clone(&self.payload),
            digest: self.digest,
            expected_ack: Arc::clone(&self.expected_ack),
            attempt: self.attempt,
            parent: if self.attempt == 1 {
                PacketParent::Existing
            } else {
                PacketParent::Fresh
            },
            write_timeout: self.policy.write_timeout(self.payload.len()),
            response_timeout: self.policy.response_timeout(),
        };
        (PacketInFlight { ready: self }, plan)
    }
}

impl fmt::Debug for PacketReady {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketReady")
            .field("sequence", &self.sequence)
            .field("payload_bytes", &self.payload.len())
            .field("attempt", &self.attempt)
            .field("ambiguous_retry_snapshot", &self.ambiguous_retry_snapshot)
            .finish_non_exhaustive()
    }
}

pub struct PacketInFlight {
    ready: PacketReady,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketAckHeader<'a> {
    Missing,
    Value(&'a [u8]),
    Multiple,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AmbiguousPacketFailure {
    WriteOrResponseTimeout,
    ConnectionLost,
    Transport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketTerminalFailure {
    LocalConstruction,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketAttemptOutcome<'a> {
    Response {
        status: u16,
        ack: PacketAckHeader<'a>,
    },
    /// No request byte was handed to HTTP. This claim must be made by the
    /// adapter before request handoff, never inferred from a generic I/O error.
    PreflightUnavailable,
    Ambiguous(AmbiguousPacketFailure),
    Terminal(PacketTerminalFailure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDeliveryMode {
    ExactAck,
    LegacyWithoutAck,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketDelivery {
    sequence: u64,
    mode: PacketDeliveryMode,
}

impl PacketDelivery {
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn mode(self) -> PacketDeliveryMode {
        self.mode
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketRetryCause {
    PreflightUnavailable,
    Ambiguous(AmbiguousPacketFailure),
}

#[derive(Debug)]
pub enum PacketProgress {
    Delivered(PacketDelivery),
    Retry {
        packet: PacketReady,
        after: Duration,
        cause: PacketRetryCause,
    },
    Failed(PacketSendError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketSendError {
    SequenceExhausted,
    BadStatus(u16),
    AckMismatch,
    MultipleAckHeaders,
    AmbiguousWithoutCapability(AmbiguousPacketFailure),
    CapabilityRevoked(AmbiguousPacketFailure),
    AttemptsExhausted(PacketRetryCause),
    Terminal(PacketTerminalFailure),
}

impl fmt::Display for PacketSendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceExhausted => formatter.write_str("packet sequence is exhausted"),
            Self::BadStatus(status) => write!(formatter, "packet response status is {status}"),
            Self::AckMismatch => formatter.write_str("packet ACK does not match the sequence"),
            Self::MultipleAckHeaders => formatter.write_str("packet response has multiple ACKs"),
            Self::AmbiguousWithoutCapability(reason) => {
                write!(
                    formatter,
                    "ambiguous packet failure without ACK capability: {reason:?}"
                )
            }
            Self::CapabilityRevoked(reason) => {
                write!(formatter, "packet ACK capability was revoked: {reason:?}")
            }
            Self::AttemptsExhausted(reason) => {
                write!(formatter, "packet retry attempts exhausted: {reason:?}")
            }
            Self::Terminal(reason) => write!(formatter, "terminal packet failure: {reason:?}"),
        }
    }
}

impl std::error::Error for PacketSendError {}

impl PacketInFlight {
    #[must_use]
    pub fn complete(self, outcome: PacketAttemptOutcome<'_>) -> PacketProgress {
        match outcome {
            PacketAttemptOutcome::Response { status, ack } => self.response(status, ack),
            PacketAttemptOutcome::PreflightUnavailable => {
                self.retry_or_exhaust(PacketRetryCause::PreflightUnavailable)
            }
            PacketAttemptOutcome::Ambiguous(reason) => {
                if !self.ready.ambiguous_retry_snapshot {
                    return PacketProgress::Failed(PacketSendError::AmbiguousWithoutCapability(
                        reason,
                    ));
                }
                if self.ready.scope.capability() != PacketAckCapability::Supported {
                    return PacketProgress::Failed(PacketSendError::CapabilityRevoked(reason));
                }
                self.retry_or_exhaust(PacketRetryCause::Ambiguous(reason))
            }
            PacketAttemptOutcome::Terminal(reason) => {
                PacketProgress::Failed(PacketSendError::Terminal(reason))
            }
        }
    }

    fn response(self, status: u16, ack: PacketAckHeader<'_>) -> PacketProgress {
        if status != 200 {
            return PacketProgress::Failed(PacketSendError::BadStatus(status));
        }
        let ack = if self.ready.scope.inspect_exact_ack {
            ack
        } else {
            PacketAckHeader::Missing
        };
        match ack {
            PacketAckHeader::Missing => {
                self.ready.scope.observe_missing_or_inconsistent_ack();
                PacketProgress::Delivered(PacketDelivery {
                    sequence: self.ready.sequence,
                    mode: PacketDeliveryMode::LegacyWithoutAck,
                })
            }
            PacketAckHeader::Value(value) if value == self.ready.expected_ack.as_ref() => {
                self.ready.scope.observe_exact_ack();
                PacketProgress::Delivered(PacketDelivery {
                    sequence: self.ready.sequence,
                    mode: PacketDeliveryMode::ExactAck,
                })
            }
            PacketAckHeader::Value(_) => {
                self.ready.scope.observe_missing_or_inconsistent_ack();
                PacketProgress::Failed(PacketSendError::AckMismatch)
            }
            PacketAckHeader::Multiple => {
                self.ready.scope.observe_missing_or_inconsistent_ack();
                PacketProgress::Failed(PacketSendError::MultipleAckHeaders)
            }
        }
    }

    fn retry_or_exhaust(mut self, cause: PacketRetryCause) -> PacketProgress {
        if self.ready.attempt >= self.ready.policy.max_attempts() {
            crate::diag_observe::note_r4_exhausted(match &cause {
                PacketRetryCause::PreflightUnavailable => "preflight_unavailable",
                PacketRetryCause::Ambiguous(_) => "ambiguous",
            });
            return PacketProgress::Failed(PacketSendError::AttemptsExhausted(cause));
        }
        let after = self.ready.policy.delay_after(self.ready.attempt);
        self.ready.attempt += 1;
        PacketProgress::Retry {
            packet: self.ready,
            after,
            cause,
        }
    }
}

#[must_use]
pub fn packet_payload_digest(payload: &[u8]) -> [u8; 32] {
    let value = digest(&SHA256, payload);
    let mut output = [0u8; 32];
    output.copy_from_slice(value.as_ref());
    output
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketInboxLimits {
    packet_capacity: usize,
    byte_capacity: usize,
    payload_limit: usize,
    dedup_capacity: usize,
}

impl PacketInboxLimits {
    /// Builds explicit packet and byte budgets.
    ///
    /// # Errors
    ///
    /// Zero limits, a byte budget smaller than one maximum payload, or a
    /// deduplication budget smaller than the packet budget are rejected.
    pub const fn new(
        max_buffered_packets: usize,
        max_buffered_bytes: usize,
        max_payload_bytes: usize,
        max_tracked_sequences: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_packets == 0
            || max_buffered_bytes == 0
            || max_payload_bytes == 0
            || max_tracked_sequences == 0
        {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_bytes < max_payload_bytes {
            return Err(PacketLimitsError::ByteBudgetTooSmall);
        }
        if max_tracked_sequences < max_buffered_packets {
            return Err(PacketLimitsError::DedupBudgetTooSmall);
        }
        Ok(Self {
            packet_capacity: max_buffered_packets,
            byte_capacity: max_buffered_bytes,
            payload_limit: max_payload_bytes,
            dedup_capacity: max_tracked_sequences,
        })
    }

    /// Derives legacy Xray ACK history and a strict byte budget from packet count
    /// maximum packet size.
    ///
    /// # Errors
    ///
    /// Rejects zero limits, packet capacities above legacy Xray retained ACK-history
    /// ceiling, and capacities whose worst-case byte budget overflows `usize`.
    pub fn v9d_compatible(
        max_buffered_packets: usize,
        max_payload_bytes: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_packets == 0 || max_payload_bytes == 0 {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_packets > PACKET_ACK_MAX_TRACKED_SEQUENCES {
            return Err(PacketLimitsError::QueueExceedsDedupLimit);
        }
        let max_buffered_bytes = max_buffered_packets
            .checked_mul(max_payload_bytes)
            .ok_or(PacketLimitsError::BudgetOverflow)?;
        let tracked = max_buffered_packets
            .saturating_mul(PACKET_ACK_TRACKED_SEQUENCES_PER_QUEUE_SLOT)
            .clamp(
                PACKET_ACK_MIN_TRACKED_SEQUENCES,
                PACKET_ACK_MAX_TRACKED_SEQUENCES,
            );
        Self::new(
            max_buffered_packets,
            max_buffered_bytes,
            max_payload_bytes,
            tracked,
        )
    }

    /// Overrides the per-session buffered-byte limit after derivation.
    ///
    /// # Errors
    ///
    /// Rejects zero limits or byte budgets smaller than one maximum payload.
    pub const fn with_byte_capacity(
        mut self,
        max_buffered_bytes: usize,
    ) -> Result<Self, PacketLimitsError> {
        if max_buffered_bytes == 0 {
            return Err(PacketLimitsError::ZeroLimit);
        }
        if max_buffered_bytes < self.payload_limit {
            return Err(PacketLimitsError::ByteBudgetTooSmall);
        }
        self.byte_capacity = max_buffered_bytes;
        Ok(self)
    }

    /// Default Xray-compatible packet-up limits (30 buffered posts, 1 MiB max payload).
    #[must_use]
    pub const fn v9d_default() -> Self {
        Self {
            packet_capacity: 30,
            byte_capacity: 30 * 1_000_000,
            payload_limit: 1_000_000,
            dedup_capacity: 30 * PACKET_ACK_TRACKED_SEQUENCES_PER_QUEUE_SLOT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLimitsError {
    ZeroLimit,
    ByteBudgetTooSmall,
    DedupBudgetTooSmall,
    QueueExceedsDedupLimit,
    BudgetOverflow,
}

impl fmt::Display for PacketLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroLimit => "packet limits must be non-zero",
            Self::ByteBudgetTooSmall => "packet byte budget cannot hold one maximum payload",
            Self::DedupBudgetTooSmall => "packet deduplication budget is smaller than the queue",
            Self::QueueExceedsDedupLimit => {
                "packet queue exceeds the V9D retained ACK-history ceiling"
            }
            Self::BudgetOverflow => "packet byte budget overflows usize",
        })
    }
}

impl std::error::Error for PacketLimitsError {}

struct QueuedPacket {
    payload: Vec<u8>,
    offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpAccept {
    New,
    Duplicate,
    StaleDuplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDrain {
    Pending,
    Data(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketInboxError {
    Closed,
    SequenceExhausted,
    PayloadTooLarge { actual: usize, maximum: usize },
    PacketBudgetExceeded,
    ByteBudgetExceeded,
    DuplicatePayloadConflict,
    EmptyReadBuffer,
    InvariantViolation,
}

impl fmt::Display for PacketInboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("packet inbox is closed"),
            Self::SequenceExhausted => formatter.write_str("packet sequence is exhausted"),
            Self::PayloadTooLarge { actual, maximum } => {
                write!(
                    formatter,
                    "packet payload is {actual} bytes; maximum is {maximum}"
                )
            }
            Self::PacketBudgetExceeded => formatter.write_str("packet queue budget exceeded"),
            Self::ByteBudgetExceeded => formatter.write_str("packet byte budget exceeded"),
            Self::DuplicatePayloadConflict => {
                formatter.write_str("duplicate packet sequence has a different payload")
            }
            Self::EmptyReadBuffer => formatter.write_str("packet read buffer is empty"),
            Self::InvariantViolation => formatter.write_str("packet inbox invariant violated"),
        }
    }
}

impl std::error::Error for PacketInboxError {}

/// Single-owner ordered packet ingestion. Callers serialize access rather than
/// hiding ownership behind detached workers.
pub struct PacketInbox {
    limits: PacketInboxLimits,
    next_sequence: u64,
    buffered_bytes: usize,
    buffered: BTreeMap<u64, QueuedPacket>,
    digests: BTreeMap<u64, [u8; 32]>,
    closed: bool,
}

impl PacketInbox {
    #[must_use]
    pub const fn new(limits: PacketInboxLimits) -> Self {
        Self {
            limits,
            next_sequence: 0,
            buffered_bytes: 0,
            buffered: BTreeMap::new(),
            digests: BTreeMap::new(),
            closed: false,
        }
    }

    /// Atomically validates, deduplicates, and admits one packet.
    ///
    /// An `Ok` result is the point at which an HTTP adapter may emit the ACK.
    ///
    /// # Errors
    ///
    /// Rejects closed or exhausted sessions, oversized or conflicting
    /// payloads, exhausted queue/byte budgets, and violated internal ordering
    /// invariants.
    pub fn accept(
        &mut self,
        sequence: u64,
        payload: Vec<u8>,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        self.accept_retaining(sequence, &mut Some(payload))
    }

    /// Validates and admits a packet while retaining rejected input ownership.
    ///
    /// Pre-admission errors leave the same `Vec` in `payload`, so an adapter
    /// may retry a queue/byte budget rejection after capacity is released.
    /// `New`, `Duplicate`, and `StaleDuplicate` consume the offered vector.
    /// Only `Ok` authorizes an ACK, as with [`Self::accept`].
    ///
    /// # Errors
    ///
    /// Missing input returns `InvariantViolation` without changing the inbox.
    /// With input present, validation and error precedence match `accept`.
    /// An invariant error after insertion can leave the input consumed and
    /// the inbox changed; it does not authorize retrying the same admission.
    pub fn accept_retaining(
        &mut self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        self.accept_retaining_with_budget(sequence, payload, |_| true)
    }

    /// Same atomic admission as [`Self::accept_retaining`], checking an
    /// external listener-wide buffered-byte budget only when inserting new bytes.
    ///
    /// # Errors
    ///
    /// Returns the same admission, capacity, or conflict errors as
    /// [`Self::accept_retaining`], or [`PacketInboxError::ByteBudgetExceeded`]
    /// if `reserve_new_bytes` rejects the reservation.
    pub fn accept_retaining_with_budget(
        &mut self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        reserve_new_bytes: impl FnOnce(usize) -> bool,
    ) -> Result<PacketUpAccept, PacketInboxError> {
        let offered = payload
            .as_ref()
            .ok_or(PacketInboxError::InvariantViolation)?;
        if self.closed {
            return Err(PacketInboxError::Closed);
        }
        if sequence == u64::MAX {
            return Err(PacketInboxError::SequenceExhausted);
        }
        if offered.len() > self.limits.payload_limit {
            return Err(PacketInboxError::PayloadTooLarge {
                actual: offered.len(),
                maximum: self.limits.payload_limit,
            });
        }
        let payload_digest = packet_payload_digest(offered);
        if let Some(existing) = self.digests.get(&sequence) {
            if existing != &payload_digest {
                return Err(PacketInboxError::DuplicatePayloadConflict);
            }
            drop(payload.take());
            return Ok(PacketUpAccept::Duplicate);
        }
        if sequence < self.next_sequence {
            drop(payload.take());
            return Ok(PacketUpAccept::StaleDuplicate);
        }
        if self.buffered.len() >= self.limits.packet_capacity {
            return Err(PacketInboxError::PacketBudgetExceeded);
        }
        let new_byte_total = self
            .buffered_bytes
            .checked_add(offered.len())
            .ok_or(PacketInboxError::ByteBudgetExceeded)?;
        if new_byte_total > self.limits.byte_capacity {
            return Err(PacketInboxError::ByteBudgetExceeded);
        }
        if !offered.is_empty() && !reserve_new_bytes(offered.len()) {
            return Err(PacketInboxError::ByteBudgetExceeded);
        }

        let payload = payload.take().ok_or(PacketInboxError::InvariantViolation)?;
        self.buffered
            .insert(sequence, QueuedPacket { payload, offset: 0 });
        self.digests.insert(sequence, payload_digest);
        self.buffered_bytes = new_byte_total;
        self.prune_digests()?;
        self.advance_empty_packets()?;
        Ok(PacketUpAccept::New)
    }

    /// Copies ready bytes in sequence order without blocking.
    ///
    /// # Errors
    ///
    /// Rejects an empty output slice, a closed or exhausted session, and any
    /// violated queue-accounting invariant.
    pub fn copy_ready(&mut self, output: &mut [u8]) -> Result<PacketDrain, PacketInboxError> {
        if output.is_empty() {
            return Err(PacketInboxError::EmptyReadBuffer);
        }
        if self.closed {
            return Err(PacketInboxError::Closed);
        }
        self.advance_empty_packets()?;
        let Some(packet) = self.buffered.get_mut(&self.next_sequence) else {
            return Ok(PacketDrain::Pending);
        };
        let remaining = packet
            .payload
            .get(packet.offset..)
            .ok_or(PacketInboxError::InvariantViolation)?;
        let copied = remaining.len().min(output.len());
        let (dst, _) = output
            .split_at_mut_checked(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        let (src, _) = remaining
            .split_at_checked(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        dst.copy_from_slice(src);
        packet.offset += copied;
        self.buffered_bytes = self
            .buffered_bytes
            .checked_sub(copied)
            .ok_or(PacketInboxError::InvariantViolation)?;
        if packet.offset == packet.payload.len() {
            self.buffered.remove(&self.next_sequence);
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(PacketInboxError::SequenceExhausted)?;
            self.advance_empty_packets()?;
        }
        Ok(PacketDrain::Data(copied))
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.buffered.clear();
        self.digests.clear();
        self.buffered_bytes = 0;
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    #[must_use]
    pub fn buffered_packets(&self) -> usize {
        self.buffered.len()
    }

    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    fn advance_empty_packets(&mut self) -> Result<(), PacketInboxError> {
        loop {
            let empty = self
                .buffered
                .get(&self.next_sequence)
                .is_some_and(|packet| packet.offset == packet.payload.len());
            if !empty {
                return Ok(());
            }
            self.buffered.remove(&self.next_sequence);
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(PacketInboxError::SequenceExhausted)?;
        }
    }

    fn prune_digests(&mut self) -> Result<(), PacketInboxError> {
        while self.digests.len() > self.limits.dedup_capacity {
            let Some((&oldest, _)) = self.digests.first_key_value() else {
                return Err(PacketInboxError::InvariantViolation);
            };
            if oldest >= self.next_sequence {
                return Err(PacketInboxError::InvariantViolation);
            }
            self.digests.remove(&oldest);
        }
        Ok(())
    }
}

impl fmt::Debug for PacketInbox {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketInbox")
            .field("limits", &self.limits)
            .field("next_sequence", &self.next_sequence)
            .field("buffered_packets", &self.buffered.len())
            .field("buffered_bytes", &self.buffered_bytes)
            .field("tracked_sequences", &self.digests.len())
            .field("closed", &self.closed)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::*;

    fn limits(packets: usize, bytes: usize, payload: usize, tracked: usize) -> PacketInboxLimits {
        PacketInboxLimits::new(packets, bytes, payload, tracked).unwrap()
    }

    fn exact_response(packet: PacketReady) -> PacketProgress {
        let (inflight, attempt) = packet.begin();
        inflight.complete(PacketAttemptOutcome::Response {
            status: 200,
            ack: PacketAckHeader::Value(attempt.expected_ack()),
        })
    }

    fn next_permutation(values: &mut [u64]) -> bool {
        let Some(pivot) = (0..values.len().saturating_sub(1))
            .rev()
            .find(|&index| values[index] < values[index + 1])
        else {
            return false;
        };
        let successor = (pivot + 1..values.len())
            .rev()
            .find(|&index| values[pivot] < values[index])
            .expect("a permutation pivot must have a successor");
        values.swap(pivot, successor);
        values[pivot + 1..].reverse();
        true
    }

    #[test]
    fn sha256_matches_the_frozen_algorithm() {
        assert_eq!(
            packet_payload_digest(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn write_timeout_matches_v9d_floor_rate_and_cap() {
        let policy = PacketRetryPolicy::v9d();
        assert_eq!(policy.write_timeout(0), Duration::from_secs(15));
        assert_eq!(policy.write_timeout(32 * 1024 - 1), Duration::from_secs(15));
        assert_eq!(policy.write_timeout(32 * 1024), Duration::from_secs(16));
        assert_eq!(
            policy.write_timeout(100 * 1024 * 1024),
            Duration::from_mins(1)
        );
        assert_eq!(policy.response_timeout(), Duration::from_secs(15));
    }

    #[test]
    fn exact_ack_enables_only_future_packet_snapshots() {
        let scope = Arc::new(PacketAckScope::new());
        let first = PacketReady::new(Arc::clone(&scope), 0, b"first".to_vec()).unwrap();
        let second = PacketReady::new(Arc::clone(&scope), 1, b"second".to_vec()).unwrap();

        assert!(matches!(
            exact_response(first),
            PacketProgress::Delivered(PacketDelivery {
                mode: PacketDeliveryMode::ExactAck,
                ..
            })
        ));
        assert_eq!(scope.capability(), PacketAckCapability::Supported);

        let (inflight, _) = second.begin();
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::Ambiguous(
                AmbiguousPacketFailure::ConnectionLost
            )),
            PacketProgress::Failed(PacketSendError::AmbiguousWithoutCapability(
                AmbiguousPacketFailure::ConnectionLost
            ))
        ));

        let third = PacketReady::new(Arc::clone(&scope), 2, b"third".to_vec()).unwrap();
        let (inflight, _) = third.begin();
        match inflight.complete(PacketAttemptOutcome::Ambiguous(
            AmbiguousPacketFailure::ConnectionLost,
        )) {
            PacketProgress::Retry {
                after,
                cause: PacketRetryCause::Ambiguous(AmbiguousPacketFailure::ConnectionLost),
                ..
            } => assert_eq!(after, Duration::from_millis(200)),
            other => panic!("unexpected progress: {other:?}"),
        }
    }

    #[test]
    fn missing_ack_is_an_irreversible_scope_downgrade() {
        let scope = Arc::new(PacketAckScope::new());
        let packet = PacketReady::new(Arc::clone(&scope), 0, Vec::new()).unwrap();
        assert!(matches!(
            exact_response(packet),
            PacketProgress::Delivered(_)
        ));
        assert_eq!(scope.capability(), PacketAckCapability::Supported);

        let packet = PacketReady::new(Arc::clone(&scope), 1, Vec::new()).unwrap();
        let (inflight, _) = packet.begin();
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::Response {
                status: 200,
                ack: PacketAckHeader::Missing,
            }),
            PacketProgress::Delivered(PacketDelivery {
                mode: PacketDeliveryMode::LegacyWithoutAck,
                ..
            })
        ));
        assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);

        let packet = PacketReady::new(Arc::clone(&scope), 2, Vec::new()).unwrap();
        assert!(matches!(
            exact_response(packet),
            PacketProgress::Delivered(_)
        ));
        assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
    }

    #[test]
    fn missing_ack_wins_a_concurrent_positive_observation() {
        let scope = Arc::new(PacketAckScope::new());
        let barrier = Arc::new(Barrier::new(3));
        let positive_scope = Arc::clone(&scope);
        let positive_barrier = Arc::clone(&barrier);
        let positive = thread::spawn(move || {
            positive_barrier.wait();
            positive_scope.observe_exact_ack();
        });
        let negative_scope = Arc::clone(&scope);
        let negative_barrier = Arc::clone(&barrier);
        let negative = thread::spawn(move || {
            negative_barrier.wait();
            negative_scope.observe_missing_or_inconsistent_ack();
        });
        barrier.wait();
        positive.join().unwrap();
        negative.join().unwrap();
        assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
    }

    #[test]
    fn every_bounded_capability_evidence_sequence_is_monotonic() {
        for evidence_count in 0..=7 {
            for negative_mask in 0..(1u16 << evidence_count) {
                let scope = PacketAckScope::new();
                for index in 0..evidence_count {
                    if negative_mask & (1u16 << index) == 0 {
                        scope.observe_exact_ack();
                    } else {
                        scope.observe_missing_or_inconsistent_ack();
                    }
                }

                let expected = if evidence_count == 0 {
                    PacketAckCapability::Unknown
                } else if negative_mask == 0 {
                    PacketAckCapability::Supported
                } else {
                    PacketAckCapability::LegacyOrMixed
                };
                assert_eq!(
                    scope.capability(),
                    expected,
                    "count={evidence_count}, negative_mask={negative_mask:#09b}"
                );

                if expected == PacketAckCapability::LegacyOrMixed {
                    for _ in 0..4 {
                        scope.observe_exact_ack();
                        assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
                    }
                }
            }
        }
    }

    #[test]
    fn negative_evidence_revokes_an_ambiguous_retry() {
        let scope = Arc::new(PacketAckScope::new());
        let initial = PacketReady::new(Arc::clone(&scope), 0, Vec::new()).unwrap();
        assert!(matches!(
            exact_response(initial),
            PacketProgress::Delivered(_)
        ));
        let packet = PacketReady::new(Arc::clone(&scope), 1, Vec::new()).unwrap();
        let (inflight, _) = packet.begin();
        scope.observe_missing_or_inconsistent_ack();
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::Ambiguous(
                AmbiguousPacketFailure::Transport
            )),
            PacketProgress::Failed(PacketSendError::CapabilityRevoked(
                AmbiguousPacketFailure::Transport
            ))
        ));
    }

    #[test]
    fn preflight_failure_is_safe_for_legacy_but_stops_after_three_attempts() {
        let scope = Arc::new(PacketAckScope::new());
        let mut packet = PacketReady::new(scope, 0, b"stable".to_vec()).unwrap();
        let mut previous_payload: Option<Arc<[u8]>> = None;

        for (attempt_number, delay) in [(1, 200), (2, 400)] {
            let (inflight, attempt) = packet.begin();
            assert_eq!(attempt.attempt(), attempt_number);
            assert_eq!(
                attempt.parent(),
                if attempt_number == 1 {
                    PacketParent::Existing
                } else {
                    PacketParent::Fresh
                }
            );
            let payload = attempt.payload();
            if let Some(previous) = &previous_payload {
                assert!(Arc::ptr_eq(previous, &payload));
            }
            previous_payload = Some(payload);
            packet = match inflight.complete(PacketAttemptOutcome::PreflightUnavailable) {
                PacketProgress::Retry {
                    packet,
                    after,
                    cause: PacketRetryCause::PreflightUnavailable,
                } => {
                    assert_eq!(after, Duration::from_millis(delay));
                    packet
                }
                other => panic!("unexpected progress: {other:?}"),
            };
        }

        let (inflight, attempt) = packet.begin();
        assert_eq!(attempt.attempt(), 3);
        assert_eq!(attempt.parent(), PacketParent::Fresh);
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::PreflightUnavailable),
            PacketProgress::Failed(PacketSendError::AttemptsExhausted(
                PacketRetryCause::PreflightUnavailable
            ))
        ));
    }

    #[test]
    fn response_errors_never_retry_and_ack_mismatch_disables_scope() {
        let scope = Arc::new(PacketAckScope::new());
        let packet = PacketReady::new(Arc::clone(&scope), 7, Vec::new()).unwrap();
        let (inflight, _) = packet.begin();
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::Response {
                status: 503,
                ack: PacketAckHeader::Missing,
            }),
            PacketProgress::Failed(PacketSendError::BadStatus(503))
        ));
        assert_eq!(scope.capability(), PacketAckCapability::Unknown);

        let packet = PacketReady::new(Arc::clone(&scope), 8, Vec::new()).unwrap();
        let (inflight, _) = packet.begin();
        assert!(matches!(
            inflight.complete(PacketAttemptOutcome::Response {
                status: 200,
                ack: PacketAckHeader::Value(b"9"),
            }),
            PacketProgress::Failed(PacketSendError::AckMismatch)
        ));
        assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
    }

    #[test]
    fn inbox_reorders_and_supports_partial_reads() {
        let mut inbox = PacketInbox::new(limits(4, 64, 32, 8));
        assert_eq!(
            inbox.accept(1, b"world".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(inbox.buffered_packets(), 1);
        let mut output = [0u8; 3];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);

        assert_eq!(
            inbox.accept(0, b"hello".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(3));
        assert_eq!(&output, b"hel");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(2));
        assert_eq!(&output[..2], b"lo");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(3));
        assert_eq!(&output, b"wor");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(2));
        assert_eq!(&output[..2], b"ld");
        assert_eq!(inbox.next_sequence(), 2);
        assert_eq!(inbox.buffered_bytes(), 0);
    }

    #[test]
    fn inbox_preserves_bytes_across_arrival_and_read_interleavings() {
        let payloads = [
            b"abc".to_vec(),
            Vec::new(),
            b"d".to_vec(),
            b"efgh".to_vec(),
            b"ij".to_vec(),
        ];
        let expected = payloads.concat();
        let mut arrival_order = [0, 1, 2, 3, 4];

        loop {
            for chunk_size in 1..=7 {
                let mut inbox = PacketInbox::new(limits(5, 16, 4, 16));
                let mut delivered = Vec::new();
                let mut output = vec![0u8; chunk_size];

                for (arrival_index, sequence) in arrival_order.iter().copied().enumerate() {
                    let payload = payloads[usize::try_from(sequence).unwrap()].clone();
                    assert_eq!(
                        inbox.accept(sequence, payload.clone()).unwrap(),
                        PacketUpAccept::New
                    );

                    let snapshot = (
                        inbox.next_sequence(),
                        inbox.buffered_packets(),
                        inbox.buffered_bytes(),
                    );
                    let mut conflicting = payload.clone();
                    if conflicting.is_empty() {
                        conflicting.push(0xff);
                    } else {
                        conflicting[0] ^= 0xff;
                    }
                    assert_eq!(
                        inbox.accept(sequence, conflicting).unwrap_err(),
                        PacketInboxError::DuplicatePayloadConflict
                    );
                    assert_eq!(
                        (
                            inbox.next_sequence(),
                            inbox.buffered_packets(),
                            inbox.buffered_bytes(),
                        ),
                        snapshot
                    );
                    assert_eq!(
                        inbox.accept(sequence, payload).unwrap(),
                        PacketUpAccept::Duplicate
                    );

                    for _ in 0..(arrival_index % 3) {
                        match inbox.copy_ready(&mut output).unwrap() {
                            PacketDrain::Data(copied) => {
                                delivered.extend_from_slice(&output[..copied]);
                            }
                            PacketDrain::Pending => break,
                        }
                    }
                }

                while let PacketDrain::Data(copied) = inbox.copy_ready(&mut output).unwrap() {
                    delivered.extend_from_slice(&output[..copied]);
                }

                assert_eq!(delivered, expected, "arrival_order={arrival_order:?}");
                assert_eq!(inbox.next_sequence(), 5);
                assert_eq!(inbox.buffered_packets(), 0);
                assert_eq!(inbox.buffered_bytes(), 0);
            }

            if !next_permutation(&mut arrival_order) {
                break;
            }
        }
    }

    #[test]
    fn inbox_deduplicates_conflicts_and_eventually_accepts_stale_retries() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        assert_eq!(inbox.accept(0, b"a".to_vec()).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(0, b"a".to_vec()).unwrap(),
            PacketUpAccept::Duplicate
        );
        assert_eq!(
            inbox.accept(0, b"b".to_vec()).unwrap_err(),
            PacketInboxError::DuplicatePayloadConflict
        );
        let mut output = [0u8; 1];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(inbox.accept(1, b"b".to_vec()).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox
                .accept(0, b"different but already delivered".to_vec())
                .unwrap_err(),
            PacketInboxError::PayloadTooLarge {
                actual: 31,
                maximum: 8,
            }
        );
        assert_eq!(
            inbox.accept(0, b"z".to_vec()).unwrap(),
            PacketUpAccept::StaleDuplicate
        );
    }

    #[test]
    fn inbox_enforces_packet_byte_and_payload_budgets_without_partial_admission() {
        let mut inbox = PacketInbox::new(limits(2, 6, 4, 2));
        assert_eq!(inbox.accept(1, vec![1; 4]).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(2, vec![2; 3]).unwrap_err(),
            PacketInboxError::ByteBudgetExceeded
        );
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 4);
        assert_eq!(
            inbox.accept(2, vec![2; 5]).unwrap_err(),
            PacketInboxError::PayloadTooLarge {
                actual: 5,
                maximum: 4,
            }
        );
        assert_eq!(inbox.accept(2, vec![2; 2]).unwrap(), PacketUpAccept::New);
        assert_eq!(
            inbox.accept(3, Vec::new()).unwrap_err(),
            PacketInboxError::PacketBudgetExceeded
        );
    }

    #[test]
    fn inbox_accept_retaining_retries_budget_rejections_without_cloning_or_readmitting() {
        for (budget, offered_len, expected_error) in [
            (
                limits(1, 8, 8, 1),
                4,
                PacketInboxError::PacketBudgetExceeded,
            ),
            (limits(2, 6, 4, 2), 3, PacketInboxError::ByteBudgetExceeded),
        ] {
            let mut inbox = PacketInbox::new(budget);
            inbox.accept(0, vec![7; 4]).unwrap();
            let mut bytes = Vec::with_capacity(16);
            bytes.resize(offered_len, 8);
            let pointer = bytes.as_ptr();
            let capacity = bytes.capacity();
            let mut offered = Some(bytes);
            for _ in 0..2 {
                assert_eq!(inbox.accept_retaining(1, &mut offered), Err(expected_error));
                let retained = offered.as_ref().unwrap();
                assert_eq!(retained.as_ptr(), pointer);
                assert_eq!(retained.capacity(), capacity);
                assert_eq!(retained, &vec![8; offered_len]);
                assert_eq!(inbox.buffered_packets(), 1);
                assert_eq!(inbox.buffered_bytes(), 4);
                assert_eq!(inbox.next_sequence(), 0);
                assert!(!inbox.digests.contains_key(&1));
            }
            let mut output = [0; 4];
            assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(4));
            assert_eq!(output, [7; 4]);
            assert_eq!(
                inbox.accept_retaining(1, &mut offered).unwrap(),
                PacketUpAccept::New
            );
            assert!(offered.is_none());
            assert_eq!(inbox.buffered.get(&1).unwrap().payload.as_ptr(), pointer);
            assert_eq!(inbox.buffered_packets(), 1);
            assert_eq!(inbox.buffered_bytes(), offered_len);
            assert_eq!(
                inbox.copy_ready(&mut output).unwrap(),
                PacketDrain::Data(offered_len)
            );
            assert_eq!(&output[..offered_len], vec![8; offered_len]);
            assert_eq!(inbox.next_sequence(), 2);
            assert_eq!(inbox.buffered_packets(), 0);
            assert_eq!(inbox.buffered_bytes(), 0);
            assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);
        }
    }

    #[test]
    fn inbox_accept_retaining_keeps_dedup_and_stale_error_precedence() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        inbox.accept(0, b"a".to_vec()).unwrap();
        let original_pointer = inbox.buffered.get(&0).unwrap().payload.as_ptr();
        let mut duplicate = Some(b"a".to_vec());
        assert_eq!(
            inbox.accept_retaining(0, &mut duplicate).unwrap(),
            PacketUpAccept::Duplicate
        );
        assert!(duplicate.is_none());
        assert_eq!(
            inbox.buffered.get(&0).unwrap().payload.as_ptr(),
            original_pointer
        );
        let mut conflict = Some(b"b".to_vec());
        let conflict_pointer = conflict.as_ref().unwrap().as_ptr();
        assert_eq!(
            inbox.accept_retaining(0, &mut conflict),
            Err(PacketInboxError::DuplicatePayloadConflict)
        );
        assert_eq!(conflict.as_ref().unwrap().as_ptr(), conflict_pointer);
        assert_eq!(conflict.as_deref(), Some(b"b".as_slice()));
        let mut output = [0; 1];
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(output, *b"a");
        assert_eq!(
            inbox.accept_retaining(1, &mut conflict).unwrap(),
            PacketUpAccept::New
        );
        assert!(conflict.is_none());
        assert!(!inbox.digests.contains_key(&0));
        let mut stale = Some(b"z".to_vec());
        assert_eq!(
            inbox.accept_retaining(0, &mut stale).unwrap(),
            PacketUpAccept::StaleDuplicate
        );
        assert!(stale.is_none());
        // Size validation still precedes stale/duplicate handling and budgets.
        for sequence in [0, 1] {
            let mut oversized = Some(vec![9; 9]);
            assert_eq!(
                inbox.accept_retaining(sequence, &mut oversized),
                Err(PacketInboxError::PayloadTooLarge {
                    actual: 9,
                    maximum: 8,
                })
            );
            assert_eq!(oversized, Some(vec![9; 9]));
        }
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 1);
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Data(1));
        assert_eq!(output, *b"b");
        assert_eq!(inbox.copy_ready(&mut output).unwrap(), PacketDrain::Pending);
    }

    #[test]
    fn inbox_accept_retaining_none_and_precommit_errors_preserve_state() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        inbox.accept(0, b"live".to_vec()).unwrap();
        let original_pointer = inbox.buffered.get(&0).unwrap().payload.as_ptr();
        let original_digests = inbox.digests.clone();
        let mut missing = None;
        for sequence in [0, u64::MAX] {
            assert_eq!(
                inbox.accept_retaining(sequence, &mut missing),
                Err(PacketInboxError::InvariantViolation)
            );
            assert!(missing.is_none());
            assert_eq!(inbox.next_sequence(), 0);
            assert_eq!(inbox.buffered_packets(), 1);
            assert_eq!(inbox.buffered_bytes(), 4);
            assert_eq!(inbox.digests, original_digests);
            assert_eq!(
                inbox.buffered.get(&0).unwrap().payload.as_ptr(),
                original_pointer
            );
            assert_eq!(inbox.buffered.get(&0).unwrap().payload, b"live");
        }
        let mut oversized = Some(vec![9; 9]);
        let pointer = oversized.as_ref().unwrap().as_ptr();
        let capacity = oversized.as_ref().unwrap().capacity();
        assert_eq!(
            inbox.accept_retaining(u64::MAX, &mut oversized),
            Err(PacketInboxError::SequenceExhausted)
        );
        assert_eq!(oversized.as_ref().unwrap().as_ptr(), pointer);
        assert_eq!(oversized.as_ref().unwrap().capacity(), capacity);
        assert_eq!(inbox.buffered_bytes(), 4);
        inbox.close();
        assert_eq!(
            inbox.accept_retaining(u64::MAX, &mut oversized),
            Err(PacketInboxError::Closed)
        );
        assert_eq!(oversized.as_ref().unwrap().as_ptr(), pointer);
        assert_eq!(oversized, Some(vec![9; 9]));
        assert_eq!(
            inbox.accept_retaining(0, &mut missing),
            Err(PacketInboxError::InvariantViolation)
        );
        assert!(inbox.is_closed());
        assert_eq!(inbox.buffered_packets(), 0);
        assert_eq!(inbox.buffered_bytes(), 0);
    }

    #[test]
    fn inbox_accept_retaining_post_commit_invariant_consumes_input() {
        let mut inbox = PacketInbox::new(limits(1, 8, 8, 1));
        // Deliberately corrupt test-only history: an undelivered digest without
        // its queued packet makes pruning fail after the new packet commits.
        inbox.digests.insert(1, packet_payload_digest(b"orphan"));
        let mut offered = Some(b"a".to_vec());
        let pointer = offered.as_ref().unwrap().as_ptr();
        assert_eq!(
            inbox.accept_retaining(0, &mut offered),
            Err(PacketInboxError::InvariantViolation)
        );
        assert!(offered.is_none());
        assert_eq!(inbox.buffered_packets(), 1);
        assert_eq!(inbox.buffered_bytes(), 1);
        assert_eq!(inbox.buffered.get(&0).unwrap().payload.as_ptr(), pointer);
        assert_eq!(inbox.next_sequence(), 0);
    }

    #[test]
    fn empty_packets_advance_sequence_and_close_discards_state() {
        let mut inbox = PacketInbox::new(limits(2, 8, 8, 2));
        assert_eq!(inbox.accept(0, Vec::new()).unwrap(), PacketUpAccept::New);
        assert_eq!(inbox.next_sequence(), 1);
        assert_eq!(inbox.buffered_packets(), 0);
        inbox.accept(1, b"x".to_vec()).unwrap();
        inbox.close();
        assert!(inbox.is_closed());
        assert_eq!(inbox.buffered_packets(), 0);
        assert_eq!(inbox.buffered_bytes(), 0);
        assert_eq!(
            inbox.accept(2, Vec::new()).unwrap_err(),
            PacketInboxError::Closed
        );
        assert_eq!(
            inbox.copy_ready(&mut [0u8; 1]).unwrap_err(),
            PacketInboxError::Closed
        );
    }

    #[test]
    fn invalid_limits_and_sequence_wrap_are_rejected() {
        assert_eq!(
            PacketInboxLimits::new(0, 1, 1, 1).unwrap_err(),
            PacketLimitsError::ZeroLimit
        );
        assert_eq!(
            PacketInboxLimits::new(2, 1, 2, 2).unwrap_err(),
            PacketLimitsError::ByteBudgetTooSmall
        );
        assert_eq!(
            PacketInboxLimits::new(2, 2, 1, 1).unwrap_err(),
            PacketLimitsError::DedupBudgetTooSmall
        );
        assert_eq!(
            PacketInboxLimits::v9d_compatible(PACKET_ACK_MAX_TRACKED_SEQUENCES + 1, 1).unwrap_err(),
            PacketLimitsError::QueueExceedsDedupLimit
        );
        let scope = Arc::new(PacketAckScope::new());
        assert_eq!(
            PacketReady::new(scope, u64::MAX, Vec::new()).unwrap_err(),
            PacketSendError::SequenceExhausted
        );
        let mut inbox = PacketInbox::new(limits(1, 1, 1, 1));
        assert_eq!(
            inbox.accept(u64::MAX, Vec::new()).unwrap_err(),
            PacketInboxError::SequenceExhausted
        );
    }
}
