// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicU8, CancellationToken, DownlinkAttachFencing, DownlinkFrameError,
    DownlinkServerError, FencingEcho, GATEWAY_PENDING_WRITE_BYTES,
    GATEWAY_PENDING_WRITE_CALLS, H1ServerResponseStream, HeaderMap, HeaderName, Method,
    OwnedSemaphorePermit, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE,
    RELIABLE_DOWNLINK_REPLAY_BYTES, SESSION_PENDING_WRITE_CALLS, Semaphore, StatusCode, fmt,
    mpsc, watch,
};
#[cfg(any(test, feature = "test-support"))]
use super::{Duration, RELIABLE_DOWNLINK_RECOVERY_TIMEOUT};
use super::actor_core::ServerCommand;

/// Result of classifying a stream-down request at the XHTTP route boundary.
///
/// `Legacy` is deliberately not an error. The caller must preserve the
/// official raw stream-down path when the exact reliable capability is absent.
///
/// The fencing fields mirror the legacy Xray reliable-downlink safety
/// boundary: an initial request carries a fencing offer (no attempt), while a
/// resume carries one canonical non-zero attempt that the server echoes
/// unchanged. Attempt-less legacy initial/resume requests carry no echo; the
/// shared actor accepts them only until a valid attempt requires fencing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReliableDownlinkRequest {
    Legacy,
    InitialAttach {
        fencing_offer: bool,
    },
    ResumeAttach {
        resume_offset: u64,
        fencing_attempt: Option<u64>,
    },
    AckOnly {
        offset: u64,
    },
    Close,
}

impl ReliableDownlinkRequest {
    pub(super) fn attach_fencing(self) -> DownlinkAttachFencing {
        match self {
            Self::InitialAttach {
                fencing_offer: true,
            } => DownlinkAttachFencing::Offer,
            Self::ResumeAttach {
                fencing_attempt: Some(attempt),
                ..
            } => DownlinkAttachFencing::Attempt(attempt),
            _ => DownlinkAttachFencing::Legacy,
        }
    }

    /// Fencing evidence to echo on a successful streaming attach response.
    #[must_use]
    pub fn fencing_echo(&self) -> FencingEcho {
        match self {
            Self::InitialAttach { fencing_offer } => FencingEcho::from_offer(*fencing_offer),
            Self::ResumeAttach {
                fencing_attempt, ..
            } => FencingEcho::from_attempt(*fencing_attempt),
            Self::Legacy | Self::AckOnly { .. } | Self::Close => FencingEcho::None,
        }
    }
}

/// Malformed request that explicitly selected reliable-downlink version 1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReliableDownlinkRequestError {
    MalformedHeader(&'static str),
    ConflictingControls,
    MissingAck,
    InvalidAck,
    InvalidFencingAttemptCombination,
    InvalidFencingAttemptValue,
    FencingAttemptNotResume,
    FencingOfferOnResume,
}

impl fmt::Display for ReliableDownlinkRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader(name) => write!(formatter, "malformed {name} header"),
            Self::ConflictingControls => formatter.write_str("reliable-downlink controls conflict"),
            Self::MissingAck => formatter.write_str("reliable-downlink ACK is missing"),
            Self::InvalidAck => formatter.write_str("reliable-downlink ACK is invalid"),
            Self::InvalidFencingAttemptCombination => {
                formatter.write_str("invalid reliable-downlink fencing/attempt header combination")
            }
            Self::InvalidFencingAttemptValue => {
                formatter.write_str("invalid reliable-downlink attempt")
            }
            Self::FencingAttemptNotResume => {
                formatter.write_str("reliable-downlink fencing attempt without resume")
            }
            Self::FencingOfferOnResume => {
                formatter.write_str("reliable-downlink fencing offer on resume")
            }
        }
    }
}

impl std::error::Error for ReliableDownlinkRequestError {}

/// Classifies a request without consuming it or mutating session state.
///
/// The outer XHTTP router owns mode and packet-sequence parsing. Only a GET on
/// the stream-down route, with no packet-up sequence and the exact capability
/// value, can enter the reliable state machine. A non-empty session identifier
/// is required for an initial attach. Resume, ACK-only, and close controls stay
/// classified when the session is absent so the outer registry can return the
/// Xray-compatible status instead of misrouting them as stream-one. This keeps
/// official clients and sessionless initial GETs on the legacy path and
/// prevents a control-looking header from broadening reliable behavior into
/// packet-up or stream-up requests.
///
/// # Errors
///
/// Once exact capability was selected, duplicate, conflicting, malformed, or
/// incomplete control headers are rejected rather than interpreted loosely.
pub fn classify_reliable_downlink_request(
    method: &Method,
    headers: &HeaderMap,
    session_id_present: bool,
    packet_sequence_present: bool,
    reliable_allowed: bool,
) -> Result<ReliableDownlinkRequest, ReliableDownlinkRequestError> {
    if !reliable_allowed || method != Method::GET || packet_sequence_present {
        return Ok(ReliableDownlinkRequest::Legacy);
    }
    if !single_exact_header(
        headers,
        RELIABLE_DOWNLINK_HEADER_NAME,
        RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes(),
    )? {
        return Ok(ReliableDownlinkRequest::Legacy);
    }

    let ack_only = control_marker(headers, RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)?;
    let close = control_marker(headers, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)?;
    if ack_only && close {
        return Err(ReliableDownlinkRequestError::ConflictingControls);
    }
    // The fencing/attempt safety boundary is parsed for every request that
    // selected the exact reliable capability, mirroring the Go hub: an
    // attempt is only lawful on a resume, and a bare fencing offer is never
    // lawful on a resume.
    let fencing = parse_fencing_request(headers)?;
    if close {
        if fencing.attempt.is_some() {
            return Err(ReliableDownlinkRequestError::FencingAttemptNotResume);
        }
        return Ok(ReliableDownlinkRequest::Close);
    }
    let ack = parse_optional_ack(headers)?;
    if ack_only {
        if fencing.attempt.is_some() {
            return Err(ReliableDownlinkRequestError::FencingAttemptNotResume);
        }
        return ack
            .map(|offset| ReliableDownlinkRequest::AckOnly { offset })
            .ok_or(ReliableDownlinkRequestError::MissingAck);
    }
    Ok(if let Some(resume_offset) = ack {
        if fencing.offer {
            return Err(ReliableDownlinkRequestError::FencingOfferOnResume);
        }
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset,
            fencing_attempt: fencing.attempt,
        }
    } else {
        if fencing.attempt.is_some() {
            return Err(ReliableDownlinkRequestError::FencingAttemptNotResume);
        }
        if session_id_present {
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: fencing.offer,
            }
        } else {
            ReliableDownlinkRequest::Legacy
        }
    })
}

/// Parsed fencing/attempt safety-boundary state of one reliable request.
///
/// Mirrors the Go `parseReliableDownlinkFencingRequest`: an unknown fencing
/// value with no attempt is an ignorable future offer, while an attempt is
/// part of the safety boundary and therefore requires one exact fencing/1
/// header and one canonical, non-zero decimal attempt header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ReliableDownlinkFencingRequest {
    pub(super) offer: bool,
    pub(super) attempt: Option<u64>,
}

pub(super) fn parse_fencing_request(
    headers: &HeaderMap,
) -> Result<ReliableDownlinkFencingRequest, ReliableDownlinkRequestError> {
    let fencing_name = protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME);
    let attempt_name = protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME);
    let fencing_values: Vec<_> = headers.get_all(&fencing_name).iter().collect();
    let attempt_values: Vec<_> = headers.get_all(&attempt_name).iter().collect();

    if attempt_values.is_empty() {
        return Ok(ReliableDownlinkFencingRequest {
            offer: matches!(
                fencing_values.as_slice(),
                [fencing] if fencing.as_bytes() == RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes()
            ),
            attempt: None,
        });
    }
    let ([attempt_header], [fencing_header]) =
        (attempt_values.as_slice(), fencing_values.as_slice())
    else {
        return Err(ReliableDownlinkRequestError::InvalidFencingAttemptCombination);
    };
    if fencing_header.as_bytes() != RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes() {
        return Err(ReliableDownlinkRequestError::InvalidFencingAttemptCombination);
    }

    let raw = std::str::from_utf8(attempt_header.as_bytes())
        .map_err(|_| ReliableDownlinkRequestError::InvalidFencingAttemptValue)?;
    let attempt = raw
        .parse::<u64>()
        .ok()
        .filter(|attempt| *attempt != 0 && attempt.to_string() == raw)
        .ok_or(ReliableDownlinkRequestError::InvalidFencingAttemptValue)?;
    Ok(ReliableDownlinkFencingRequest {
        offer: false,
        attempt: Some(attempt),
    })
}

pub(super) fn single_exact_header(
    headers: &HeaderMap,
    name: &'static str,
    expected: &[u8],
) -> Result<bool, ReliableDownlinkRequestError> {
    let header_name = protocol_header(name);
    let mut values = headers.get_all(&header_name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) if value.as_bytes() == expected => Ok(true),
        (Some(_), Some(_)) => Err(ReliableDownlinkRequestError::MalformedHeader(name)),
        (None, _) | (Some(_), None) => Ok(false),
    }
}

pub(super) fn control_marker(
    headers: &HeaderMap,
    name: &'static str,
) -> Result<bool, ReliableDownlinkRequestError> {
    let header_name = protocol_header(name);
    let mut values = headers.get_all(&header_name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(false),
        (Some(value), None) if value.as_bytes() == RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes() => {
            Ok(true)
        }
        (Some(_), None | Some(_)) => Err(ReliableDownlinkRequestError::MalformedHeader(name)),
    }
}

/// # Errors
///
/// Returns `ReliableDownlinkRequestError` if validation, state transition, or transport execution fails.
pub fn parse_optional_ack(
    headers: &HeaderMap,
) -> Result<Option<u64>, ReliableDownlinkRequestError> {
    let name = protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME);
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => std::str::from_utf8(value.as_bytes())
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map(Some)
            .ok_or(ReliableDownlinkRequestError::InvalidAck),
        (Some(_), Some(_)) => Err(ReliableDownlinkRequestError::MalformedHeader(
            RELIABLE_DOWNLINK_ACK_HEADER_NAME,
        )),
    }
}

pub(super) fn protocol_header(name: &'static str) -> HeaderName {
    match name {
        RELIABLE_DOWNLINK_HEADER_NAME => HeaderName::from_static("x-xhttp-reliable-downlink"),
        RELIABLE_DOWNLINK_ACK_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-ack")
        }
        RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-ack-only")
        }
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-close")
        }
        RELIABLE_DOWNLINK_FENCING_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-fencing")
        }
        RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-attempt")
        }
        RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-ack-echo")
        }
        RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME => {
            HeaderName::from_static("x-xhttp-reliable-downlink-ack-applied")
        }
        other => HeaderName::from_bytes(other.as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static("x-xhttp-reliable-downlink")),
    }
}

/// Response-header policy selected by the outer XHTTP configuration adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReliableDownlinkH2Policy {
    pub(super) include_sse_content_type: bool,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) recovery_timeout: Duration,
}

impl ReliableDownlinkH2Policy {
    #[must_use]
    pub const fn new(include_sse_content_type: bool) -> Self {
        Self {
            include_sse_content_type,
            #[cfg(any(test, feature = "test-support"))]
            recovery_timeout: RELIABLE_DOWNLINK_RECOVERY_TIMEOUT,
        }
    }

    #[must_use]
    pub const fn include_sse_content_type(self) -> bool {
        self.include_sse_content_type
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn with_recovery_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.recovery_timeout = timeout;
        self
    }
}

impl Default for ReliableDownlinkH2Policy {
    fn default() -> Self {
        Self::new(true)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReliableDownlinkH2Outcome {
    Streaming,
    Control(StatusCode),
    Rejected(StatusCode),
}

/// Prepared H1 response body for one initial or resume attach. The body owns
/// the bounded transport queue; dropping it is observable as physical sink
/// loss by the logical reliable-downlink actor.
pub struct ReliableDownlinkH1Attach {
    pub(super) body: H1ServerResponseStream,
    pub(super) applied_offset: Option<u64>,
}

#[derive(Clone, Copy)]
pub enum ReliableDownlinkH1Staging {
    /// Existing event-pump semantics, including the H3 response pump.
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h3"))]
    Queued,
    /// The actual H1 writer must flush all staging bytes before publication.
    WriterComplete,
}

impl ReliableDownlinkH1Attach {
    #[must_use]
    pub fn into_parts(self) -> (H1ServerResponseStream, Option<u64>) {
        (self.body, self.applied_offset)
    }
}

/// Final lifecycle state of one reliable-downlink session actor.
///
/// The outer session registry uses this signal to remove exactly the actor
/// generation that stopped. It never infers logical liveness from an H2
/// stream handle or from a failed command send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReliableDownlinkServerTermination {
    Closed,
    RecoveryExpired,
    Cancelled,
    HandlesDropped,
    AttachRejectedWithoutSink,
    InvariantViolation,
    ActorUnavailable,
}

#[derive(Debug)]
pub enum RealityH2ReliableDownlinkServerError {
    NoTokioRuntime,
    NotReliableRequest,
    Cancelled,
    ActorUnavailable,
    ResponseBuild(http::Error),
    H2(h2::Error),
    /// A finite ACK/Close response could not send its original headers.
    /// The request owner may still obtain the precise reset origin from its
    /// original receive stream; this variant alone is not cancellation proof.
    ControlResponse(h2::Error),
    AttachTimeout,
    CloseTimeout,
    WriteTimeout,
    State(DownlinkServerError),
    Frame(DownlinkFrameError),
    SinkUnavailable,
    InvariantViolation,
}

impl fmt::Display for RealityH2ReliableDownlinkServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokioRuntime => formatter.write_str("no Tokio runtime is active"),
            Self::NotReliableRequest => formatter.write_str("request belongs to legacy XHTTP"),
            Self::Cancelled => formatter.write_str("reliable-downlink server was cancelled"),
            Self::ActorUnavailable => formatter.write_str("reliable-downlink actor is unavailable"),
            Self::ResponseBuild(error) => write!(formatter, "failed to build H2 response: {error}"),
            Self::H2(error) => write!(formatter, "H2 reliable-downlink failure: {error}"),
            Self::ControlResponse(error) => {
                write!(formatter, "H2 finite control response failure: {error}")
            }
            Self::AttachTimeout => {
                formatter.write_str("reliable-downlink attach staging timed out")
            }
            Self::CloseTimeout => formatter.write_str("reliable-downlink close drain timed out"),
            Self::WriteTimeout => formatter.write_str("reliable-downlink write ticket timed out"),
            Self::State(error) => write!(formatter, "reliable-downlink state failure: {error}"),
            Self::Frame(error) => write!(formatter, "reliable-downlink frame failure: {error}"),
            Self::SinkUnavailable => formatter.write_str("reliable-downlink sink is unavailable"),
            Self::InvariantViolation => {
                formatter.write_str("reliable-downlink adapter invariant violated")
            }
        }
    }
}

impl std::error::Error for RealityH2ReliableDownlinkServerError {}

impl RealityH2ReliableDownlinkServerError {
    /// Only used around a finite control response's original send helper.
    /// Construction, actor and state errors retain their original categories.
    #[must_use]
    pub fn for_control_response(self) -> Self {
        match self {
            Self::H2(error) => Self::ControlResponse(error),
            error => error,
        }
    }
}

impl From<DownlinkServerError> for RealityH2ReliableDownlinkServerError {
    fn from(error: DownlinkServerError) -> Self {
        Self::State(error)
    }
}

impl From<DownlinkFrameError> for RealityH2ReliableDownlinkServerError {
    fn from(error: DownlinkFrameError) -> Self {
        Self::Frame(error)
    }
}

/// Cloneable handle to the single-owner H2 reliable-downlink session actor.
///
/// The actor is the only owner of replay state and the active physical H2
/// sink. This prevents application writes, ACK trimming, replacement attaches,
/// and recovery expiry from observing partially committed sink transitions.
#[derive(Clone)]
pub struct RealityH2ReliableDownlinkServer {
    pub(super) commands: mpsc::Sender<ServerCommand>,
    pub(super) cancellation: CancellationToken,
    pub(super) shutdown: CancellationToken,
    pub(super) policy: ReliableDownlinkH2Policy,
    pub(super) termination: watch::Receiver<Option<ReliableDownlinkServerTermination>>,
    pub(super) close_failures: Arc<AtomicU8>,
    pub(super) session_write_budget: ReliableDownlinkWriteBudget,
    pub(super) gateway_write_budget: ReliableDownlinkWriteBudget,
}

#[derive(Clone)]
pub struct ReliableDownlinkWriteBudget {
    pub(super) calls: Arc<Semaphore>,
    pub(super) bytes: Arc<Semaphore>,
}

impl ReliableDownlinkWriteBudget {
    #[must_use]
    pub fn gateway() -> Self {
        Self {
            calls: Arc::new(Semaphore::new(GATEWAY_PENDING_WRITE_CALLS)),
            bytes: Arc::new(Semaphore::new(GATEWAY_PENDING_WRITE_BYTES)),
        }
    }

    pub(super) fn session() -> Self {
        Self {
            calls: Arc::new(Semaphore::new(SESSION_PENDING_WRITE_CALLS)),
            bytes: Arc::new(Semaphore::new(RELIABLE_DOWNLINK_REPLAY_BYTES)),
        }
    }
}

pub(super) struct ReliableDownlinkWritePermits {
    pub(super) _session_call: OwnedSemaphorePermit,
    pub(super) _gateway_call: OwnedSemaphorePermit,
    pub(super) _session_bytes: OwnedSemaphorePermit,
    pub(super) _gateway_bytes: OwnedSemaphorePermit,
}

