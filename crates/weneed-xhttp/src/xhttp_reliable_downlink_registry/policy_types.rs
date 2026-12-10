// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicU64, Bytes, CancellationToken, ClientPrincipalIdentity, Condvar,
    DEFAULT_APPLICATION_TRANSITION_TIMEOUT, DEFAULT_MAX_PENDING_APPLICATION_ATTACHES,
    DEFAULT_MAX_RELIABLE_DOWNLINK_SESSIONS_NZ,
    DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES_NZ, DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES,
    Duration, H1ServerResponseStream, Handle, HashMap, HeaderMap, Instant, LegacySessionControl,
    LegacyUploadReader, ListenerByteBudget, Method, Mutex, NonZeroU64, NonZeroUsize,
    PacketInboxLimits, PacketUpAccept, PacketUpServerError, PacketUpServerInbox,
    PacketUpServerReader, RealityH2ReliableDownlinkServer, RealityH2ReliableDownlinkServerError,
    ReliableDownlinkH2Outcome, ReliableDownlinkH2Policy, ReliableDownlinkWriteBudget,
    RetiredSessionTombstones, SendResponse, StatusCode, Weak, fmt, io,
};

#[cfg(any(feature = "experimental-h3", any(test, feature = "test-support")))]
pub(super) struct ClosingRegistryActors {
    pub(super) servers: Vec<RealityH2ReliableDownlinkServer>,
    pub(super) completed: bool,
}

#[cfg(any(feature = "experimental-h3", any(test, feature = "test-support")))]
impl Drop for ClosingRegistryActors {
    fn drop(&mut self) {
        if !self.completed {
            for server in &self.servers {
                server.abort();
            }
        }
    }
}

/// Internal upload and pending-session policy for a unified H2 XHTTP session.
///
/// The packet limits are supplied by the validated XHTTP runtime. The
/// transition timeout bounds both the wait for a first stream-down attach and
/// the final handoff of a successfully attached session to the application.
/// Neither value extends the official JSON or wire protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH2ApplicationPolicy {
    pub(super) packet_limits: PacketInboxLimits,
    pub(super) application_transition_timeout: Duration,
    pub(super) max_pending_application_attaches: NonZeroUsize,
}

impl XhttpH2ApplicationPolicy {
    /// Creates a policy with an already validated packet budget.
    ///
    /// # Errors
    ///
    /// Returns an error when the application transition timeout is zero or cannot
    /// be represented by the platform monotonic clock.
    pub fn new(
        packet_limits: PacketInboxLimits,
        application_transition_timeout: Duration,
    ) -> Result<Self, XhttpH2ApplicationPolicyError> {
        if application_transition_timeout.is_zero() {
            return Err(XhttpH2ApplicationPolicyError::ZeroApplicationTransitionTimeout);
        }
        if Instant::now()
            .checked_add(application_transition_timeout)
            .is_none()
        {
            return Err(XhttpH2ApplicationPolicyError::ApplicationTransitionTimeoutOutOfRange);
        }
        Ok(Self {
            packet_limits,
            application_transition_timeout,
            max_pending_application_attaches: DEFAULT_MAX_PENDING_APPLICATION_ATTACHES,
        })
    }

    /// Replaces the internal limit for simultaneous first-application attach
    /// attempts. This is an execution budget, not a wire or JSON setting.
    #[must_use]
    pub const fn with_max_pending_application_attaches(mut self, limit: NonZeroUsize) -> Self {
        self.max_pending_application_attaches = limit;
        self
    }

    #[must_use]
    pub const fn packet_limits(self) -> PacketInboxLimits {
        self.packet_limits
    }

    #[must_use]
    pub const fn application_transition_timeout(self) -> Duration {
        self.application_transition_timeout
    }

    #[must_use]
    pub const fn max_pending_application_attaches(self) -> usize {
        self.max_pending_application_attaches.get()
    }
}

impl Default for XhttpH2ApplicationPolicy {
    fn default() -> Self {
        Self {
            packet_limits: PacketInboxLimits::v9d_default(),
            application_transition_timeout: DEFAULT_APPLICATION_TRANSITION_TIMEOUT,
            max_pending_application_attaches: DEFAULT_MAX_PENDING_APPLICATION_ATTACHES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2ApplicationPolicyError {
    ZeroApplicationTransitionTimeout,
    ApplicationTransitionTimeoutOutOfRange,
}

impl fmt::Display for XhttpH2ApplicationPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroApplicationTransitionTimeout => {
                formatter.write_str("XHTTP application transition timeout must be non-zero")
            }
            Self::ApplicationTransitionTimeoutOutOfRange => formatter.write_str(
                "XHTTP application transition timeout exceeds the monotonic clock range",
            ),
        }
    }
}

impl std::error::Error for XhttpH2ApplicationPolicyError {}

/// Internal resource boundary for the reliable-downlink session registry.
///
/// This is deliberately not an Xray configuration surface. The future public
/// runtime composes it with its own listener-wide execution budget instead of
/// silently extending the official JSON schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReliableDownlinkRegistryPolicy {
    pub(super) max_sessions: NonZeroUsize,
    pub(super) max_session_id_bytes: NonZeroUsize,
    pub(super) max_pending_sessions: Option<NonZeroUsize>,
    pub(super) max_buffered_bytes: Option<NonZeroU64>,
    pub(super) reject_buffer_overflow_immediately: bool,
    pub(super) max_retired_tombstones: usize,
    pub(super) tombstone_ttl: Option<Duration>,
}

impl ReliableDownlinkRegistryPolicy {
    #[must_use]
    pub const fn new(max_sessions: NonZeroUsize, max_session_id_bytes: NonZeroUsize) -> Self {
        Self {
            max_sessions,
            max_session_id_bytes,
            max_pending_sessions: None,
            max_buffered_bytes: None,
            reject_buffer_overflow_immediately: false,
            max_retired_tombstones: DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES,
            tombstone_ttl: None,
        }
    }

    #[must_use]
    pub const fn with_max_retired_tombstones(mut self, max_tombstones: usize) -> Self {
        self.max_retired_tombstones = max_tombstones;
        self
    }

    #[must_use]
    pub const fn with_tombstone_ttl(mut self, ttl: Duration) -> Self {
        self.tombstone_ttl = Some(ttl);
        self
    }

    #[must_use]
    pub const fn with_max_pending_sessions(mut self, max_pending: Option<NonZeroUsize>) -> Self {
        self.max_pending_sessions = max_pending;
        self
    }

    #[must_use]
    pub const fn with_max_buffered_bytes(mut self, max_buffered: Option<NonZeroU64>) -> Self {
        self.max_buffered_bytes = max_buffered;
        self
    }

    #[must_use]
    pub const fn with_reject_buffer_overflow_immediately(mut self, reject: bool) -> Self {
        self.reject_buffer_overflow_immediately = reject;
        self
    }

    #[must_use]
    pub const fn max_sessions(self) -> usize {
        self.max_sessions.get()
    }

    #[must_use]
    pub const fn max_sessions_nonzero(self) -> NonZeroUsize {
        self.max_sessions
    }

    #[must_use]
    pub const fn max_session_id_bytes(self) -> usize {
        self.max_session_id_bytes.get()
    }

    #[must_use]
    pub const fn max_pending_sessions(self) -> Option<usize> {
        match self.max_pending_sessions {
            Some(v) => Some(v.get()),
            None => None,
        }
    }

    #[must_use]
    pub const fn max_buffered_bytes(self) -> Option<u64> {
        match self.max_buffered_bytes {
            Some(v) => Some(v.get()),
            None => None,
        }
    }

    #[must_use]
    pub const fn reject_buffer_overflow_immediately(self) -> bool {
        self.reject_buffer_overflow_immediately
    }
}

#[must_use]
pub fn xhttp_registry_and_transition_policy(
    plan: &weneed_config_adapter::XhttpPlan,
    fallback_max_sessions: NonZeroUsize,
) -> (ReliableDownlinkRegistryPolicy, Duration) {
    let max_session_id_bytes = DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES_NZ;
    let Some(lim) = plan.native_inbound_limits() else {
        return (
            ReliableDownlinkRegistryPolicy::new(fallback_max_sessions, max_session_id_bytes),
            DEFAULT_APPLICATION_TRANSITION_TIMEOUT,
        );
    };
    let max_sessions = lim
        .max_sessions
        .and_then(|v| NonZeroUsize::new(usize::try_from(v.get()).unwrap_or(usize::MAX)))
        .unwrap_or(fallback_max_sessions);
    let max_pending = NonZeroUsize::new(
        usize::try_from(lim.max_pending_sessions.get())
            .unwrap_or(usize::MAX)
            .max(1),
    );
    let policy = ReliableDownlinkRegistryPolicy::new(max_sessions, max_session_id_bytes)
        .with_max_pending_sessions(max_pending)
        .with_max_buffered_bytes(Some(lim.max_buffered_bytes))
        .with_reject_buffer_overflow_immediately(true);
    let transition = Duration::from_secs(u64::from(lim.pending_timeout_secs.get()));
    (policy, transition)
}

impl Default for ReliableDownlinkRegistryPolicy {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_RELIABLE_DOWNLINK_SESSIONS_NZ,
            DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES_NZ,
        )
    }
}

/// Result of routing one H2 request at the outer XHTTP boundary.
///
/// A legacy result returns the untouched H2 responder to the caller. This is
/// the compatibility firewall that prevents an absent capability header from
/// being consumed by the reliable-downlink implementation.
pub enum ReliableDownlinkH2Route {
    Legacy(SendResponse<Bytes>),
    Handled(ReliableDownlinkH2Outcome),
}

pub enum ReliableDownlinkH1Route {
    Legacy,
    Handled(ReliableDownlinkH1Response),
}

pub struct ReliableDownlinkH1Response {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Option<H1ServerResponseStream>,
}

impl ReliableDownlinkH1Response {
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, Option<H1ServerResponseStream>) {
        (self.status, self.headers, self.body)
    }
}

/// Outer-envelope state needed while routing one reliable H2 request.
///
/// This remains crate-private because host/padding validation and response
/// decoration belong to the future public XHTTP listener rather than the
/// reliable-downlink registry itself.
#[derive(Clone, Copy)]
pub struct ReliableDownlinkH2RouteContext<'a> {
    pub method: &'a Method,
    pub request_headers: &'a HeaderMap,
    pub session_id: Option<&'a str>,
    pub packet_sequence_present: bool,
    pub reliable_allowed: bool,
    pub response_headers: &'a HeaderMap,
}

impl ReliableDownlinkH2Route {
    #[must_use]
    pub fn into_legacy(self) -> Option<SendResponse<Bytes>> {
        match self {
            Self::Legacy(respond) => Some(respond),
            Self::Handled(_) => None,
        }
    }

    #[must_use]
    pub const fn handled(&self) -> Option<ReliableDownlinkH2Outcome> {
        match self {
            Self::Legacy(_) => None,
            Self::Handled(outcome) => Some(*outcome),
        }
    }
}

/// Non-failing result of applying a packet-up piggyback downlink ACK.
///
/// Every non-applied result is intentionally advisory: legacy Xray never turns an
/// upload into a failure because its optional downlink ACK was absent, stale,
/// malformed, or raced session teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpDownlinkAckOutcome {
    Absent,
    NoSession,
    Malformed,
    Applied(u64),
    Rejected,
}

/// Successful packet-up admission and its advisory downlink ACK result.
///
/// `accepted` is the upload ACK barrier. The optional downlink ACK is reported
/// separately because it must never turn an admitted upload into a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketUpAdmission {
    pub(super) accepted: PacketUpAccept,
    pub(super) downlink_ack: PacketUpDownlinkAckOutcome,
}

impl PacketUpAdmission {
    #[must_use]
    pub const fn accepted(self) -> PacketUpAccept {
        self.accepted
    }

    #[must_use]
    pub const fn downlink_ack(self) -> PacketUpDownlinkAckOutcome {
        self.downlink_ack
    }
}

#[derive(Debug)]
pub enum RealityH2ReliableDownlinkRegistryError {
    NoTokioRuntime,
    ApplicationPolicy(XhttpH2ApplicationPolicyError),
    InvalidSessionId,
    SessionCapacityExceeded,
    SessionNotFound,
    ApplicationNotReady,
    ApplicationAlreadyTaken,
    ApplicationConflict,
    ApplicationClosed,
    UploadSourceConflict,
    DuplicateStreamUp,
    ClientAuthForbidden,
    PacketUp(PacketUpServerError),
    Server(RealityH2ReliableDownlinkServerError),
}

impl fmt::Display for RealityH2ReliableDownlinkRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokioRuntime => formatter.write_str("no Tokio runtime is active"),
            Self::ApplicationPolicy(error) => {
                write!(formatter, "invalid XHTTP application policy: {error}")
            }
            Self::InvalidSessionId => formatter.write_str("XHTTP session ID is invalid"),
            Self::SessionCapacityExceeded => {
                formatter.write_str("XHTTP session registry capacity is exhausted")
            }
            Self::SessionNotFound => formatter.write_str("reliable-downlink session was not found"),
            Self::ApplicationNotReady => {
                formatter.write_str("XHTTP application session is not ready")
            }
            Self::ApplicationAlreadyTaken => {
                formatter.write_str("XHTTP application session was already taken")
            }
            Self::ApplicationConflict => {
                formatter.write_str("XHTTP application mode conflicts with the existing session")
            }
            Self::ApplicationClosed => formatter.write_str("XHTTP application session is closed"),
            Self::UploadSourceConflict => {
                formatter.write_str("XHTTP upload source conflicts with the existing session")
            }
            Self::DuplicateStreamUp => {
                formatter.write_str("XHTTP stream-up source is already registered")
            }
            Self::ClientAuthForbidden => {
                formatter.write_str("XHTTP session rejected by mTLS generation or principal policy")
            }
            Self::PacketUp(error) => write!(formatter, "packet-up admission failure: {error}"),
            Self::Server(error) => write!(formatter, "reliable-downlink server failure: {error}"),
        }
    }
}

impl std::error::Error for RealityH2ReliableDownlinkRegistryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ApplicationPolicy(error) => Some(error),
            Self::PacketUp(error) => Some(error),
            Self::Server(error) => Some(error),
            Self::NoTokioRuntime
            | Self::InvalidSessionId
            | Self::SessionCapacityExceeded
            | Self::SessionNotFound
            | Self::ApplicationNotReady
            | Self::ApplicationAlreadyTaken
            | Self::ApplicationConflict
            | Self::ApplicationClosed
            | Self::UploadSourceConflict
            | Self::DuplicateStreamUp
            | Self::ClientAuthForbidden => None,
        }
    }
}

impl From<XhttpH2ApplicationPolicyError> for RealityH2ReliableDownlinkRegistryError {
    fn from(error: XhttpH2ApplicationPolicyError) -> Self {
        Self::ApplicationPolicy(error)
    }
}

impl From<RealityH2ReliableDownlinkServerError> for RealityH2ReliableDownlinkRegistryError {
    fn from(error: RealityH2ReliableDownlinkServerError) -> Self {
        Self::Server(error)
    }
}

impl From<PacketUpServerError> for RealityH2ReliableDownlinkRegistryError {
    fn from(error: PacketUpServerError) -> Self {
        Self::PacketUp(error)
    }
}

/// Identity-safe outer registry for H2 reliable-downlink logical sessions.
///
/// The map owns handles, never replay state. Each entry's actor remains the
/// sole owner of replay, ACK trim, active sink, and recovery generations.
/// Removal compares the exact `Arc` generation so a delayed close or expiry
/// callback cannot delete a newer session that reused the same textual ID.
#[derive(Clone)]
pub struct RealityH2ReliableDownlinkRegistry {
    pub(super) inner: Arc<RegistryInner>,
}

pub(super) struct RegistryInner {
    pub(super) runtime: Handle,
    pub(super) cancellation: CancellationToken,
    pub(super) h2_policy: ReliableDownlinkH2Policy,
    pub(super) registry_policy: ReliableDownlinkRegistryPolicy,
    pub(super) application_policy: XhttpH2ApplicationPolicy,
    pub(super) write_budget: ReliableDownlinkWriteBudget,
    pub(super) listener_budget: Option<ListenerByteBudget>,
    pub(super) registry: Mutex<RegistryState>,
}

pub(super) struct RegistryState {
    pub(super) closed: bool,
    pub(super) pending_sessions: usize,
    pub(super) sessions: HashMap<String, Arc<RegistrySession>>,
    /// Lazily allocated ONLY when an old-generation session closes after `serverClientAuthGen` rotation.
    /// Strictly 0 bytes allocated when no auth rotation has occurred.
    pub(super) retired_tombstones: Option<RetiredSessionTombstones>,
    pub(super) latest_auth_gen: u64,
}

pub(super) struct RegistrySession {
    pub(super) registry: Weak<RegistryInner>,
    pub(super) pending_quota_held: AtomicBool,
    pub(super) enforce_full_pairing_deadline: bool,
    pub(super) slot_auth_gen: u64,
    pub(super) slot_principal: Option<ClientPrincipalIdentity>,
    pub(super) slot_auth_gen_handle: Option<Arc<AtomicU64>>,
    pub(super) server: Mutex<Option<RealityH2ReliableDownlinkServer>>,
    pub(super) packet_upload: PacketUpServerInbox,
    pub(super) transition: Arc<RegistryTransition>,
    pub(super) legacy_control: LegacySessionControl,
}

pub(super) struct RegistryTransition {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) identity84: u64,
    pub(super) state: Mutex<RegistrySessionState>,
    pub(super) selected: Condvar,
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub(super) selected_async: tokio::sync::Notify,
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub(super) cancellation: CancellationToken,
}

impl RegistryTransition {
    pub(super) fn notify_readers(&self) {
        self.selected.notify_all();
        #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
        self.selected_async.notify_waiters();
    }
}

pub(super) struct RegistrySessionState {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) closed84: Option<crate::core_remote_remaining84::Closed>,
    pub(super) downlink_paired: bool,
    pub(super) uplink_anchored: bool,
    pub(super) application: RegistryApplicationState,
    pub(super) upload: RegistryUploadState,
}

pub(super) struct RegistryUploadState {
    pub(super) source: RegistryUploadSource,
    pub(super) packet_reader: Option<PacketUpServerReader>,
    pub(super) stream_reader: Option<LegacyUploadReader>,
    pub(super) reader_taken: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RegistryUploadSource {
    Unresolved,
    Packet,
    Stream,
    Closed,
}

pub(super) struct RegistryApplicationState {
    pub(super) phase: RegistryApplicationPhase,
    pub(super) pending_attaches: usize,
    pub(super) max_pending_attaches: usize,
    pub(super) pending_deadline: Instant,
    #[cfg(feature = "experimental-h1-async")]
    pub(super) ready_at: Option<Instant>,
    #[cfg(feature = "experimental-h1-async")]
    pub(super) claimed_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RegistryApplicationPhase {
    Pending,
    ReliableReady,
    ReliableTaken,
    LegacyTaken,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BeginApplicationAttachError {
    Closed,
    Capacity,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FinishApplicationAttach {
    None,
    Ready,
    Retire,
}

#[derive(Debug)]
pub(super) enum SessionAdmissionError {
    Closed,
    Capacity,
    AuthForbidden,
    ApplicationPolicy(XhttpH2ApplicationPolicyError),
    PacketUp(PacketUpServerError),
}

pub(super) struct PendingApplicationAttach {
    pub(super) runtime: Handle,
    pub(super) registry: Weak<RegistryInner>,
    pub(super) session_id: String,
    pub(super) session: Arc<RegistrySession>,
    pub(super) handoff_timeout: Duration,
    pub(super) active: bool,
}

/// One identity-bound bidirectional XHTTP application session.
///
/// The blocking reader drains ordered packet-up payloads. Downlink writes are
/// asynchronous and go through the single-owner reliable-downlink actor.
/// Dropping this value closes only the exact registry generation it owns.
pub struct XhttpH2ApplicationSession {
    pub(super) runtime: Handle,
    pub(super) registry: Weak<RegistryInner>,
    pub(super) session_id: String,
    pub(super) session: Arc<RegistrySession>,
    pub(super) server: RealityH2ReliableDownlinkServer,
    pub(super) reader: Option<XhttpH2UnifiedUploadReader>,
    pub(super) closed: bool,
}

/// Cloneable downlink side of an identity-bound application session.
///
/// The unique application session initially owns the lifecycle. This handle
/// exists so a blocking upload reader can be moved to one worker while an
/// asynchronous application task writes downlink bytes concurrently. It may
/// also retire the exact generation when the downlink direction terminates
/// first. Dropping the handle never keeps the logical session open by itself.
#[derive(Clone)]
pub struct XhttpH2ApplicationDownlink {
    pub(super) registry: Weak<RegistryInner>,
    pub(super) session_id: String,
    pub(super) session: Arc<RegistrySession>,
    pub(super) server: RealityH2ReliableDownlinkServer,
}

/// Blocking upload reader shared by ordinary and reliable H2 applications.
///
/// The first valid packet-up POST or stream-up request selects the source.
/// Before that point a downlink-first application blocks without guessing the
/// future upload mode. EOF and errors remain sticky after first observation.
pub struct XhttpH2UnifiedUploadReader {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) trace84: Arc<crate::core_remote_remaining84::ReaderTrace>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) selected_closed84: Option<crate::core_remote_remaining84::Closed>,
    pub(super) transition: Arc<RegistryTransition>,
    pub(super) reader: Option<RegistrySelectedUploadReader>,
    pub(super) terminal: Option<RegistryUploadTerminal>,
}

pub(super) enum RegistrySelectedUploadReader {
    Packet(PacketUpServerReader),
    Stream(LegacyUploadReader),
}

#[derive(Clone)]
pub(super) enum RegistryUploadTerminal {
    Eof,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    ClosedEof84(crate::core_remote_remaining84::Closed),
    Error {
        kind: io::ErrorKind,
        message: Box<str>,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        preserved84: Option<crate::core_remote_remaining84::PreservedIo>,
    },
}

/// Exact-generation lease used by official stream-up/stream-down request
/// guards. Cancelling it cannot remove a replacement with the same textual ID.
#[derive(Clone)]
pub struct XhttpH2LegacySessionLease {
    pub(super) registry: Weak<RegistryInner>,
    pub(super) session_id: String,
    pub(super) session: Arc<RegistrySession>,
}

pub struct XhttpH2LegacyApplicationBinding {
    pub upload: XhttpH2UnifiedUploadReader,
    pub control: LegacySessionControl,
    pub lease: XhttpH2LegacySessionLease,
}

