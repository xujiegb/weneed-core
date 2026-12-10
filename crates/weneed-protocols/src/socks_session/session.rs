// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::SocksInboundPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::SocksReplyCode;

use super::relay::{SocksRelayProgress, relay_tcp};
use super::reply_abort::{
    FlowControl, SyncRelayPolicyState, connect_rejection_code, write_connect_reply,
};
use super::{
    SocksRelayDirection, SocksRelayOperation, SocksSessionError, SocksSessionTermination,
};
use crate::connection_policy::EffectiveStreamTimeouts;
#[cfg(feature = "experimental-h1-async-client")]
use crate::h1_client_diagnostics::{
    SocksFrontendObservation, SocksFrontendPhase, SyncH1RelayContext,
};
#[cfg(not(feature = "experimental-h1-async-client"))]
use crate::socks_handshake::perform_socks_handshake_with_clock;
use crate::socks_handshake::SocksReplyVersion;
use crate::{
    PendingSocksConnect, SocksHandshakeError, SocksHandshakeIoError, SocksHandshakePolicy,
    TcpDispatchError, TcpDispatchOutcome,
};

/// Location of the first recorded hard relay I/O error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksRelayIoStage {
    InitialTimeout,
    InitialWrite,
    ReadTimeout,
    WriteTimeout,
    Read,
    Write,
    CloseWrite,
    FinalClientShutdown,
}

/// First hard error to initialize this relay's source slot, before that
/// worker aborts. This is an observation order, not OS chronology or the
/// selected terminal error. Flags are observations, never causal authority.
/// Only fixed values are retained; successful I/O does not collect them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Four independent control observations must not imply a causal state machine"
)]
pub struct SocksRelayIoFact {
    pub stage: SocksRelayIoStage,
    pub direction: SocksRelayDirection,
    pub operation: SocksRelayOperation,
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
    pub observed_at: Instant,
    pub caller_cancelled: bool,
    pub relay_aborted: bool,
    pub packet_stop: bool,
    pub packet_write_closing: bool,
    pub socks_peer: Option<SocketAddr>,
    pub socks_local: Option<SocketAddr>,
}

/// Validated fixed handshake/establishment budgets and relay cancellation poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksSessionPolicy {
    pub(super) handshake: SocksHandshakePolicy,
    pub(super) establishment_timeout: Duration,
    pub(super) relay_poll_interval: Duration,
}

impl SocksSessionPolicy {
    /// Build one non-refreshing connection policy.
    ///
    /// # Errors
    ///
    /// Rejects an establishment budget shorter than the handshake budget or
    /// a zero relay cancellation interval.
    pub fn new(
        handshake: SocksHandshakePolicy,
        establishment_timeout: Duration,
        relay_poll_interval: Duration,
    ) -> Result<Self, SocksSessionPolicyError> {
        if establishment_timeout < handshake.timeout() {
            return Err(SocksSessionPolicyError::EstablishmentShorterThanHandshake);
        }
        if relay_poll_interval.is_zero() {
            return Err(SocksSessionPolicyError::ZeroRelayPollInterval);
        }
        Ok(Self {
            handshake,
            establishment_timeout,
            relay_poll_interval,
        })
    }

    /// Return the independently validated SOCKS handshake policy.
    #[must_use]
    pub const fn handshake(self) -> SocksHandshakePolicy {
        self.handshake
    }

    /// Return the total admission-to-outbound/reply budget.
    #[must_use]
    pub const fn establishment_timeout(self) -> Duration {
        self.establishment_timeout
    }

    /// Return the relay poll interval. Windows client I/O requests software
    /// waits of this length; scheduling can delay their return.
    #[must_use]
    pub const fn relay_poll_interval(self) -> Duration {
        self.relay_poll_interval
    }
}

/// Invalid SOCKS session policy categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksSessionPolicyError {
    /// The outer establishment budget could expire during a legal handshake.
    EstablishmentShorterThanHandshake,
    /// An established relay could not observe cancellation.
    ZeroRelayPollInterval,
}

impl fmt::Display for SocksSessionPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EstablishmentShorterThanHandshake => {
                "SOCKS establishment timeout is shorter than its handshake timeout"
            }
            Self::ZeroRelayPollInterval => "SOCKS relay poll interval must be nonzero",
        })
    }
}

impl Error for SocksSessionPolicyError {}

/// Route and establish one authenticated SOCKS CONNECT request.
pub trait SocksSessionDispatcher: Send + Sync {
    /// Optional frontend sink. Ordinary/custom dispatchers remain observation-free.
    #[cfg(feature = "experimental-h1-async-client")]
    fn socks_frontend_diagnostics(&self) -> Option<Arc<crate::H1ClientDiagnostics>> {
        None
    }

    /// Return the maximum cooperative cancellation latency, or `None` when
    /// the implementation cannot be safely owned by a bounded listener.
    #[must_use]
    fn cancellation_bound(&self) -> Option<Duration> {
        None
    }

    /// Consume the typed request and return only an established/blocked result
    /// or one stable reply-mappable failure.
    ///
    /// # Errors
    ///
    /// Returns a target-redacted route, DNS, deadline, cancellation, platform,
    /// or internal dispatch category before a SOCKS reply is committed.
    fn dispatch_socks(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError>;

    /// Route using the admitted TCP peer when the dispatcher supports source rules.
    ///
    /// # Errors
    /// Returns the original redacted dispatch error.
    fn dispatch_socks_from(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
        _source: Option<SocketAddr>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.dispatch_socks(pending, deadline, cancellation)
    }

    /// Preserve the exact listener admission identity for explicit H2 diagnostics.
    /// Implementors without such diagnostics retain the original dispatch behavior.
    ///
    /// # Errors
    /// Returns the original redacted dispatch error or an explicit diagnostic
    /// registration failure before a SOCKS success reply is committed.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn dispatch_socks_with_core_context(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
        _context: Option<crate::H2AckCoreSessionSource>,
        socks_peer: Option<SocketAddr>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.dispatch_socks_from(pending, deadline, cancellation, socks_peer)
    }

    fn ntp_clock(&self) -> Option<Arc<crate::ntp_sync::NtpClock>> {
        None
    }

    fn inbound_handshake_timeout(&self, _inbound_tag: Option<&str>) -> Option<Duration> {
        None
    }

    /// Evaluates per-inbound and per-account policy admission limits.
    ///
    /// # Errors
    ///
    /// Returns [`crate::PolicyRejectReason`] if admission is denied by active policy limits.
    fn admit_socks_policy(
        &self,
        _inbound_tag: Option<&str>,
        _account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        _client_ip: Option<IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        Ok(None)
    }

    fn effective_stream_timeouts(
        &self,
        _inbound_tag: Option<&str>,
        _user_policy: Option<&str>,
        _selected_outbound: Option<usize>,
    ) -> Option<EffectiveStreamTimeouts> {
        None
    }

    fn bind_wait_timeout(
        &self,
        _inbound_tag: Option<&str>,
        _user_policy: Option<&str>,
    ) -> Duration {
        Duration::from_secs(60)
    }
}

/// Execute one accepted SOCKS connection through handshake, dispatch, reply,
/// exactly-once pipeline delivery, and a scoped bidirectional TCP relay.
///
/// The accepted socket's local address supplies the reply address. The
/// admission-time establishment deadline never refreshes. Blackhole and
/// mapped failures commit a complete reply and close without entering relay.
///
/// # Errors
///
/// Returns a stable handshake, dispatch, reply, initial-payload, or relay
/// category. Lower free-form I/O text and panic payloads are never retained.
pub fn serve_socks_session<D>(
    client: TcpStream,
    plan: &SocksInboundPlan,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError>
where
    D: SocksSessionDispatcher + ?Sized,
{
    serve_socks_session_observed(
        client,
        plan,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        || {},
    )
    .result
}

/// Captured explicitly from the dispatched H1 session. It does not consult
/// worker TLS or retain a transport owner, and runs after the inner socket and
/// relay owners have returned (also during unwinding).
#[derive(Default)]
pub(super) struct SocksFrontendCompletion {
    #[cfg(feature = "experimental-h2-async")]
    pub(super) timings: Option<crate::SyncSocksSessionTimings>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) core_context: Option<crate::H2AckCoreSessionSource>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) socks_peer: Option<std::net::SocketAddr>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) h2_qualification: Option<crate::H2AckQualificationSession>,
    pub(super) first_relay_io: Option<SocksRelayIoFact>,
    pub(super) relay_progress: SocksRelayProgress,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) frontend: Option<Box<SocksFrontendObservation>>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) sync_relay_context: Option<Arc<SyncH1RelayContext>>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<crate::H1AckQualificationSession>,
}

impl SocksFrontendCompletion {
    #[cfg(any(
        feature = "experimental-h1-async-client",
        all(test, feature = "experimental-h2-async")
    ))]
    pub(super) fn capture(&mut self, outcome: &TcpDispatchOutcome) {
        if let TcpDispatchOutcome::Established(session) = outcome {
            self.capture_session(session);
        }
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        all(test, feature = "experimental-h2-async")
    ))]
    pub(super) fn capture_session(&mut self, session: &crate::EstablishedTcpSession) {
        #[cfg(feature = "experimental-h1-async-client")]
        {
            self.qualification = session.qualification();
            self.sync_relay_context = session.sync_relay_context();
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        {
            self.h2_qualification = session.h2_ack_qualification();
        }
    }
}

impl Drop for SocksFrontendCompletion {
    fn drop(&mut self) {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(session) = &self.h2_qualification {
            session.event(crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::FrontendFinished,
                Instant::now(),
            ));
        }
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(session) = &self.qualification {
            session.event(crate::H1AckQualificationEvent::new(
                crate::H1AckQualificationEventKind::SessionFinished,
                Instant::now(),
            ));
        }
    }
}

pub struct SocksSessionObservedResult {
    pub result: Result<SocksSessionTermination, SocksSessionError>,
    pub first_relay_io: Option<SocksRelayIoFact>,
    #[cfg(feature = "experimental-h2-async")]
    pub timings: Option<crate::SyncSocksSessionTimings>,
}

pub fn serve_socks_session_observed<D, F>(
    client: TcpStream,
    plan: &SocksInboundPlan,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    handshake_finished: F,
) -> SocksSessionObservedResult
where
    D: SocksSessionDispatcher + ?Sized,
    F: FnOnce(),
{
    serve_socks_session_observed_with_core_context(
        client,
        plan,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        handshake_finished,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        None,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        None,
        #[cfg(feature = "experimental-h2-async")]
        false,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Retain the exact admitted Core identity without changing the public SOCKS interface"
)]
pub fn serve_socks_session_observed_with_core_context<D, F>(
    client: TcpStream,
    plan: &SocksInboundPlan,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    handshake_finished: F,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] core_context: Option<crate::H2AckCoreSessionSource>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] socks_peer: Option<std::net::SocketAddr>,
    #[cfg(feature = "experimental-h2-async")] observe_timings: bool,
) -> SocksSessionObservedResult
where
    D: SocksSessionDispatcher + ?Sized,
    F: FnOnce(),
{
    let mut completion = SocksFrontendCompletion::default();
    #[cfg(feature = "experimental-h2-async")]
    {
        completion.timings = observe_timings.then(crate::SyncSocksSessionTimings::default);
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    {
        completion.core_context = core_context;
        completion.socks_peer = socks_peer;
    }
    #[cfg(feature = "experimental-h1-async-client")]
    {
        completion.frontend = dispatcher.socks_frontend_diagnostics().map(|sink| {
            SocksFrontendObservation::new(
                sink,
                client.peer_addr().ok(),
                client.local_addr().ok(),
                admitted_at,
                admitted_at.checked_add(policy.handshake().timeout()),
                admitted_at.checked_add(policy.establishment_timeout()),
            )
        });
    }
    let result = serve_socks_session_inner(
        client,
        plan,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        handshake_finished,
        &mut completion,
    );
    #[cfg(feature = "experimental-h1-async-client")]
    if let (Some(observer), Err(error)) = (&completion.frontend, &result) {
        // Full typed return, after inner owners drop and before listener classification.
        observer.session_returned(*error, cancellation.is_cancelled());
    }
    #[cfg(feature = "experimental-h2-async")]
    if let Some(timings) = &mut completion.timings {
        timings.session_finished = Some(admitted_at.elapsed());
    }
    SocksSessionObservedResult {
        #[cfg(feature = "experimental-h2-async")]
        timings: completion.timings,
        result,
        first_relay_io: completion.first_relay_io,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Preserve the explicit frontend completion observer outside socket/relay ownership"
)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the original handshake, reply and relay owner order visible alongside source observations"
)]
pub(super) fn serve_socks_session_inner<D, F>(
    mut client: TcpStream,
    plan: &SocksInboundPlan,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    handshake_finished: F,
    completion: &mut SocksFrontendCompletion,
) -> Result<SocksSessionTermination, SocksSessionError>
where
    D: SocksSessionDispatcher + ?Sized,
    F: FnOnce(),
{
    let inbound_tag = plan.inbound().map(|id| id.tag());
    let hs_policy = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .and_then(|timeout| SocksHandshakePolicy::new(timeout, policy.handshake().poll_interval()).ok())
        .unwrap_or_else(|| policy.handshake());
    let deadline = admitted_at
        .checked_add(policy.establishment_timeout().max(hs_policy.timeout()))
        .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
    #[cfg(feature = "experimental-h1-async-client")]
    let handshake = crate::socks_handshake::perform_socks_handshake_observed_with_clock(
        &mut client,
        plan,
        admitted_at,
        hs_policy,
        cancellation,
        completion.frontend.as_deref(),
        dispatcher.ntp_clock(),
    );
    #[cfg(not(feature = "experimental-h1-async-client"))]
    let handshake = perform_socks_handshake_with_clock(
        &mut client,
        plan,
        admitted_at,
        hs_policy,
        cancellation,
        dispatcher.ntp_clock(),
    );
    handshake_finished();
    #[cfg(feature = "experimental-h2-async")]
    if let Some(timings) = &mut completion.timings {
        timings.handshake_finished = Some(admitted_at.elapsed());
    }
    let pending = match handshake {
        Ok(pending) => pending,
        Err(SocksHandshakeIoError::Cancelled) => {
            return Ok(SocksSessionTermination::Cancelled);
        }
        Err(error) => {
            if let Some(code) = connect_rejection_code(error) {
                let bound = client.local_addr().map_err(|source| {
                    #[cfg(feature = "experimental-h1-async-client")]
                    if let Some(observer) = &completion.frontend {
                        observer.io_error(
                            observer.position("local_addr"),
                            &source,
                            cancellation.is_cancelled(),
                        );
                    }
                    SocksSessionError::LocalAddress {
                        kind: source.kind(),
                    }
                })?;
                match write_connect_reply(
                    &mut client,
                    SocksReplyVersion::V5,
                    code,
                    bound,
                    deadline,
                    policy.relay_poll_interval(),
                    cancellation,
                    #[cfg(feature = "experimental-h1-async-client")]
                    completion.frontend.as_deref(),
                )? {
                    FlowControl::Complete {
                        #[cfg(feature = "experimental-h2-async")]
                        committed_at,
                    } =>
                    {
                        #[cfg(feature = "experimental-h2-async")]
                        if let Some(timings) = &mut completion.timings {
                            timings.connect_reply =
                                Some(committed_at.saturating_duration_since(admitted_at));
                        }
                    }
                    FlowControl::Cancelled => return Ok(SocksSessionTermination::Cancelled),
                }
            }
            return Err(SocksSessionError::Handshake(error));
        }
    };

    let reply_version = pending.reply_version();
    if cancellation.is_cancelled() {
        return Ok(SocksSessionTermination::Cancelled);
    }
    let bound = client.local_addr().map_err(|error| {
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observer) = &completion.frontend {
            observer.io_error(
                observer.position("local_addr"),
                &error,
                cancellation.is_cancelled(),
            );
        }
        SocksSessionError::LocalAddress { kind: error.kind() }
    })?;
    if pending.is_udp_associate() {
        match write_connect_reply(
            &mut client,
            reply_version,
            SocksReplyCode::CommandNotSupported,
            bound,
            deadline,
            policy.relay_poll_interval(),
            cancellation,
            #[cfg(feature = "experimental-h1-async-client")]
            completion.frontend.as_deref(),
        )? {
            FlowControl::Complete { .. } => {
                return Err(SocksSessionError::Handshake(
                    SocksHandshakeIoError::Machine(SocksHandshakeError::ConnectRejected {
                        wire: weneed_socks_wire::SocksWireError::UnsupportedCommand { command: 3 },
                        reply: SocksReplyCode::CommandNotSupported,
                    }),
                ));
            }
            FlowControl::Cancelled => return Ok(SocksSessionTermination::Cancelled),
        }
    }
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(observer) = &completion.frontend {
        observer.set_phase(SocksFrontendPhase::Dispatch);
    }
    let peer = client.peer_addr().ok();
    let peer_ip = peer.map(|addr| addr.ip());
    let account = (!plan.skips_auth(peer_ip))
        .then(|| pending.authenticated_username())
        .flatten()
        .and_then(|username| plan.account_control(username).map(|ctrl| (username, ctrl)));
    let user_policy_name = account
        .as_ref()
        .and_then(|(_, ctrl)| ctrl.policy.as_deref())
        .map(ToOwned::to_owned);
    let account_ref = account.as_ref().map(|(username, ctrl)| (*username, ctrl));
    let Ok(admitted_policy) = dispatcher.admit_socks_policy(inbound_tag, account_ref, peer_ip)
    else {
        match write_connect_reply(
            &mut client,
            reply_version,
            SocksReplyCode::ConnectionNotAllowed,
            bound,
            deadline,
            policy.relay_poll_interval(),
            cancellation,
            #[cfg(feature = "experimental-h1-async-client")]
            completion.frontend.as_deref(),
        )? {
            FlowControl::Complete {
                #[cfg(feature = "experimental-h2-async")]
                committed_at,
            } => {
                #[cfg(feature = "experimental-h2-async")]
                if let Some(timings) = &mut completion.timings {
                    timings.connect_reply =
                        Some(committed_at.saturating_duration_since(admitted_at));
                }
                return Ok(SocksSessionTermination::Blocked);
            }
            FlowControl::Cancelled => return Ok(SocksSessionTermination::Cancelled),
        }
    };
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let dispatch_result = dispatcher.dispatch_socks_with_core_context(
        pending,
        deadline,
        cancellation,
        completion.core_context,
        completion.socks_peer.or(peer),
    );
    #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
    let dispatch_result = dispatcher.dispatch_socks_from(pending, deadline, cancellation, peer);
    #[cfg(feature = "experimental-h2-async")]
    if let Some(timings) = &mut completion.timings {
        timings.dispatch_finished = Some(admitted_at.elapsed());
    }
    let outcome = match dispatch_result {
        Ok(outcome) => outcome,
        Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
            return Ok(SocksSessionTermination::Cancelled);
        }
        Err(error) => {
            match write_connect_reply(
                &mut client,
                reply_version,
                error.socks_reply(),
                bound,
                deadline,
                policy.relay_poll_interval(),
                cancellation,
                #[cfg(feature = "experimental-h1-async-client")]
                completion.frontend.as_deref(),
            )? {
                FlowControl::Complete {
                    #[cfg(feature = "experimental-h2-async")]
                    committed_at,
                } => {
                    #[cfg(feature = "experimental-h2-async")]
                    if let Some(timings) = &mut completion.timings {
                        timings.connect_reply =
                            Some(committed_at.saturating_duration_since(admitted_at));
                    }
                    return Err(SocksSessionError::Dispatch(error));
                }
                FlowControl::Cancelled => return Ok(SocksSessionTermination::Cancelled),
            }
        }
    };

    #[cfg(any(
        feature = "experimental-h1-async-client",
        all(test, feature = "experimental-h2-async")
    ))]
    completion.capture(&outcome);
    let code = outcome.socks_reply();
    match write_connect_reply(
        &mut client,
        reply_version,
        code,
        bound,
        deadline,
        policy.relay_poll_interval(),
        cancellation,
        #[cfg(feature = "experimental-h1-async-client")]
        completion.frontend.as_deref(),
    )? {
        FlowControl::Complete {
            #[cfg(feature = "experimental-h2-async")]
            committed_at,
        } =>
        {
            #[cfg(feature = "experimental-h2-async")]
            if let Some(timings) = &mut completion.timings {
                timings.connect_reply = Some(committed_at.saturating_duration_since(admitted_at));
            }
        }
        FlowControl::Cancelled => return Ok(SocksSessionTermination::Cancelled),
    }

    match outcome {
        TcpDispatchOutcome::Blocked => Ok(SocksSessionTermination::Blocked),
        TcpDispatchOutcome::Established(session) => {
            let selected_outbound = session.selected_outbound;
            let live_counters = session.live_counters();
            let stream_timeouts = dispatcher
                .effective_stream_timeouts(
                    inbound_tag,
                    user_policy_name.as_deref(),
                    selected_outbound,
                )
                .map(|timeouts| timeouts.with_live_counters(live_counters.clone()));
            let policy_state = (admitted_policy.is_some()
                || stream_timeouts.is_some()
                || live_counters.is_some())
            .then(|| {
                Arc::new(SyncRelayPolicyState::new(
                    admitted_policy,
                    stream_timeouts,
                    live_counters,
                ))
            });
            let (target_reader, target_writer, target_abort, initial_payload) =
                session.into_parts();
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observer) = &completion.frontend {
                observer.set_phase(SocksFrontendPhase::Relay);
            }
            let result = relay_tcp(
                client,
                target_reader,
                target_writer,
                target_abort,
                initial_payload,
                policy.relay_poll_interval(),
                cancellation,
                completion,
                policy_state,
            );
            #[cfg(feature = "experimental-h2-async")]
            if let Some(timings) = &mut completion.timings {
                timings.relay_returned = Some(admitted_at.elapsed());
            }
            result
        }
    }
}

