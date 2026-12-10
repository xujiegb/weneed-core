// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
#[cfg(any(test, feature = "test-support"))]
use http::HeaderName;
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, Method, Request, StatusCode};
use weneed_config_adapter::{XhttpMode, XhttpPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::PacketLimitsError;

#[cfg(test)]
use crate::xhttp_application_request::{
    DEFAULT_COOKIE_MAX_NUM, DEFAULT_MAX_EACH_PACKET_BYTES, ParsedCookies, collect_indexed_cookies,
    decode_raw_url_base64,
};
use crate::xhttp_application_request::{
    ExtractedMetadata, MetadataExtractionError, PacketPayloadError, XhttpApplicationRequestPlan,
    XhttpApplicationRequestPlanError, XhttpRequestPeer, append_packet_payload_body,
    nonempty, packet_payload_uses_body, trim_ascii_space,
};
use crate::xhttp_packet_application::{
    XhttpPacketApplication, XhttpPacketApplicationError, XhttpPacketApplicationOutcome,
};
#[cfg(test)]
use crate::xhttp_reliable_downlink_registry::PacketUpDownlinkAckOutcome;
use crate::xhttp_reliable_downlink_registry::{
    PacketUpAdmission, RealityH2ReliableDownlinkRegistry, RealityH2ReliableDownlinkRegistryError,
    ReliableDownlinkH2Route, ReliableDownlinkH2RouteContext, ReliableDownlinkRegistryPolicy,
    XhttpH2ApplicationPolicy, XhttpH2ApplicationSession, xhttp_registry_and_transition_policy,
};
use crate::xhttp_reliable_downlink_server::{
    RealityH2ReliableDownlinkServerError, ReliableDownlinkH2Outcome, ReliableDownlinkH2Policy,
    send_empty_response_with_headers,
};

const APPLICATION_TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);

/// Request-level H2 router for packet-up and reliable stream-down.
///
/// This is deliberately not the public XHTTP listener. Its caller must first
/// validate the host and request padding and prepare any CORS/response-padding
/// headers. The router owns official metadata extraction, packet payload
/// bounds, packet admission/ACK, reliable controls, and the compatibility
/// firewall that returns every other request and its unread body unchanged.
#[derive(Clone)]
pub struct XhttpH2ApplicationRouter {
    packet_backpressure:
        std::sync::Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver>,
    endpoint_cancellation: CancellationToken,
    connection_cancellation: Option<CancellationToken>,
    application: XhttpPacketApplication,
}

pub struct PreparedXhttpH2ApplicationRouter {
    request_plan: XhttpApplicationRequestPlan,
    h2_policy: ReliableDownlinkH2Policy,
    application_policy: XhttpH2ApplicationPolicy,
    default_registry_policy: ReliableDownlinkRegistryPolicy,
}

impl XhttpH2ApplicationRouter {
    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn without_uplink_ack(mut self) -> Self {
        self.application = self.application.without_uplink_ack();
        self
    }

    #[must_use]
    pub fn with_packet_connection_cancellation(
        &self,
        token: Option<CancellationToken>,
    ) -> Self {
        let mut clone = self.clone();
        clone.connection_cancellation = token;
        clone
    }
    pub fn packet_backpressure_observer(
        &self,
    ) -> std::sync::Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver> {
        self.packet_backpressure.clone()
    }
    pub fn h2_packet_backpressure_snapshot(&self) -> crate::H2PacketBackpressureSnapshot {
        self.packet_backpressure.snapshot()
    }

    pub fn application_registry(&self) -> RealityH2ReliableDownlinkRegistry {
        self.application.registry().clone()
    }

    /// plan/registry 接缝,零行为改动）。
    #[cfg(any(feature = "experimental-h3", feature = "transport-xhttp"))]
    pub fn application_clone(&self) -> XhttpPacketApplication {
        self.application.clone()
    }

    /// Builds a request router and a matching bounded application registry.
    ///
    /// Official omitted server limits are normalized to one 1,000,000-byte
    /// packet and 30 buffered packets. Explicit invalid limits fail closed.
    /// No new JSON or wire setting is introduced.
    ///
    /// # Errors
    ///
    /// Returns a plan, packet-budget, or runtime construction error.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let prepared = Self::prepare_config(plan)?;
        Self::spawn_prepared(prepared, cancellation)
    }

    /// Builds a router with an explicit internal registry resource budget.
    ///
    /// `registry_policy` is an execution guard, not an Xray configuration or
    /// wire extension.
    ///
    /// # Errors
    ///
    /// Returns a plan, packet-budget, or runtime construction error.
    pub fn spawn_with_registry_policy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        registry_policy: ReliableDownlinkRegistryPolicy,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let prepared = Self::prepare_config(plan)?;
        Self::spawn_prepared_with_registry_policy(prepared, cancellation, registry_policy)
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn prepare_config(
        plan: &XhttpPlan,
    ) -> Result<PreparedXhttpH2ApplicationRouter, XhttpH2ApplicationRouterBuildError> {
        let (request_plan, packet_limits) = XhttpApplicationRequestPlan::from_config(plan)?;
        let fallback_max = ReliableDownlinkRegistryPolicy::default().max_sessions_nonzero();
        let (default_registry_policy, transition_timeout) = if plan.native_inbound_limits().is_some()
        {
            xhttp_registry_and_transition_policy(plan, fallback_max)
        } else {
            (
                ReliableDownlinkRegistryPolicy::default(),
                APPLICATION_TRANSITION_TIMEOUT,
            )
        };
        let application_policy =
            XhttpH2ApplicationPolicy::new(packet_limits, transition_timeout)?;
        Ok(PreparedXhttpH2ApplicationRouter {
            request_plan,
            h2_policy: ReliableDownlinkH2Policy::new(!plan.no_sse_header()),
            application_policy,
            default_registry_policy,
        })
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_prepared(
        prepared: PreparedXhttpH2ApplicationRouter,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let registry_policy = prepared.default_registry_policy;
        Self::spawn_prepared_with_registry_policy(prepared, cancellation, registry_policy)
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_prepared_with_registry_policy(
        prepared: PreparedXhttpH2ApplicationRouter,
        cancellation: CancellationToken,
        registry_policy: ReliableDownlinkRegistryPolicy,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let registry = RealityH2ReliableDownlinkRegistry::spawn_with_application_policy(
            cancellation.clone(),
            prepared.h2_policy,
            registry_policy,
            prepared.application_policy,
        )?;
        Ok(Self {
            packet_backpressure: std::sync::Arc::default(),
            endpoint_cancellation: cancellation,
            connection_cancellation: None,
            application: XhttpPacketApplication::new(prepared.request_plan, registry),
        })
    }

    /// Routes one H2 request after outer host/padding validation.
    ///
    /// `response_headers` contains response state already prepared by that
    /// envelope, such as CORS and response padding. Mandatory packet/reliable
    /// control headers override conflicting entries. A [`Legacy`](
    /// XhttpH2ApplicationRoute::Legacy) result returns the original request,
    /// unread body, responder, and response headers to the caller.
    ///
    /// # Errors
    ///
    /// Returns only H2, registry, or response-construction failures. Ordinary
    /// request errors are written as Xray-compatible HTTP statuses and returned
    /// as handled outcomes.
    pub async fn route_validated_h2(
        &self,
        request: Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        self.route_validated_h2_with_legacy_context(
            request,
            respond,
            response_headers,
            XhttpH2LegacyContext::default(),
        )
        .await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep validated H2 request routing, packet-up admission, and legacy compatibility firewall in one function"
    )]
    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterError` if validation, state transition, or transport execution fails.
    pub async fn route_validated_h2_with_legacy_context(
        &self,
        mut request: Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        legacy_context: XhttpH2LegacyContext,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        let metadata = match self.extract_validated_metadata(&request) {
            Ok(metadata) => metadata,
            Err(status) => return reject_request(respond, &response_headers, status, false),
        };
        if let Some(status) = self
            .application
            .plan()
            .native_role_rejection(request.method(), &metadata)
        {
            return reject_request(respond, &response_headers, status, false);
        }
        if self.application.plan().mode == XhttpMode::PacketUp && metadata.session_id.is_empty() {
            return reject_request(respond, &response_headers, StatusCode::BAD_REQUEST, false);
        }

        let packet_sequence_present = !metadata.sequence.is_empty();
        let reliable_route = self
            .application
            .registry()
            .route_h2_with_response_headers(
                ReliableDownlinkH2RouteContext {
                    method: request.method(),
                    request_headers: request.headers(),
                    session_id: nonempty(&metadata.session_id),
                    packet_sequence_present,
                    reliable_allowed: self.application.plan().reliable_downlink_allowed(),
                    response_headers: &response_headers,
                },
                respond,
            )
            .await;
        let reliable_route = match reliable_route {
            Ok(route) => route,
            Err(error) => {
                return Err(XhttpH2ApplicationRouterError::from(error)
                    .classify_control_response_failure(&mut request));
            }
        };
        let respond = match reliable_route {
            ReliableDownlinkH2Route::Legacy(respond) => respond,
            ReliableDownlinkH2Route::Handled(outcome) => {
                let application = if outcome == ReliableDownlinkH2Outcome::Streaming {
                    self.take_streaming_application(&metadata.session_id)?
                } else {
                    None
                };
                return Ok(XhttpH2ApplicationRoute::Handled(XhttpH2HandledRequest {
                    packet_rejection: None,
                    outcome: XhttpH2RequestOutcome::Reliable(outcome),
                    application: application.map(Box::new),
                }));
            }
        };

        let is_uplink = request.method() != Method::GET || packet_sequence_present;
        if is_uplink && !metadata.session_id.is_empty() {
            if metadata.sequence.is_empty() {
                if !matches!(
                    self.application.plan().mode,
                    XhttpMode::Auto | XhttpMode::StreamUp
                ) {
                    return reject_request(
                        respond,
                        &response_headers,
                        StatusCode::BAD_REQUEST,
                        false,
                    );
                }
                return Ok(XhttpH2ApplicationRoute::Legacy(XhttpH2LegacyRequest {
                    kind: XhttpH2LegacyKind::StreamUp {
                        session_id: metadata.session_id.into_boxed_str(),
                    },
                    context: legacy_context,
                    request: Box::new(request),
                    respond,
                    response_headers,
                }));
            }

            if !matches!(
                self.application.plan().mode,
                XhttpMode::Auto | XhttpMode::PacketUp
            ) {
                return reject_request(respond, &response_headers, StatusCode::BAD_REQUEST, false);
            }
            return self
                .route_packet_up(request, respond, response_headers, metadata)
                .await;
        }

        let kind = if metadata.session_id.is_empty() {
            XhttpH2LegacyKind::StreamOne
        } else {
            XhttpH2LegacyKind::StreamDown {
                session_id: metadata.session_id.into_boxed_str(),
            }
        };
        Ok(XhttpH2ApplicationRoute::Legacy(XhttpH2LegacyRequest {
            kind,
            context: legacy_context,
            request: Box::new(request),
            respond,
            response_headers,
        }))
    }

    fn extract_validated_metadata(
        &self,
        request: &Request<h2::RecvStream>,
    ) -> Result<ExtractedMetadata, StatusCode> {
        self.application
            .plan()
            .extract_metadata(request.uri(), request.headers())
            .map_err(|error| match error {
                MetadataExtractionError::PathMismatch => StatusCode::NOT_FOUND,
                MetadataExtractionError::Malformed => StatusCode::BAD_REQUEST,
            })
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.application.registry().session_count()
    }

    async fn route_packet_up(
        &self,
        request: Request<h2::RecvStream>,
        mut respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        metadata: ExtractedMetadata,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        let (parts, body) = request.into_parts();
        let payload = match collect_packet_payload(
            &parts.headers,
            body,
            self.application.plan(),
        )
        .await
        {
            Ok(payload) => payload,
            Err(error) => {
                return reject_request(
                    respond,
                    &response_headers,
                    packet_payload_status(error),
                    false,
                );
            }
        };

        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let test_packet = test_packet_start(&parts, &metadata, &payload);
        let lifetime = crate::xhttp_h2_packet_backpressure::H2PacketAdmissionLifetime::new(
            self.endpoint_cancellation.clone(),
            self.connection_cancellation.clone(),
        );
        let context = crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext {
            lifetime: &lifetime,
            observation: &self.packet_backpressure,
        };
        let mut application_response = {
            let admission = self.application.admit_packet_up_h2(
                metadata,
                payload,
                &parts.headers,
                response_headers,
                context,
                parts.extensions.get::<XhttpRequestPeer>().and_then(|peer| peer.0),
            );
            tokio::pin!(admission);
            tokio::select! { biased;
                end = lifetime.cancelled() => { lifetime.finish(); self.packet_backpressure.ended(&end); return Err(XhttpH2ApplicationRouterError::PacketAdmissionEnded(end)); }
                reset = std::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                    lifetime.finish();
                    let end = match reset { Ok(reason) => crate::H2PacketRequestEnd::PeerReset(reason), Err(error) => crate::H2PacketRequestEnd::Connection(error) };
                    self.packet_backpressure.ended(&end); return Err(XhttpH2ApplicationRouterError::PacketAdmissionEnded(end));
                }
                result = &mut admission => result?,
            }
        };
        let packet_rejection = application_response.take_rejection();
        let (status, response_headers, outcome) = application_response.into_parts();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        test_reset_admitted_packet(
            test_packet.as_ref(),
            outcome,
            status,
            &response_headers,
            packet_rejection.as_ref(),
            &mut respond,
        )?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(test) = &test_packet
            && test.hold_unknown_ack()
        {
            let end = tokio::select! {
                reset = std::future::poll_fn(|cx| respond.poll_reset(cx)) => match reset {
                    Ok(reason) => crate::H2PacketRequestEnd::PeerReset(reason),
                    Err(error) => crate::H2PacketRequestEnd::Connection(error),
                },
                end = lifetime.cancelled() => end,
            };
            test.unknown_request_ended(&end);
            return Err(XhttpH2ApplicationRouterError::PacketAdmissionEnded(end));
        }
        let response = packet_response(status, &response_headers)?;
        if let Err(error) = respond.send_response(response, true) {
            let original = XhttpH2ApplicationRouterError::Server(
                RealityH2ReliableDownlinkServerError::H2(error),
            );
            return Err(match packet_rejection {
                Some(rejection) => XhttpH2ApplicationRouterError::PacketRejectionResponseFailure {
                    rejection: Box::new(rejection),
                    original: Box::new(original),
                },
                None => original,
            });
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(test) = &test_packet {
            test.response_submitted();
        }
        let outcome = packet_route_outcome(outcome, status);
        Ok(XhttpH2ApplicationRoute::Handled(XhttpH2HandledRequest {
            packet_rejection,
            outcome,
            application: None,
        }))
    }

    fn take_streaming_application(
        &self,
        session_id: &str,
    ) -> Result<Option<XhttpH2ApplicationSession>, XhttpH2ApplicationRouterError> {
        match self.application.registry().take_application(session_id) {
            Ok(application) => Ok(Some(application)),
            Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

async fn collect_packet_payload(
    headers: &HeaderMap,
    body: h2::RecvStream,
    plan: &XhttpApplicationRequestPlan,
) -> Result<Vec<u8>, PacketPayloadError> {
    let mut payload = plan.packet_prefix(headers)?;
    let maximum = plan.max_payload_bytes;
    if packet_payload_uses_body(plan.data_placement) {
        let remaining = maximum
            .checked_sub(payload.len())
            .ok_or(PacketPayloadError::TooLarge)?;
        let body = collect_h2_body(headers, body, remaining).await?;
        append_packet_payload_body(&mut payload, &body, maximum)?;
    }
    Ok(payload)
}

async fn collect_h2_body(
    headers: &HeaderMap,
    mut body: h2::RecvStream,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let declared = parse_content_length(headers)?.filter(|length| *length > 0);
    if declared.is_some_and(|length| length > maximum) {
        return Err(PacketPayloadError::TooLarge);
    }
    let mut output = Vec::new();
    output
        .try_reserve(declared.unwrap_or_default().min(maximum))
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    while let Some(next) = body.data().await {
        let bytes = next.map_err(|_| PacketPayloadError::Malformed)?;
        let length = bytes.len();
        body.flow_control()
            .release_capacity(length)
            .map_err(|_| PacketPayloadError::Malformed)?;
        let next_length = output
            .len()
            .checked_add(length)
            .ok_or(PacketPayloadError::TooLarge)?;
        if next_length > maximum {
            return Err(PacketPayloadError::TooLarge);
        }
        output
            .try_reserve(length)
            .map_err(|_| PacketPayloadError::AllocationFailed)?;
        output.extend_from_slice(&bytes);
    }
    if declared.is_some_and(|length| length != output.len()) {
        return Err(PacketPayloadError::Malformed);
    }
    Ok(output)
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<usize>, PacketPayloadError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => std::str::from_utf8(trim_ascii_space(value.as_bytes()))
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or(PacketPayloadError::Malformed),
        (Some(_), Some(_)) => Err(PacketPayloadError::Malformed),
    }
}

impl fmt::Debug for XhttpH2ApplicationRouter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2ApplicationRouter")
            .field("plan", self.application.plan())
            .field("session_count", &self.session_count())
            .finish_non_exhaustive()
    }
}

/// Result of routing one validated H2 request.
pub enum XhttpH2ApplicationRoute {
    /// Request is outside the packet-up/reliable vocabulary and remains intact.
    Legacy(XhttpH2LegacyRequest),
    /// Request was answered by this router.
    Handled(XhttpH2HandledRequest),
}

impl XhttpH2ApplicationRoute {
    #[must_use]
    pub fn into_legacy(self) -> Option<XhttpH2LegacyRequest> {
        match self {
            Self::Legacy(request) => Some(request),
            Self::Handled(_) => None,
        }
    }

    #[must_use]
    pub fn into_handled(self) -> Option<XhttpH2HandledRequest> {
        match self {
            Self::Legacy(_) => None,
            Self::Handled(request) => Some(request),
        }
    }
}

impl fmt::Debug for XhttpH2ApplicationRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy(_) => formatter.write_str("XhttpH2ApplicationRoute::Legacy(..)"),
            Self::Handled(request) => formatter
                .debug_tuple("XhttpH2ApplicationRoute::Handled")
                .field(request)
                .finish(),
        }
    }
}

/// Official raw XHTTP request shape returned by the compatibility firewall.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XhttpH2LegacyKind {
    /// One request body and response form one full-duplex logical connection.
    StreamOne,
    /// A request body supplies the upload half of a named logical connection.
    StreamUp { session_id: Box<str> },
    /// A response body supplies the download half of a named logical connection.
    StreamDown { session_id: Box<str> },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XhttpH2LegacyContext {
    stream_up_padding_eligible: bool,
}

impl XhttpH2LegacyContext {
    #[must_use]
    pub const fn new(stream_up_padding_eligible: bool) -> Self {
        Self {
            stream_up_padding_eligible,
        }
    }

    #[must_use]
    pub const fn stream_up_padding_eligible(self) -> bool {
        self.stream_up_padding_eligible
    }
}

/// Original request state returned by the compatibility firewall.
pub struct XhttpH2LegacyRequest {
    kind: XhttpH2LegacyKind,
    context: XhttpH2LegacyContext,
    request: Box<Request<h2::RecvStream>>,
    respond: SendResponse<Bytes>,
    response_headers: HeaderMap,
}

impl XhttpH2LegacyRequest {
    #[must_use]
    pub const fn kind(&self) -> &XhttpH2LegacyKind {
        &self.kind
    }

    #[must_use]
    pub const fn context(&self) -> XhttpH2LegacyContext {
        self.context
    }

    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        XhttpH2LegacyKind,
        Request<h2::RecvStream>,
        SendResponse<Bytes>,
        HeaderMap,
    ) {
        (
            self.kind,
            *self.request,
            self.respond,
            self.response_headers,
        )
    }
}

impl fmt::Debug for XhttpH2LegacyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2LegacyRequest")
            .field("kind", &self.kind)
            .field("method", self.request.method())
            .field("uri", self.request.uri())
            .field("response_headers", &self.response_headers)
            .finish_non_exhaustive()
    }
}

/// Completed request outcome plus a unique first application handoff, if any.
pub struct XhttpH2HandledRequest {
    packet_rejection: Option<crate::PacketAdmissionRejection>,
    outcome: XhttpH2RequestOutcome,
    application: Option<Box<XhttpH2ApplicationSession>>,
}

impl XhttpH2HandledRequest {
    pub fn take_packet_rejection(&mut self) -> Option<crate::PacketAdmissionRejection> {
        self.packet_rejection.take()
    }
    #[must_use]
    pub const fn outcome(&self) -> XhttpH2RequestOutcome {
        self.outcome
    }

    #[must_use]
    pub fn take_application(&mut self) -> Option<XhttpH2ApplicationSession> {
        self.application.take().map(|session| *session)
    }

    #[must_use]
    pub fn into_application(self) -> Option<XhttpH2ApplicationSession> {
        self.application.map(|session| *session)
    }
}

impl fmt::Debug for XhttpH2HandledRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2HandledRequest")
            .field("outcome", &self.outcome)
            .field("application_handoff", &self.application.is_some())
            .field("packet_rejection", &self.packet_rejection.is_some())
            .finish()
    }
}

/// Observable request-level result without exposing transport internals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2RequestOutcome {
    PacketUp(PacketUpAdmission),
    Reliable(ReliableDownlinkH2Outcome),
    /// Browser CORS preflight answered by the outer request envelope.
    Preflight,
    Rejected(StatusCode),
}

#[derive(Debug)]
pub enum XhttpH2ApplicationRouterBuildError {
    InvalidMetadataHeader(&'static str),
    InvalidUplinkMethod,
    InvalidUplinkDataHeader,
    InvalidPacketPayloadLimit(i32),
    InvalidBufferedPacketLimit(i64),
    PacketLimits(PacketLimitsError),
    ApplicationPolicy(crate::XhttpH2ApplicationPolicyError),
    Registry(RealityH2ReliableDownlinkRegistryError),
}

impl fmt::Display for XhttpH2ApplicationRouterBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadataHeader(field) => {
                write!(formatter, "XHTTP {field} header name is invalid")
            }
            Self::InvalidUplinkMethod => formatter.write_str("invalid XHTTP uplink method"),
            Self::InvalidUplinkDataHeader => {
                formatter.write_str("XHTTP uplink data header prefix is invalid")
            }
            Self::InvalidPacketPayloadLimit(limit) => {
                write!(formatter, "XHTTP packet payload limit {limit} is invalid")
            }
            Self::InvalidBufferedPacketLimit(limit) => {
                write!(formatter, "XHTTP buffered packet limit {limit} is invalid")
            }
            Self::PacketLimits(error) => write!(formatter, "invalid packet limits: {error}"),
            Self::ApplicationPolicy(error) => {
                write!(formatter, "invalid XHTTP application policy: {error}")
            }
            Self::Registry(error) => write!(formatter, "failed to create XHTTP registry: {error}"),
        }
    }
}

impl Error for XhttpH2ApplicationRouterBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PacketLimits(error) => Some(error),
            Self::ApplicationPolicy(error) => Some(error),
            Self::Registry(error) => Some(error),
            Self::InvalidMetadataHeader(_)
            | Self::InvalidUplinkMethod
            | Self::InvalidUplinkDataHeader
            | Self::InvalidPacketPayloadLimit(_)
            | Self::InvalidBufferedPacketLimit(_) => None,
        }
    }
}

impl From<PacketLimitsError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: PacketLimitsError) -> Self {
        Self::PacketLimits(error)
    }
}

impl From<XhttpApplicationRequestPlanError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: XhttpApplicationRequestPlanError) -> Self {
        match error {
            XhttpApplicationRequestPlanError::InvalidMetadataHeader(field) => {
                Self::InvalidMetadataHeader(field)
            }
            XhttpApplicationRequestPlanError::InvalidUplinkMethod => Self::InvalidUplinkMethod,
            XhttpApplicationRequestPlanError::InvalidUplinkDataHeader => {
                Self::InvalidUplinkDataHeader
            }
            XhttpApplicationRequestPlanError::InvalidPacketPayloadLimit(limit) => {
                Self::InvalidPacketPayloadLimit(limit)
            }
            XhttpApplicationRequestPlanError::InvalidBufferedPacketLimit(limit) => {
                Self::InvalidBufferedPacketLimit(limit)
            }
            XhttpApplicationRequestPlanError::PacketLimits(error) => Self::PacketLimits(error),
        }
    }
}

impl From<crate::XhttpH2ApplicationPolicyError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: crate::XhttpH2ApplicationPolicyError) -> Self {
        Self::ApplicationPolicy(error)
    }
}

impl From<RealityH2ReliableDownlinkRegistryError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: RealityH2ReliableDownlinkRegistryError) -> Self {
        Self::Registry(error)
    }
}

fn packet_response(
    status: StatusCode,
    response_headers: &HeaderMap,
) -> Result<http::Response<()>, RealityH2ReliableDownlinkServerError> {
    let mut response = http::Response::builder()
        .status(status)
        .body(())
        .map_err(RealityH2ReliableDownlinkServerError::ResponseBuild)?;
    response.headers_mut().clone_from(response_headers);
    Ok(response)
}

fn packet_route_outcome(
    outcome: XhttpPacketApplicationOutcome,
    status: StatusCode,
) -> XhttpH2RequestOutcome {
    match outcome {
        XhttpPacketApplicationOutcome::Admitted(admission) => {
            XhttpH2RequestOutcome::PacketUp(admission)
        }
        XhttpPacketApplicationOutcome::Rejected => XhttpH2RequestOutcome::Rejected(status),
    }
}

fn packet_payload_status(error: PacketPayloadError) -> StatusCode {
    match error {
        PacketPayloadError::Malformed => StatusCode::BAD_REQUEST,
        PacketPayloadError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        PacketPayloadError::AllocationFailed => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
fn test_packet_start(
    parts: &http::request::Parts,
    metadata: &ExtractedMetadata,
    payload: &[u8],
) -> Option<crate::h2_packet_submission_test_probe::ServerAttempt> {
    crate::h2_packet_submission_test_probe::server_start(
        &metadata.session_id,
        &metadata.sequence,
        payload,
        parts
            .extensions
            .get::<std::sync::Arc<crate::h2_legacy_reset_test_proof::RequestTrace>>()
            .cloned(),
    )
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
fn test_reset_admitted_packet(
    test_packet: Option<&crate::h2_packet_submission_test_probe::ServerAttempt>,
    outcome: XhttpPacketApplicationOutcome,
    status: StatusCode,
    response_headers: &HeaderMap,
    rejection: Option<&crate::PacketAdmissionRejection>,
    respond: &mut SendResponse<Bytes>,
) -> Result<(), XhttpH2ApplicationRouterError> {
    if let Some(test) = test_packet {
        let accepted = match outcome {
            XhttpPacketApplicationOutcome::Admitted(admission) => Some(admission.accepted()),
            XhttpPacketApplicationOutcome::Rejected => None,
        };
        if test.admitted(
            accepted,
            status.as_u16(),
            response_headers
                .get(packet_ack_header())
                .map(http::HeaderValue::as_bytes),
            rejection,
        ) {
            respond.send_reset(h2::Reason::CANCEL);
            test.reset_sent();
            return Err(XhttpH2ApplicationRouterError::InjectedPacketResponseReset {
                stream_id: test.stream_id(),
            });
        }
    }

    Ok(())
}
#[derive(Debug)]
pub enum XhttpH2ApplicationRouterError {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    InjectedPacketResponseReset {
        stream_id: u32,
    },
    PacketAdmissionEnded(crate::H2PacketRequestEnd),
    PacketRejectionResponseFailure {
        rejection: Box<crate::PacketAdmissionRejection>,
        original: Box<Self>,
    },
    Registry(RealityH2ReliableDownlinkRegistryError),
    Server(RealityH2ReliableDownlinkServerError),
    /// Both errors concern the same original finite control request. The
    /// receive error, unlike `SendResponse::poll_reset`, preserves the origin.
    PeerCancelledControlResponse {
        stream_id: u32,
        reset: h2::Error,
        response: Box<Self>,
    },
    InvariantViolation,
}

impl XhttpH2ApplicationRouterError {
    pub fn packet_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        match self {
            Self::PacketRejectionResponseFailure { rejection, .. } => Some(rejection),
            _ => None,
        }
    }

    #[must_use]
    pub fn classify_control_response_failure(
        self,
        request: &mut Request<h2::RecvStream>,
    ) -> Self {
        if !matches!(
            &self,
            Self::Server(RealityH2ReliableDownlinkServerError::ControlResponse(_))
                | Self::Registry(RealityH2ReliableDownlinkRegistryError::Server(
                    RealityH2ReliableDownlinkServerError::ControlResponse(_)
                ))
        ) {
            return self;
        }
        // One observation only, after the failed header send. Do not drain a
        // request body or release credit to manufacture cancellation evidence.
        let stream_id = request.body().stream_id().as_u32();
        let observed = request
            .body_mut()
            .poll_data(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        if let std::task::Poll::Ready(Some(Err(reset))) = observed
            && reset.is_remote()
            && reset.is_reset()
            && reset.reason() == Some(h2::Reason::CANCEL)
        {
            return Self::PeerCancelledControlResponse {
                stream_id,
                reset,
                response: Box::new(self),
            };
        }
        self
    }

    pub const fn peer_cancelled_control_stream(&self) -> Option<u32> {
        match self {
            Self::PeerCancelledControlResponse { stream_id, .. } => Some(*stream_id),
            _ => None,
        }
    }
}

impl fmt::Display for XhttpH2ApplicationRouterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            Self::InjectedPacketResponseReset { stream_id } => write!(
                formatter,
                "R09 injected packet response reset before ACK on original stream {stream_id}"
            ),
            Self::PacketRejectionResponseFailure { original, .. } => {
                fmt::Display::fmt(original, formatter)
            }
            Self::PacketAdmissionEnded(end) => std::fmt::Display::fmt(end, formatter),
            Self::Registry(error) => write!(formatter, "XHTTP registry failure: {error}"),
            Self::Server(error) => write!(formatter, "XHTTP H2 response failure: {error}"),
            Self::PeerCancelledControlResponse {
                stream_id,
                reset,
                response,
            } => write!(
                formatter,
                "peer cancelled finite H2 control stream {stream_id}: {reset}; original response error: {response}"
            ),
            Self::InvariantViolation => {
                formatter.write_str("XHTTP request router invariant was violated")
            }
        }
    }
}

impl Error for XhttpH2ApplicationRouterError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            Self::InjectedPacketResponseReset { .. } => None,
            Self::PacketAdmissionEnded(end) => Some(end),
            Self::PacketRejectionResponseFailure { original, .. } => Some(original.as_ref()),
            Self::Registry(error) => Some(error),
            Self::Server(error) => Some(error),
            Self::PeerCancelledControlResponse { response, .. } => Some(response.as_ref()),
            Self::InvariantViolation => None,
        }
    }
}

impl From<RealityH2ReliableDownlinkRegistryError> for XhttpH2ApplicationRouterError {
    fn from(error: RealityH2ReliableDownlinkRegistryError) -> Self {
        Self::Registry(error)
    }
}

impl From<RealityH2ReliableDownlinkServerError> for XhttpH2ApplicationRouterError {
    fn from(error: RealityH2ReliableDownlinkServerError) -> Self {
        Self::Server(error)
    }
}

impl From<XhttpPacketApplicationError> for XhttpH2ApplicationRouterError {
    fn from(error: XhttpPacketApplicationError) -> Self {
        match error {
            XhttpPacketApplicationError::Server(error) => Self::Server(error),
            XhttpPacketApplicationError::InvariantViolation => Self::InvariantViolation,
        }
    }
}

fn reject_request(
    respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    status: StatusCode,
    no_store: bool,
) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
    complete_empty_request(
        respond,
        response_headers,
        status,
        no_store,
        XhttpH2RequestOutcome::Rejected(status),
    )
}

/// # Errors
///
/// Returns `XhttpH2ApplicationRouterError` if validation, state transition, or transport execution fails.
pub fn complete_empty_request(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    status: StatusCode,
    no_store: bool,
    outcome: XhttpH2RequestOutcome,
) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
    send_empty_response_with_headers(&mut respond, status, no_store, response_headers)?;
    Ok(XhttpH2ApplicationRoute::Handled(XhttpH2HandledRequest {
        packet_rejection: None,
        outcome,
        application: None,
    }))
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn packet_ack_header() -> HeaderName {
    crate::xhttp_packet_application::packet_ack_header()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h2_packet_admission_cause_tests.rs"]
mod packet_admission_cause_tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h2_packet_backpressure_tests.rs"]
mod h2_packet_backpressure_controls;
