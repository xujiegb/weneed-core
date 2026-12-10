// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Bytes, CACHE_CONTROL, CancellationToken, Handle, HashMap, HeaderMap, HeaderValue,
    ListenerByteBudget, Method, Mutex, PacketUpAdmission, PacketUpDownlinkAckOutcome,
    RealityH2ReliableDownlinkRegistry, RealityH2ReliableDownlinkRegistryError,
    RealityH2ReliableDownlinkServerError, ReliableDownlinkH1Response, ReliableDownlinkH1Route,
    ReliableDownlinkH1Staging, ReliableDownlinkH2Outcome, ReliableDownlinkH2Policy,
    ReliableDownlinkH2Route, ReliableDownlinkH2RouteContext, ReliableDownlinkRegistryPolicy,
    ReliableDownlinkRequest, ReliableDownlinkWriteBudget, SendResponse, SocketAddr, StatusCode,
    XhttpH2ApplicationPolicy, classify_reliable_downlink_request, clear_ack_evidence,
    clear_fencing_evidence, parse_optional_ack, send_empty_response_with_headers,
    write_ack_evidence,
};
use super::io_adapters::packet_up_error_is_terminal;
use super::policy_types::{RegistryInner, RegistryState, SessionAdmissionError};

impl RealityH2ReliableDownlinkRegistry {
    /// Creates a registry with guarded internal defaults.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn(
        cancellation: CancellationToken,
    ) -> Result<Self, RealityH2ReliableDownlinkRegistryError> {
        Self::spawn_with_application_policy(
            cancellation,
            ReliableDownlinkH2Policy::default(),
            ReliableDownlinkRegistryPolicy::default(),
            XhttpH2ApplicationPolicy::default(),
        )
    }

    /// Creates a registry with explicit internal and response-header policy.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn_with_policy(
        cancellation: CancellationToken,
        h2_policy: ReliableDownlinkH2Policy,
        registry_policy: ReliableDownlinkRegistryPolicy,
    ) -> Result<Self, RealityH2ReliableDownlinkRegistryError> {
        Self::spawn_with_application_policy(
            cancellation,
            h2_policy,
            registry_policy,
            XhttpH2ApplicationPolicy::default(),
        )
    }

    /// Creates a registry with explicit reliable-downlink, registry, and
    /// unified application-session policies.
    ///
    /// This remains an internal composition surface and does not add Xray JSON
    /// or wire fields.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn_with_application_policy(
        cancellation: CancellationToken,
        h2_policy: ReliableDownlinkH2Policy,
        registry_policy: ReliableDownlinkRegistryPolicy,
        application_policy: XhttpH2ApplicationPolicy,
    ) -> Result<Self, RealityH2ReliableDownlinkRegistryError> {
        let runtime = Handle::try_current()
            .map_err(|_| RealityH2ReliableDownlinkRegistryError::NoTokioRuntime)?;
        Ok(Self::spawn_on_runtime(
            runtime,
            cancellation,
            h2_policy,
            registry_policy,
            application_policy,
        ))
    }

    pub fn spawn_on_runtime(
        runtime: Handle,
        cancellation: CancellationToken,
        h2_policy: ReliableDownlinkH2Policy,
        registry_policy: ReliableDownlinkRegistryPolicy,
        application_policy: XhttpH2ApplicationPolicy,
    ) -> Self {
        let listener_budget = registry_policy
            .max_buffered_bytes()
            .map(ListenerByteBudget::new);
        Self {
            inner: Arc::new(RegistryInner {
                runtime,
                cancellation,
                h2_policy,
                registry_policy,
                application_policy,
                write_budget: ReliableDownlinkWriteBudget::gateway(),
                listener_budget,
                registry: Mutex::new(RegistryState {
                    closed: false,
                    pending_sessions: 0,
                    sessions: HashMap::new(),
                    retired_tombstones: None,
                    latest_auth_gen: 0,
                }),
            }),
        }
    }

    /// Classifies and routes one H2 request without consuming legacy traffic.
    ///
    /// `session_id` and `packet_sequence_present` must come from the same
    /// official XHTTP metadata extraction used by packet-up. `reliable_allowed`
    /// is true only for empty/auto/packet-up mode, matching legacy Xray.
    ///
    /// # Errors
    ///
    /// Returns H2 response, actor, or runtime failures. Malformed controls,
    /// absent sessions, and capacity rejection are represented as handled HTTP
    /// statuses rather than transport errors.
    pub async fn route_h2(
        &self,
        method: &Method,
        headers: &HeaderMap,
        session_id: Option<&str>,
        packet_sequence_present: bool,
        reliable_allowed: bool,
        respond: SendResponse<Bytes>,
    ) -> Result<ReliableDownlinkH2Route, RealityH2ReliableDownlinkRegistryError> {
        let response_headers = HeaderMap::new();
        self.route_h2_with_response_headers(
            ReliableDownlinkH2RouteContext {
                method,
                request_headers: headers,
                session_id,
                packet_sequence_present,
                reliable_allowed,
                response_headers: &response_headers,
            },
            respond,
        )
        .await
    }

    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn route_h2_with_response_headers(
        &self,
        context: ReliableDownlinkH2RouteContext<'_>,
        mut respond: SendResponse<Bytes>,
    ) -> Result<ReliableDownlinkH2Route, RealityH2ReliableDownlinkRegistryError> {
        let ReliableDownlinkH2RouteContext {
            method,
            request_headers,
            session_id,
            packet_sequence_present,
            reliable_allowed,
            response_headers,
        } = context;
        let session_id = session_id.filter(|value| !value.is_empty());
        let request = match classify_reliable_downlink_request(
            method,
            request_headers,
            session_id.is_some(),
            packet_sequence_present,
            reliable_allowed,
        ) {
            Ok(request) => request,
            Err(error) => {
                let status = if matches!(
                    error,
                    crate::ReliableDownlinkRequestError::MissingAck
                        | crate::ReliableDownlinkRequestError::InvalidAck
                ) && session_id.and_then(|id| self.lookup(id)).is_none()
                {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                send_empty_response_with_headers(&mut respond, status, true, response_headers)?;
                return Ok(ReliableDownlinkH2Route::Handled(
                    ReliableDownlinkH2Outcome::Rejected(status),
                ));
            }
        };

        self.route_classified_h2(request, session_id, respond, response_headers)
            .await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep classified H2 reliable-downlink attach, ACK-only, close, and session lifecycle transitions atomic"
    )]
    pub(super) async fn route_classified_h2(
        &self,
        request: ReliableDownlinkRequest,
        session_id: Option<&str>,
        mut respond: SendResponse<Bytes>,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH2Route, RealityH2ReliableDownlinkRegistryError> {
        match request {
            ReliableDownlinkRequest::Legacy => Ok(ReliableDownlinkH2Route::Legacy(respond)),
            ReliableDownlinkRequest::InitialAttach { .. } => {
                let Some(session_id) = session_id else {
                    return Ok(ReliableDownlinkH2Route::Legacy(respond));
                };
                if !self.session_id_is_admissible(session_id) {
                    return Self::reject(respond, StatusCode::BAD_REQUEST, response_headers)
                        .map_err(Into::into);
                }
                let session = match self.get_or_create(session_id) {
                    Ok(session) => session,
                    Err(SessionAdmissionError::AuthForbidden) => {
                        return Self::reject(respond, StatusCode::FORBIDDEN, response_headers)
                            .map_err(Into::into);
                    }
                    Err(SessionAdmissionError::Closed | SessionAdmissionError::Capacity) => {
                        return Self::reject(
                            respond,
                            StatusCode::SERVICE_UNAVAILABLE,
                            response_headers,
                        )
                        .map_err(Into::into);
                    }
                    Err(SessionAdmissionError::ApplicationPolicy(error)) => {
                        return Err(error.into());
                    }
                    Err(SessionAdmissionError::PacketUp(error)) => return Err(error.into()),
                };
                self.serve_application_attach(
                    session_id,
                    session,
                    request,
                    respond,
                    response_headers,
                )
                .await
            }
            ReliableDownlinkRequest::ResumeAttach { .. } => {
                let Some(session_id) = session_id else {
                    return Self::reject(respond, StatusCode::CONFLICT, response_headers)
                        .map_err(Into::into);
                };
                let session = match self.lookup_checked(session_id) {
                    Ok(Some(session)) => session,
                    Ok(None) => {
                        return Self::reject(respond, StatusCode::CONFLICT, response_headers)
                            .map_err(Into::into);
                    }
                    Err(SessionAdmissionError::AuthForbidden) => {
                        return Self::reject(respond, StatusCode::FORBIDDEN, response_headers)
                            .map_err(Into::into);
                    }
                    Err(_) => {
                        return Self::reject(
                            respond,
                            StatusCode::SERVICE_UNAVAILABLE,
                            response_headers,
                        )
                        .map_err(Into::into);
                    }
                };
                self.serve_application_attach(
                    session_id,
                    session,
                    request,
                    respond,
                    response_headers,
                )
                .await
            }
            ReliableDownlinkRequest::AckOnly { .. } => {
                let session = match session_id.map(|id| self.lookup_checked(id)) {
                    Some(Ok(Some(session))) => session,
                    Some(Err(SessionAdmissionError::AuthForbidden)) => {
                        return Self::reject(respond, StatusCode::FORBIDDEN, response_headers)
                            .map_err(RealityH2ReliableDownlinkServerError::for_control_response)
                            .map_err(Into::into);
                    }
                    _ => {
                        return Self::reject(respond, StatusCode::CONFLICT, response_headers)
                            .map_err(RealityH2ReliableDownlinkServerError::for_control_response)
                            .map_err(Into::into);
                    }
                };
                let Some(server) = session.server() else {
                    return Self::reject(respond, StatusCode::CONFLICT, response_headers)
                        .map_err(RealityH2ReliableDownlinkServerError::for_control_response)
                        .map_err(Into::into);
                };
                let outcome = server
                    .serve_h2_with_response_headers(request, respond, response_headers)
                    .await?;
                Ok(ReliableDownlinkH2Route::Handled(outcome))
            }
            ReliableDownlinkRequest::Close => {
                if let Some(session_id) = session_id {
                    match self.lookup_checked(session_id) {
                        Err(SessionAdmissionError::AuthForbidden) => {
                            return Self::reject(respond, StatusCode::FORBIDDEN, response_headers)
                                .map_err(RealityH2ReliableDownlinkServerError::for_control_response)
                                .map_err(Into::into);
                        }
                        Ok(Some(_)) => {
                            if let Some(session) = self.remove(session_id) {
                                #[cfg(all(
                                    any(test, feature = "test-support"),
                                    feature = "experimental-h2-async"
                                ))]
                                crate::h2_packet_submission_test_probe::unknown_close_accepted(
                                    session_id,
                                );
                                session.close_application();
                                if let Some(server) = session.server() {
                                    let _ = server.close().await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                send_empty_response_with_headers(
                    &mut respond,
                    StatusCode::OK,
                    true,
                    response_headers,
                )
                .map_err(RealityH2ReliableDownlinkServerError::for_control_response)?;
                Ok(ReliableDownlinkH2Route::Handled(
                    ReliableDownlinkH2Outcome::Control(StatusCode::OK),
                ))
            }
        }
    }

    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h3"))]
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn route_h1_with_response_headers(
        &self,
        context: ReliableDownlinkH2RouteContext<'_>,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        self.route_h1_response(context, ReliableDownlinkH1Staging::Queued)
            .await
    }

    /// The actual H1 socket writer confirms candidate staging. The existing
    /// shared event-pump entry above retains H3's original queue semantics.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn route_h1_with_response_completion(
        &self,
        context: ReliableDownlinkH2RouteContext<'_>,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        self.route_h1_response(context, ReliableDownlinkH1Staging::WriterComplete)
            .await
    }

    pub(super) async fn route_h1_response(
        &self,
        context: ReliableDownlinkH2RouteContext<'_>,
        staging: ReliableDownlinkH1Staging,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        let ReliableDownlinkH2RouteContext {
            method,
            request_headers,
            session_id,
            packet_sequence_present,
            reliable_allowed,
            response_headers,
        } = context;
        let session_id = session_id.filter(|value| !value.is_empty());
        let request = match classify_reliable_downlink_request(
            method,
            request_headers,
            session_id.is_some(),
            packet_sequence_present,
            reliable_allowed,
        ) {
            Ok(request) => request,
            Err(error) => {
                let status = if matches!(
                    error,
                    crate::ReliableDownlinkRequestError::MissingAck
                        | crate::ReliableDownlinkRequestError::InvalidAck
                ) && session_id.and_then(|id| self.lookup(id)).is_none()
                {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    status,
                    true,
                    response_headers,
                )));
            }
        };
        self.route_classified_h1(request, session_id, response_headers, staging)
            .await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep classified H1 reliable-downlink attach, ACK-only, close, and session lifecycle transitions atomic"
    )]
    pub(super) async fn route_classified_h1(
        &self,
        request: ReliableDownlinkRequest,
        session_id: Option<&str>,
        response_headers: &HeaderMap,
        staging: ReliableDownlinkH1Staging,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        match request {
            ReliableDownlinkRequest::Legacy => Ok(ReliableDownlinkH1Route::Legacy),
            ReliableDownlinkRequest::InitialAttach { .. } => {
                let Some(session_id) = session_id else {
                    return Ok(ReliableDownlinkH1Route::Legacy);
                };
                if !self.session_id_is_admissible(session_id) {
                    return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                        StatusCode::BAD_REQUEST,
                        true,
                        response_headers,
                    )));
                }
                let session = match self.get_or_create(session_id) {
                    Ok(session) => session,
                    Err(SessionAdmissionError::AuthForbidden) => {
                        return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                            StatusCode::FORBIDDEN,
                            true,
                            response_headers,
                        )));
                    }
                    Err(SessionAdmissionError::Closed | SessionAdmissionError::Capacity) => {
                        return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            true,
                            response_headers,
                        )));
                    }
                    Err(SessionAdmissionError::ApplicationPolicy(error)) => {
                        return Err(error.into());
                    }
                    Err(SessionAdmissionError::PacketUp(error)) => return Err(error.into()),
                };
                self.serve_application_attach_h1(
                    session_id,
                    session,
                    request,
                    response_headers,
                    staging,
                )
                .await
            }
            ReliableDownlinkRequest::ResumeAttach { .. } => {
                let Some(session_id) = session_id else {
                    return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                        StatusCode::CONFLICT,
                        true,
                        response_headers,
                    )));
                };
                let session = match self.lookup_checked(session_id) {
                    Ok(Some(session)) => session,
                    Ok(None) => {
                        return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                            StatusCode::CONFLICT,
                            true,
                            response_headers,
                        )));
                    }
                    Err(SessionAdmissionError::AuthForbidden) => {
                        return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                            StatusCode::FORBIDDEN,
                            true,
                            response_headers,
                        )));
                    }
                    Err(_) => {
                        return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            true,
                            response_headers,
                        )));
                    }
                };
                self.serve_application_attach_h1(
                    session_id,
                    session,
                    request,
                    response_headers,
                    staging,
                )
                .await
            }
            ReliableDownlinkRequest::AckOnly { offset } => {
                self.route_h1_ack_only(session_id, offset, response_headers)
                    .await
            }
            ReliableDownlinkRequest::Close => {
                if let Some(session_id) = session_id {
                    match self.lookup_checked(session_id) {
                        Err(SessionAdmissionError::AuthForbidden) => {
                            return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                                StatusCode::FORBIDDEN,
                                true,
                                response_headers,
                            )));
                        }
                        Ok(Some(_)) => {
                            if let Some(session) = self.remove(session_id) {
                                session.close_application();
                                if let Some(server) = session.server() {
                                    let _ = server.close().await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::OK,
                    true,
                    response_headers,
                )))
            }
        }
    }

    pub(super) async fn route_h1_ack_only(
        &self,
        session_id: Option<&str>,
        offset: u64,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        let session = match session_id.map(|id| self.lookup_checked(id)) {
            Some(Ok(Some(session))) => session,
            Some(Err(SessionAdmissionError::AuthForbidden)) => {
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::FORBIDDEN,
                    true,
                    response_headers,
                )));
            }
            _ => {
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::CONFLICT,
                    true,
                    response_headers,
                )));
            }
        };
        let Some(server) = session.server() else {
            return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                StatusCode::CONFLICT,
                true,
                response_headers,
            )));
        };
        let (status, applied) = match server.ack_status(offset).await {
            Ok(result) => result,
            Err(RealityH2ReliableDownlinkServerError::ActorUnavailable) => {
                (StatusCode::CONFLICT, None)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(ReliableDownlinkH1Route::Handled(Self::h1_ack_response(
            status,
            applied,
            response_headers,
        )?))
    }

    pub(super) fn h1_empty_response(
        status: StatusCode,
        no_store: bool,
        response_headers: &HeaderMap,
    ) -> ReliableDownlinkH1Response {
        let mut headers = response_headers.clone();
        clear_ack_evidence(&mut headers);
        clear_fencing_evidence(&mut headers);
        if no_store {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        ReliableDownlinkH1Response {
            status,
            headers,
            body: None,
        }
    }

    pub(super) fn h1_ack_response(
        status: StatusCode,
        applied: Option<u64>,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH1Response, RealityH2ReliableDownlinkServerError> {
        let mut headers = response_headers.clone();
        if status == StatusCode::OK {
            write_ack_evidence(&mut headers, applied)?;
        } else {
            clear_ack_evidence(&mut headers);
        }
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(ReliableDownlinkH1Response {
            status,
            headers,
            body: None,
        })
    }

    /// Applies a packet-up piggyback ACK without creating a session or
    /// changing the packet-up response status.
    pub async fn acknowledge_packet_up(
        &self,
        session_id: Option<&str>,
        headers: &HeaderMap,
    ) -> PacketUpDownlinkAckOutcome {
        let offset = match parse_optional_ack(headers) {
            Ok(Some(offset)) => offset,
            Ok(None) => return PacketUpDownlinkAckOutcome::Absent,
            Err(_) => return PacketUpDownlinkAckOutcome::Malformed,
        };
        let Some(session_id) = session_id.filter(|value| !value.is_empty()) else {
            return PacketUpDownlinkAckOutcome::NoSession;
        };
        let Some(session) = self.lookup(session_id) else {
            return PacketUpDownlinkAckOutcome::NoSession;
        };
        self.acknowledge_packet_up_offset(session_id, &session, offset)
            .await
    }

    /// Admits one packet-up POST into the identity-bound application stream.
    ///
    /// A real upload may create the logical session. An optional downlink ACK
    /// is applied only after upload admission succeeds and never creates a
    /// session by itself.
    ///
    /// # Errors
    ///
    /// Returns session identity/capacity, actor creation, or bounded upload
    /// failures. Failed resource or duplicate-conflict admission does not
    /// mutate or tear down an otherwise valid session.
    pub async fn admit_packet_up(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        headers: &HeaderMap,
    ) -> Result<PacketUpAdmission, RealityH2ReliableDownlinkRegistryError> {
        self.admit_packet_up_from(session_id, sequence, payload, headers, None)
            .await
    }

    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up_from(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAdmission, RealityH2ReliableDownlinkRegistryError> {
        self.admit_packet_up_with_wait(session_id, sequence, payload, headers, None, peer).await
    }

    /// H1-only admission. Its caller keeps the original HTTP request deadline
    /// and cancellation around this future; dropping it drops the waiting
    /// payload, without starting another worker or changing inbox budgets.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up_h1(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        headers: &HeaderMap,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAdmission, RealityH2ReliableDownlinkRegistryError> {
        self.admit_packet_up_with_wait(
            session_id,
            sequence,
            payload,
            headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(context)),
            peer,
        )
        .await
    }

    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up_h2(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        headers: &HeaderMap,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAdmission, RealityH2ReliableDownlinkRegistryError> {
        self.admit_packet_up_with_wait(
            session_id,
            sequence,
            payload,
            headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(context)),
            peer,
        )
        .await
    }
    pub(super) async fn admit_packet_up_with_wait(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        headers: &HeaderMap,
        wait_for_capacity: Option<
            crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>,
        >,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAdmission, RealityH2ReliableDownlinkRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(RealityH2ReliableDownlinkRegistryError::InvalidSessionId);
        }
        let session = match self.get_or_create(session_id) {
            Ok(session) => session,
            Err(SessionAdmissionError::AuthForbidden) => {
                return Err(RealityH2ReliableDownlinkRegistryError::ClientAuthForbidden);
            }
            Err(SessionAdmissionError::Closed) => {
                return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
            }
            Err(SessionAdmissionError::Capacity) => {
                return Err(RealityH2ReliableDownlinkRegistryError::SessionCapacityExceeded);
            }
            Err(SessionAdmissionError::ApplicationPolicy(error)) => return Err(error.into()),
            Err(SessionAdmissionError::PacketUp(error)) => return Err(error.into()),
        };

        let admission = if self.inner.registry_policy.reject_buffer_overflow_immediately() {
            session.admit_packet(sequence, payload, peer)
        } else {
            match wait_for_capacity {
                Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(
                    context,
                )) => {
                    session
                        .admit_packet_when_ready(sequence, payload, context, peer)
                        .await
                }
                Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(
                    context,
                )) => {
                    session
                        .admit_packet_when_ready_h2(sequence, payload, context, peer)
                        .await
                }
                None => session.admit_packet(sequence, payload, peer),
            }
        };
        let accepted = match admission {
            Ok(accepted) => accepted,
            Err(error) => {
                if matches!(
                    &error,
                    RealityH2ReliableDownlinkRegistryError::PacketUp(packet_error)
                        if packet_up_error_is_terminal(packet_error)
                ) {
                    self.retire_session(session_id, &session).await;
                }
                return Err(error);
            }
        };
        let downlink_ack = match parse_optional_ack(headers) {
            Ok(Some(offset)) => {
                self.acknowledge_packet_up_offset(session_id, &session, offset)
                    .await
            }
            Ok(None) => PacketUpDownlinkAckOutcome::Absent,
            Err(_) => PacketUpDownlinkAckOutcome::Malformed,
        };
        Ok(PacketUpAdmission {
            accepted,
            downlink_ack,
        })
    }

}
