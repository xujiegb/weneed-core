// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, Bytes, Condvar, HeaderMap, Instant, LegacySessionControl,
    LegacyUploadReader, Mutex, Ordering, PacketUpDownlinkAckOutcome, PacketUpServerInbox,
    PacketUpServerPolicy, RealityH2ReliableDownlinkRegistry,
    RealityH2ReliableDownlinkRegistryError, RealityH2ReliableDownlinkServer,
    RealityH2ReliableDownlinkServerError, ReliableDownlinkH1Response, ReliableDownlinkH1Route,
    ReliableDownlinkH1Staging, ReliableDownlinkH2Outcome, ReliableDownlinkH2Route,
    ReliableDownlinkRequest, RetiredSessionTombstones, SendResponse, StatusCode,
    XhttpH2ApplicationPolicyError, XhttpH2ApplicationSession, XhttpH2LegacyApplicationBinding,
    XhttpH2LegacySessionLease, XhttpMtlsRequestAuth, attach_rejection_headers,
    attach_rejection_status, current_xhttp_mtls_auth, send_empty_response_with_headers, sleep,
    streaming_response_headers_with_applied,
};
use super::io_adapters::wait_for_termination;
use super::policy_types::{
    BeginApplicationAttachError, PendingApplicationAttach, RegistryApplicationPhase,
    RegistryApplicationState, RegistrySession, RegistrySessionState, RegistryState,
    RegistryTransition, RegistryUploadSource, RegistryUploadState, SessionAdmissionError,
};
#[cfg(any(feature = "experimental-h3", any(test, feature = "test-support")))]
use super::policy_types::ClosingRegistryActors;

impl RealityH2ReliableDownlinkRegistry {
    /// Selects stream-up as the upload source for this exact logical session.
    ///
    /// The first valid upload source wins. A packet-selected session, a
    /// duplicate stream-up, or a closed generation is rejected explicitly.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub fn register_stream_up(
        &self,
        session_id: &str,
        mut reader: LegacyUploadReader,
    ) -> Result<XhttpH2LegacySessionLease, RealityH2ReliableDownlinkRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(RealityH2ReliableDownlinkRegistryError::InvalidSessionId);
        }
        let session = self.get_or_create_registry_error(session_id)?;
        reader.rebind_control(session.legacy_control.clone());
        session.select_stream(reader)?;
        Ok(self.legacy_lease(session_id, session))
    }

    /// Atomically claims an ordinary stream-down application.
    ///
    /// The returned reader may still be unresolved and will block until the
    /// first valid packet-up or stream-up source arrives. A concurrent reliable
    /// attach wins or loses under the same application transition.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkRegistryError` if validation, state transition, or transport execution fails.
    pub fn claim_legacy_application(
        &self,
        session_id: &str,
    ) -> Result<XhttpH2LegacyApplicationBinding, RealityH2ReliableDownlinkRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(RealityH2ReliableDownlinkRegistryError::InvalidSessionId);
        }
        let session = self.get_or_create_registry_error(session_id)?;
        let upload = session.claim_legacy_application()?;
        Ok(XhttpH2LegacyApplicationBinding {
            upload,
            control: session.legacy_control.clone(),
            lease: self.legacy_lease(session_id, session),
        })
    }

    pub(super) async fn serve_application_attach(
        &self,
        session_id: &str,
        session: Arc<RegistrySession>,
        request: ReliableDownlinkRequest,
        respond: SendResponse<Bytes>,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH2Route, RealityH2ReliableDownlinkRegistryError> {
        let pending_attach = match session.begin_application_attach(request) {
            Ok(false) => None,
            Ok(true) => Some(PendingApplicationAttach {
                runtime: self.inner.runtime.clone(),
                registry: Arc::downgrade(&self.inner),
                session_id: session_id.to_owned(),
                session: Arc::clone(&session),
                handoff_timeout: self
                    .inner
                    .application_policy
                    .application_transition_timeout(),
                active: true,
            }),
            Err(BeginApplicationAttachError::Closed | BeginApplicationAttachError::Conflict) => {
                return Self::reject(respond, StatusCode::CONFLICT, response_headers)
                    .map_err(Into::into);
            }
            Err(BeginApplicationAttachError::Capacity) => {
                return Self::reject(respond, StatusCode::SERVICE_UNAVAILABLE, response_headers)
                    .map_err(Into::into);
            }
        };

        let server = match self.ensure_server(session_id, &session) {
            Ok(server) => server,
            Err(error) => {
                drop(pending_attach);
                return Err(error.into());
            }
        };
        let result = server
            .serve_h2_with_response_headers(request, respond, response_headers)
            .await;
        let streaming = matches!(&result, Ok(ReliableDownlinkH2Outcome::Streaming));
        if let Some(attach) = pending_attach {
            attach.complete(streaming);
        }
        if result.is_err() && server.termination().is_some() {
            session.close_application();
            self.remove_if_same(session_id, &session);
        }
        let outcome = result?;
        Ok(ReliableDownlinkH2Route::Handled(outcome))
    }

    pub(super) async fn serve_application_attach_h1(
        &self,
        session_id: &str,
        session: Arc<RegistrySession>,
        request: ReliableDownlinkRequest,
        response_headers: &HeaderMap,
        staging: ReliableDownlinkH1Staging,
    ) -> Result<ReliableDownlinkH1Route, RealityH2ReliableDownlinkRegistryError> {
        let pending_attach = match session.begin_application_attach(request) {
            Ok(false) => None,
            Ok(true) => Some(PendingApplicationAttach {
                runtime: self.inner.runtime.clone(),
                registry: Arc::downgrade(&self.inner),
                session_id: session_id.to_owned(),
                session: Arc::clone(&session),
                handoff_timeout: self
                    .inner
                    .application_policy
                    .application_transition_timeout(),
                active: true,
            }),
            Err(BeginApplicationAttachError::Closed | BeginApplicationAttachError::Conflict) => {
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::CONFLICT,
                    true,
                    response_headers,
                )));
            }
            Err(BeginApplicationAttachError::Capacity) => {
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    true,
                    response_headers,
                )));
            }
        };

        let server = match self.ensure_server(session_id, &session) {
            Ok(server) => server,
            Err(error) => {
                drop(pending_attach);
                return Err(error.into());
            }
        };
        let attach = match server.open_h1_attach(request, staging).await {
            Ok(attach) => attach,
            Err(RealityH2ReliableDownlinkServerError::State(error)) => {
                let status = attach_rejection_status(&error);
                let headers =
                    attach_rejection_headers(self.inner.h2_policy, response_headers, &error)?;
                drop(pending_attach);
                return Ok(ReliableDownlinkH1Route::Handled(
                    ReliableDownlinkH1Response {
                        status,
                        headers,
                        body: None,
                    },
                ));
            }
            Err(RealityH2ReliableDownlinkServerError::ActorUnavailable) => {
                drop(pending_attach);
                session.close_application();
                self.remove_if_same(session_id, &session);
                return Ok(ReliableDownlinkH1Route::Handled(Self::h1_empty_response(
                    StatusCode::CONFLICT,
                    true,
                    response_headers,
                )));
            }
            Err(error) => {
                drop(pending_attach);
                if server.termination().is_some() {
                    session.close_application();
                    self.remove_if_same(session_id, &session);
                }
                return Err(error.into());
            }
        };
        let (mut body, applied) = attach.into_parts();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
        body.set_application_generation_for_test(Arc::as_ptr(&session) as usize);
        let headers = streaming_response_headers_with_applied(
            self.inner.h2_policy,
            response_headers,
            applied,
            request.fencing_echo(),
        )?;
        if let Some(pending_attach) = pending_attach {
            body.set_ready_callback(move |streaming| pending_attach.complete(streaming));
        }
        Ok(ReliableDownlinkH1Route::Handled(
            ReliableDownlinkH1Response {
                status: StatusCode::OK,
                headers,
                body: Some(body),
            },
        ))
    }

    /// Transfers the unique bidirectional application session after a
    /// reliable stream-down attach has succeeded.
    ///
    /// # Errors
    ///
    /// Returns an explicit not-found, not-ready, or already-taken state. It
    /// never creates a logical session as a side effect.
    pub fn take_application(
        &self,
        session_id: &str,
    ) -> Result<XhttpH2ApplicationSession, RealityH2ReliableDownlinkRegistryError> {
        let session = self
            .lookup(session_id)
            .ok_or(RealityH2ReliableDownlinkRegistryError::SessionNotFound)?;
        self.take_application_from(session_id, session)
    }

    /// Transfers any ready reliable application without exposing its random
    /// wire session identifier to the application dispatcher.
    ///
    /// # Errors
    ///
    /// Returns a concrete claim failure only when a candidate changed to a
    /// terminal state during the claim. Concurrently claimed or no-longer-ready
    /// candidates are skipped; `Ok(None)` means no application is ready now.
    pub fn take_ready_application(
        &self,
    ) -> Result<Option<XhttpH2ApplicationSession>, RealityH2ReliableDownlinkRegistryError> {
        let candidates = {
            let registry = self.inner.lock_registry();
            registry
                .sessions
                .iter()
                .map(|(session_id, session)| (session_id.clone(), Arc::clone(session)))
                .collect::<Vec<_>>()
        };
        for (session_id, session) in candidates {
            // Do not nest the registry and per-session transition locks. The
            // readiness observation is advisory; the claim below is the
            // authoritative atomic transition.
            if !session.reliable_application_is_ready() {
                continue;
            }
            match self.take_application_from(&session_id, session) {
                Ok(application) => return Ok(Some(application)),
                Err(
                    RealityH2ReliableDownlinkRegistryError::ApplicationNotReady
                    | RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken
                    | RealityH2ReliableDownlinkRegistryError::ApplicationClosed
                    | RealityH2ReliableDownlinkRegistryError::SessionNotFound,
                ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub(super) fn take_application_from(
        &self,
        session_id: &str,
        session: Arc<RegistrySession>,
    ) -> Result<XhttpH2ApplicationSession, RealityH2ReliableDownlinkRegistryError> {
        let (reader, server) = session.take_reliable_application()?;
        Ok(XhttpH2ApplicationSession {
            runtime: self.inner.runtime.clone(),
            registry: Arc::downgrade(&self.inner),
            session_id: session_id.to_owned(),
            session,
            server,
            reader: Some(reader),
            closed: false,
        })
    }

    pub(super) async fn acknowledge_packet_up_offset(
        &self,
        session_id: &str,
        session: &Arc<RegistrySession>,
        offset: u64,
    ) -> PacketUpDownlinkAckOutcome {
        let Some(server) = session.server() else {
            return PacketUpDownlinkAckOutcome::NoSession;
        };
        if let Ok(applied) = server.acknowledge_applied(offset).await {
            PacketUpDownlinkAckOutcome::Applied(applied)
        } else {
            if server.termination().is_some() {
                session.close_application();
                self.remove_if_same(session_id, session);
            }
            PacketUpDownlinkAckOutcome::Rejected
        }
    }

    pub(super) async fn retire_session(&self, session_id: &str, session: &Arc<RegistrySession>) {
        session.close_application();
        self.remove_if_same(session_id, session);
        if let Some(server) = session.server() {
            let _ = server.close().await;
        }
    }

    /// Sends application bytes to an existing reliable-downlink actor.
    ///
    /// # Errors
    ///
    /// Returns `SessionNotFound` instead of creating a downlink-only session.
    pub async fn write(
        &self,
        session_id: &str,
        bytes: Bytes,
    ) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        let session = self
            .lookup(session_id)
            .ok_or(RealityH2ReliableDownlinkRegistryError::SessionNotFound)?;
        let server = session
            .server()
            .ok_or(RealityH2ReliableDownlinkRegistryError::ApplicationConflict)?;
        if let Err(error) = server.write(bytes).await {
            if server.termination().is_some() {
                session.close_application();
                self.remove_if_same(session_id, &session);
            }
            return Err(error.into());
        }
        Ok(())
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.inner.lock_registry().sessions.len()
    }

    /// Synchronously retires every logical session owned by this endpoint.
    ///
    /// Endpoint shutdown cannot await individual actors here. Closing the
    /// unified application state wakes blocking readers and aborting any lazy
    /// reliable actor prevents a detached generation from surviving shutdown.
    pub fn close_all(&self) {
        let sessions = {
            let mut registry = self.inner.lock_registry();
            registry.closed = true;
            registry.pending_sessions = 0;
            std::mem::take(&mut registry.sessions)
        };
        for session in sessions.into_values() {
            session.pending_quota_held.store(false, Ordering::Release);
            session.close_application();
            if let Some(server) = session.server() {
                server.abort();
            }
        }
    }

    /// Stops admission, wakes every application reader, and joins all reliable
    /// actors through their strict FIFO drain path. A failed actor cannot skip
    /// cleanup of its peers. If the outer deadline cancels this future after
    /// the registry was emptied, the retained owner aborts every taken actor.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    #[cfg(any(feature = "experimental-h3", any(test, feature = "test-support")))]
    pub async fn close_all_gracefully(
        &self,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        let sessions = {
            let mut registry = self.inner.lock_registry();
            registry.closed = true;
            registry.pending_sessions = 0;
            std::mem::take(&mut registry.sessions)
        };
        for session in sessions.values() {
            session.pending_quota_held.store(false, Ordering::Release);
            session.close_application();
        }
        let mut closing = ClosingRegistryActors {
            servers: sessions
                .values()
                .filter_map(|session| session.server())
                .collect(),
            completed: false,
        };
        let mut operations = tokio::task::JoinSet::new();
        for server in &closing.servers {
            let server = server.clone();
            operations.spawn(async move {
                let result = server.close_gracefully().await;
                // The public compatible close fallback has its own bounded
                // abort wait. This owner must still join a late terminal event.
                let _ = server.wait_terminated().await;
                result
            });
        }
        let mut first_error = None;
        while let Some(result) = operations.join_next().await {
            if result.is_err() {
                for server in &closing.servers {
                    server.abort();
                }
            }
            let result = result.unwrap_or(Err(
                RealityH2ReliableDownlinkServerError::InvariantViolation,
            ));
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        for server in &closing.servers {
            let _ = server.wait_terminated().await;
        }
        closing.completed = true;
        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn session_id_is_admissible(&self, session_id: &str) -> bool {
        !session_id.is_empty()
            && session_id.len() <= self.inner.registry_policy.max_session_id_bytes()
    }

    pub(super) fn reject(
        mut respond: SendResponse<Bytes>,
        status: StatusCode,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH2Route, RealityH2ReliableDownlinkServerError> {
        send_empty_response_with_headers(&mut respond, status, true, response_headers)?;
        Ok(ReliableDownlinkH2Route::Handled(
            ReliableDownlinkH2Outcome::Rejected(status),
        ))
    }

    /// Returns whether the retired `sessionId` tombstone table has been allocated (strictly false
    /// when no `serverClientAuthGen` rotation has caused an old-generation session to retire).
    #[must_use]
    pub fn tombstones_allocated(&self) -> bool {
        self.inner.lock_registry().retired_tombstones.is_some()
    }

    /// Returns the number of entries currently held in the independent retired `sessionId` tombstone table.
    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.inner
            .lock_registry()
            .retired_tombstones
            .as_ref()
            .map_or(0, RetiredSessionTombstones::len)
    }

    /// Checks session slot generation, principal-first isolation, and tombstone rules under the
    /// active registry lock. Used by all lookup/admit paths and directly testable.
    fn check_existing_slot_auth_locked(
        &self,
        registry: &mut RegistryState,
        session_id: &str,
        existing: &Arc<RegistrySession>,
        req_auth: &XhttpMtlsRequestAuth,
    ) -> Result<(), (SessionAdmissionError, Option<Arc<RegistrySession>>)> {
        let cur_gen = req_auth.current_gen();
        registry.latest_auth_gen = registry.latest_auth_gen.max(cur_gen);

        if req_auth.inflight_admitted && req_auth.conn_auth_gen < cur_gen {
            // One-time in-flight delivery permit: allow finishing bytes into the already-open slot
            // only if the subject was NOT explicitly revoked and principal/gen still match the slot.
            if req_auth.is_explicitly_revoked()
                || req_auth.is_expired()
                || existing.slot_auth_gen != req_auth.conn_auth_gen
                || existing.slot_principal != req_auth.verified_principal
            {
                return Err((SessionAdmissionError::AuthForbidden, None));
            }
            return Ok(());
        }

        if !req_auth.allows_new_request() {
            return Err((SessionAdmissionError::AuthForbidden, None));
        }

        if existing.slot_auth_gen < cur_gen {
            // Current-gen connection hit an old-gen draining slot:
            // Spec L628 principal-first rule:
            // - Different principal -> stream-level 403 WITHOUT tearing down the original owner's slot.
            // - Same principal -> retire old slot atomically into tombstones and return 403.
            if req_auth.verified_principal != existing.slot_principal {
                return Err((SessionAdmissionError::AuthForbidden, None));
            }
            let retired = if registry
                .sessions
                .get(session_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, existing))
            {
                let removed = registry.sessions.remove(session_id);
                if let Some(ref rem) = removed {
                    rem.release_pending_quota_locked(registry);
                    self.inner
                        .record_retired_tombstone_locked(registry, session_id, rem);
                }
                removed
            } else {
                None
            };
            return Err((SessionAdmissionError::AuthForbidden, retired));
        }

        // Same generation: forbid mixing verified cert leg with no-cert leg or different principals.
        if existing.slot_principal != req_auth.verified_principal {
            return Err((SessionAdmissionError::AuthForbidden, None));
        }
        Ok(())
    }

    pub(super) fn lookup_checked(
        &self,
        session_id: &str,
    ) -> Result<Option<Arc<RegistrySession>>, SessionAdmissionError> {
        if !self.session_id_is_admissible(session_id) {
            return Ok(None);
        }
        let req_auth = current_xhttp_mtls_auth();
        let (session, retired_to_close, auth_err) = {
            let mut registry = self.inner.lock_registry();
            if registry.closed {
                return Ok(None);
            }
            if let Some(existing) = registry.sessions.get(session_id).cloned() {
                if let Some(ref auth) = req_auth
                    && auth.has_client_auth_policy
                {
                    match self.check_existing_slot_auth_locked(
                        &mut registry,
                        session_id,
                        &existing,
                        auth,
                    ) {
                        Ok(()) => (Some(existing), None, None),
                        Err((err, retired)) => (None, retired, Some(err)),
                    }
                } else {
                    (Some(existing), None, None)
                }
            } else if let Some(ref auth) = req_auth
                && auth.has_client_auth_policy
            {
                registry.latest_auth_gen = registry.latest_auth_gen.max(auth.current_gen());
                if !auth.allows_new_request() {
                    (None, None, Some(SessionAdmissionError::AuthForbidden))
                } else if let Some(tombstones) = registry.retired_tombstones.as_mut()
                    && tombstones
                        .lookup_active(session_id, Instant::now())
                        .is_some()
                {
                    (None, None, Some(SessionAdmissionError::AuthForbidden))
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            }
        };
        if let Some(retired) = retired_to_close {
            retired.close_application();
        }
        if let Some(err) = auth_err {
            return Err(err);
        }
        let Some(session) = session else {
            return Ok(None);
        };
        let server_terminated = session
            .server()
            .is_some_and(|server| server.termination().is_some());
        if server_terminated
            || session.application_is_closed()
            || session.legacy_control.is_cancelled()
        {
            session.close_application();
            self.inner.remove_if_same(session_id, &session);
            return Ok(None);
        }
        Ok(Some(session))
    }

    pub(super) fn lookup(&self, session_id: &str) -> Option<Arc<RegistrySession>> {
        self.lookup_checked(session_id).ok().flatten()
    }

    pub(super) fn get_or_create(
        &self,
        session_id: &str,
    ) -> Result<Arc<RegistrySession>, SessionAdmissionError> {
        let req_auth = current_xhttp_mtls_auth();
        loop {
            match self.lookup_checked(session_id) {
                Ok(Some(current)) => return Ok(current),
                Ok(None) => {}
                Err(err) => return Err(err),
            }

            if self.inner.lock_registry().closed {
                return Err(SessionAdmissionError::Closed);
            }

            let candidate = self.create_session(req_auth.as_ref())?;
            let mut registry = self.inner.lock_registry();
            if registry.closed {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Closed);
            }
            if let Some(current) = registry.sessions.get(session_id).cloned() {
                if let Some(ref auth) = req_auth
                    && auth.has_client_auth_policy
                    && let Err((err, retired)) = self.check_existing_slot_auth_locked(
                        &mut registry,
                        session_id,
                        &current,
                        auth,
                    )
                {
                    drop(registry);
                    candidate.close_application();
                    if let Some(rem) = retired {
                        rem.close_application();
                    }
                    return Err(err);
                }
                drop(registry);
                candidate.close_application();
                drop(candidate);
                let server_terminated = current
                    .server()
                    .is_some_and(|server| server.termination().is_some());
                if server_terminated
                    || current.application_is_closed()
                    || current.legacy_control.is_cancelled()
                {
                    current.close_application();
                    self.inner.remove_if_same(session_id, &current);
                    continue;
                }
                return Ok(current);
            }
            if let Some(ref auth) = req_auth
                && auth.has_client_auth_policy
            {
                registry.latest_auth_gen = registry.latest_auth_gen.max(auth.current_gen());
                if !auth.allows_new_request()
                    || registry
                        .retired_tombstones
                        .as_mut()
                        .is_some_and(|t| t.lookup_active(session_id, Instant::now()).is_some())
                {
                    drop(registry);
                    candidate.close_application();
                    return Err(SessionAdmissionError::AuthForbidden);
                }
            }
            if registry.sessions.len() >= self.inner.registry_policy.max_sessions()
                || self
                    .inner
                    .registry_policy
                    .max_pending_sessions()
                    .is_some_and(|cap| registry.pending_sessions >= cap)
            {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Capacity);
            }
            registry.pending_sessions += 1;
            candidate.pending_quota_held.store(true, Ordering::Release);
            registry
                .sessions
                .insert(session_id.to_owned(), Arc::clone(&candidate));
            drop(registry);
            self.monitor_session(session_id, &candidate);
            return Ok(candidate);
        }
    }

    pub(super) fn get_or_create_registry_error(
        &self,
        session_id: &str,
    ) -> Result<Arc<RegistrySession>, RealityH2ReliableDownlinkRegistryError> {
        match self.get_or_create(session_id) {
            Ok(session) => Ok(session),
            Err(SessionAdmissionError::AuthForbidden) => {
                Err(RealityH2ReliableDownlinkRegistryError::ClientAuthForbidden)
            }
            Err(SessionAdmissionError::Closed) => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
            }
            Err(SessionAdmissionError::Capacity) => {
                Err(RealityH2ReliableDownlinkRegistryError::SessionCapacityExceeded)
            }
            Err(SessionAdmissionError::ApplicationPolicy(error)) => Err(error.into()),
            Err(SessionAdmissionError::PacketUp(error)) => Err(error.into()),
        }
    }

    pub(super) fn create_session(
        &self,
        req_auth: Option<&XhttpMtlsRequestAuth>,
    ) -> Result<Arc<RegistrySession>, SessionAdmissionError> {
        let packet_upload = PacketUpServerInbox::new_with_policy_and_listener_budget(
            self.inner.application_policy.packet_limits(),
            self.inner.cancellation.clone(),
            PacketUpServerPolicy::default(),
            self.inner.listener_budget.clone(),
        );
        let packet_reader = packet_upload
            .take_reader()
            .map_err(SessionAdmissionError::PacketUp)?;
        let pending_deadline = Instant::now()
            .checked_add(
                self.inner
                    .application_policy
                    .application_transition_timeout(),
            )
            .ok_or(SessionAdmissionError::ApplicationPolicy(
                XhttpH2ApplicationPolicyError::ApplicationTransitionTimeoutOutOfRange,
            ))?;
        let (slot_auth_gen, slot_principal, slot_auth_gen_handle) = match req_auth {
            Some(auth) if auth.has_client_auth_policy => (
                auth.conn_auth_gen,
                auth.verified_principal,
                auth.current_auth_gen.clone(),
            ),
            _ => (0, None, None),
        };
        Ok(Arc::new(RegistrySession {
            registry: Arc::downgrade(&self.inner),
            pending_quota_held: AtomicBool::new(false),
            enforce_full_pairing_deadline: self
                .inner
                .registry_policy
                .max_pending_sessions()
                .is_some(),
            slot_auth_gen,
            slot_principal,
            slot_auth_gen_handle,
            server: Mutex::new(None),
            packet_upload,
            transition: Arc::new(RegistryTransition {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                identity84: crate::core_remote_remaining84::identity(),
                state: Mutex::new(RegistrySessionState {
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    closed84: None,
                    downlink_paired: false,
                    uplink_anchored: false,
                    application: RegistryApplicationState {
                        phase: RegistryApplicationPhase::Pending,
                        pending_attaches: 0,
                        max_pending_attaches: self
                            .inner
                            .application_policy
                            .max_pending_application_attaches(),
                        pending_deadline,
                        #[cfg(feature = "experimental-h1-async")]
                        ready_at: None,
                        #[cfg(feature = "experimental-h1-async")]
                        claimed_at: None,
                    },
                    upload: RegistryUploadState {
                        source: RegistryUploadSource::Unresolved,
                        packet_reader: Some(packet_reader),
                        stream_reader: None,
                        reader_taken: false,
                    },
                }),
                selected: Condvar::new(),
                #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
                selected_async: tokio::sync::Notify::new(),
                #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
                cancellation: self.inner.cancellation.clone(),
            }),
            legacy_control: LegacySessionControl::new(),
        }))
    }

    pub(super) fn monitor_session(&self, session_id: &str, session: &Arc<RegistrySession>) {
        let registry = Arc::downgrade(&self.inner);
        let identity = Arc::downgrade(session);
        let cancelled_session_id = session_id.to_owned();
        let control = session.legacy_control.clone();
        self.inner.runtime.spawn(async move {
            control.cancelled().await;
            let (Some(registry), Some(identity)) = (registry.upgrade(), identity.upgrade()) else {
                return;
            };
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            control.with_observed_registry_cancel84(|| identity.close_application());
            #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
            identity.close_application();
            registry.remove_if_same(&cancelled_session_id, &identity);
        });

        let registry = Arc::downgrade(&self.inner);
        let identity = Arc::downgrade(session);
        let pending_session_id = session_id.to_owned();
        let pending_timeout = self
            .inner
            .application_policy
            .application_transition_timeout();
        self.inner.runtime.spawn(async move {
            sleep(pending_timeout).await;
            let (Some(registry), Some(identity)) = (registry.upgrade(), identity.upgrade()) else {
                return;
            };
            if identity.expire_pending_session() {
                registry.remove_if_same(&pending_session_id, &identity);
                if let Some(server) = identity.server() {
                    let _ = server.close().await;
                }
            }
        });
    }

    pub(super) fn ensure_server(
        &self,
        session_id: &str,
        session: &Arc<RegistrySession>,
    ) -> Result<RealityH2ReliableDownlinkServer, RealityH2ReliableDownlinkServerError> {
        if let Some(server) = session.server() {
            return Ok(server);
        }
        let mut slot = session
            .server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(server) = slot.as_ref() {
            return Ok(server.clone());
        }
        // Closing the application precedes a graceful owner's actor snapshot.
        // Checking under the creation slot lock prevents a late lazy actor
        // from appearing after that owner has collected every existing one.
        if session.application_is_closed() {
            return Err(RealityH2ReliableDownlinkServerError::ActorUnavailable);
        }
        let server = RealityH2ReliableDownlinkServer::spawn_on_runtime(
            &self.inner.runtime,
            self.inner.cancellation.clone(),
            self.inner.h2_policy,
            self.inner.write_budget.clone(),
        );
        *slot = Some(server.clone());
        drop(slot);
        self.monitor_server(session_id, session, &server);
        if session.application_is_closed() {
            server.abort();
            return Err(RealityH2ReliableDownlinkServerError::ActorUnavailable);
        }
        Ok(server)
    }

    pub(super) fn monitor_server(
        &self,
        session_id: &str,
        session: &Arc<RegistrySession>,
        server: &RealityH2ReliableDownlinkServer,
    ) {
        let mut termination = server.subscribe_termination();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let counter84 = server.fault_counter84();
        let registry = Arc::downgrade(&self.inner);
        let identity = Arc::downgrade(session);
        let session_id = session_id.to_owned();
        self.inner.runtime.spawn(async move {
            wait_for_termination(&mut termination).await;
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            crate::core_remote_remaining84::fatal_terminated(&counter84, *termination.borrow());
            let (Some(registry), Some(identity)) = (registry.upgrade(), identity.upgrade()) else {
                return;
            };
            identity.close_application();
            let removed = registry.remove_if_same(&session_id, &identity);
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            {
                let absent = !registry
                    .lock_registry()
                    .sessions
                    .get(&session_id)
                    .is_some_and(|current| Arc::ptr_eq(current, &identity));
                crate::core_remote_remaining84::fatal_registry_closed(&counter84, removed, absent);
            }
            #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
            let _ = removed;
        });
    }

    pub(super) fn legacy_lease(
        &self,
        session_id: &str,
        session: Arc<RegistrySession>,
    ) -> XhttpH2LegacySessionLease {
        XhttpH2LegacySessionLease {
            registry: Arc::downgrade(&self.inner),
            session_id: session_id.to_owned(),
            session,
        }
    }

    pub(super) fn remove(&self, session_id: &str) -> Option<Arc<RegistrySession>> {
        let mut registry = self.inner.lock_registry();
        let removed = registry.sessions.remove(session_id);
        if let Some(session) = &removed {
            session.release_pending_quota_locked(&mut registry);
            self.inner
                .record_retired_tombstone_locked(&mut registry, session_id, session);
        }
        removed
    }

    pub(super) fn remove_if_same(&self, session_id: &str, session: &Arc<RegistrySession>) {
        self.inner.remove_if_same(session_id, session);
    }
}

