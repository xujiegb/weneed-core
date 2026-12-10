// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Duration, Instant, LegacyUploadReader, MutexGuard, Ordering, PacketInboxError,
    PacketUpAccept, PacketUpServerError, PacketUpServerReader,
    RealityH2ReliableDownlinkRegistryError, RealityH2ReliableDownlinkServer,
    ReliableDownlinkRequest, RetiredSessionRecord, RetiredSessionTombstones, SocketAddr,
    XhttpH2UnifiedUploadReader, io, retired_tombstone_ttl,
};
use super::policy_types::{
    BeginApplicationAttachError, FinishApplicationAttach, RegistryApplicationPhase,
    RegistryInner, RegistrySession, RegistrySessionState, RegistryState, RegistryUploadSource,
    RegistryUploadTerminal,
};

impl RegistryInner {
    pub(super) fn lock_registry(&self) -> MutexGuard<'_, RegistryState> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn tombstone_ttl(&self) -> Duration {
        self.registry_policy.tombstone_ttl.unwrap_or_else(|| {
            retired_tombstone_ttl(
                None,
                self.application_policy.application_transition_timeout(),
            )
        })
    }

    /// Atomically publishes a retired `sessionId` tombstone under `lock_registry()` ONLY when the
    /// retiring session belongs to an older `serverClientAuthGen` (`slot_auth_gen < current_gen`).
    /// Never allocates when no auth rotation has occurred.
    pub(super) fn record_retired_tombstone_locked(
        &self,
        registry: &mut RegistryState,
        session_id: &str,
        session: &RegistrySession,
    ) {
        let current_gen = session.current_observed_auth_gen(registry.latest_auth_gen);
        registry.latest_auth_gen = registry.latest_auth_gen.max(current_gen);
        if session.slot_auth_gen < current_gen {
            let now = Instant::now();
            let expires_at = now + self.tombstone_ttl();
            let max_entries = self.registry_policy.max_retired_tombstones;
            let table = registry
                .retired_tombstones
                .get_or_insert_with(|| RetiredSessionTombstones::new(max_entries));
            table.insert(
                session_id,
                RetiredSessionRecord {
                    retired_auth_gen: session.slot_auth_gen,
                    principal: session.slot_principal,
                    expires_at,
                },
                now,
            );
        }
    }

    pub(super) fn remove_if_same(&self, session_id: &str, session: &Arc<RegistrySession>) -> bool {
        let mut registry = self.lock_registry();
        if registry
            .sessions
            .get(session_id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            if let Some(removed) = registry.sessions.remove(session_id) {
                removed.release_pending_quota_locked(&mut registry);
                self.record_retired_tombstone_locked(&mut registry, session_id, &removed);
            }
            true
        } else {
            false
        }
    }
}

impl RegistrySession {
    pub(super) fn current_observed_auth_gen(&self, registry_latest_gen: u64) -> u64 {
        let handle_gen = self
            .slot_auth_gen_handle
            .as_ref()
            .map_or(self.slot_auth_gen, |h| h.load(Ordering::Acquire));
        handle_gen.max(registry_latest_gen)
    }
    pub(super) fn maybe_promote_pending_quota(&self) {
        if self.pending_quota_held.swap(false, Ordering::AcqRel)
            && let Some(registry) = self.registry.upgrade()
        {
            let mut guard = registry.lock_registry();
            guard.pending_sessions = guard.pending_sessions.saturating_sub(1);
        }
    }

    pub(super) fn release_pending_quota_locked(&self, state: &mut RegistryState) {
        if self.pending_quota_held.swap(false, Ordering::AcqRel) {
            state.pending_sessions = state.pending_sessions.saturating_sub(1);
        }
    }

    pub(super) fn mark_stream_up_anchored(&self) {
        let mut state = self.lock_transition();
        state.uplink_anchored = true;
        let promote = state.downlink_paired;
        drop(state);
        if promote {
            self.maybe_promote_pending_quota();
        }
    }

    pub(super) fn server(&self) -> Option<RealityH2ReliableDownlinkServer> {
        self.server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn lock_transition(&self) -> MutexGuard<'_, RegistrySessionState> {
        self.transition
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn close_transition_locked(
        &self,
        state: &mut RegistrySessionState,
    ) -> (Option<PacketUpServerReader>, Option<LegacyUploadReader>) {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if state.closed84.is_none() {
            state.closed84 = Some(crate::core_remote_remaining84::Closed {
                registry: self.transition.identity84,
                at: Instant::now(),
                source: self.legacy_control.registry_close_source84(),
                peer_source: self.legacy_control.registry_close_peer_source90(),
            });
        }
        state.application.phase = RegistryApplicationPhase::Closed;
        state.upload.source = RegistryUploadSource::Closed;
        let readers = (
            state.upload.packet_reader.take(),
            state.upload.stream_reader.take(),
        );
        self.transition.notify_readers();
        readers
    }

    pub(super) fn finish_close(&self, readers: (Option<PacketUpServerReader>, Option<LegacyUploadReader>)) {
        drop(readers);
        self.packet_upload.close();
        self.legacy_control.cancel();
    }

    pub(super) fn application_is_closed(&self) -> bool {
        self.lock_transition().application.phase == RegistryApplicationPhase::Closed
    }

    pub(super) fn begin_application_attach(
        &self,
        request: ReliableDownlinkRequest,
    ) -> Result<bool, BeginApplicationAttachError> {
        let mut state = self.lock_transition();
        match state.application.phase {
            RegistryApplicationPhase::Pending => {
                if !matches!(
                    request,
                    ReliableDownlinkRequest::InitialAttach { .. }
                        | ReliableDownlinkRequest::ResumeAttach { .. }
                ) {
                    return Err(BeginApplicationAttachError::Conflict);
                }
                if state.application.pending_attaches >= state.application.max_pending_attaches {
                    return Err(BeginApplicationAttachError::Capacity);
                }
                state.application.pending_attaches = state
                    .application
                    .pending_attaches
                    .checked_add(1)
                    .ok_or(BeginApplicationAttachError::Capacity)?;
                Ok(true)
            }
            RegistryApplicationPhase::ReliableReady | RegistryApplicationPhase::ReliableTaken => {
                Ok(false)
            }
            RegistryApplicationPhase::LegacyTaken => Err(BeginApplicationAttachError::Conflict),
            RegistryApplicationPhase::Closed => Err(BeginApplicationAttachError::Closed),
        }
    }

    pub(super) fn finish_pending_application_attach(&self, streaming: bool) -> FinishApplicationAttach {
        let mut state = self.lock_transition();
        state.application.pending_attaches = state.application.pending_attaches.saturating_sub(1);
        if state.application.phase != RegistryApplicationPhase::Pending {
            return FinishApplicationAttach::None;
        }
        if streaming {
            state.application.phase = RegistryApplicationPhase::ReliableReady;
            state.downlink_paired = true;
            #[cfg(feature = "experimental-h1-async")]
            {
                state.application.ready_at = Some(Instant::now());
            }
            let promote = state.uplink_anchored;
            drop(state);
            if promote {
                self.maybe_promote_pending_quota();
            }
            return FinishApplicationAttach::Ready;
        }
        if state.application.pending_attaches == 0
            && Instant::now() >= state.application.pending_deadline
        {
            let readers = self.close_transition_locked(&mut state);
            drop(state);
            self.finish_close(readers);
            return FinishApplicationAttach::Retire;
        }
        FinishApplicationAttach::None
    }

    pub(super) fn expire_pending_session(&self) -> bool {
        let mut state = self.lock_transition();
        let pending_application = state.application.phase == RegistryApplicationPhase::Pending
            && state.application.pending_attaches == 0;
        let unresolved_upload = state.upload.source == RegistryUploadSource::Unresolved
            || (self.enforce_full_pairing_deadline && !state.uplink_anchored);
        let unresolved_legacy =
            state.application.phase == RegistryApplicationPhase::LegacyTaken && unresolved_upload;
        let unpaired_reliable = self.enforce_full_pairing_deadline
            && matches!(
                state.application.phase,
                RegistryApplicationPhase::ReliableReady | RegistryApplicationPhase::ReliableTaken
            )
            && state.application.pending_attaches == 0
            && (!state.uplink_anchored || !state.downlink_paired);
        if (pending_application || unresolved_legacy || unpaired_reliable)
            && Instant::now() >= state.application.pending_deadline
        {
            let readers = self.close_transition_locked(&mut state);
            drop(state);
            self.finish_close(readers);
            true
        } else {
            false
        }
    }

    pub(super) fn expire_ready_application(&self) -> bool {
        let mut state = self.lock_transition();
        if state.application.phase == RegistryApplicationPhase::ReliableReady {
            let readers = self.close_transition_locked(&mut state);
            drop(state);
            self.finish_close(readers);
            true
        } else {
            false
        }
    }

    pub(super) fn reliable_application_is_taken(&self) -> bool {
        self.lock_transition().application.phase == RegistryApplicationPhase::ReliableTaken
    }

    pub(super) fn reliable_application_is_ready(&self) -> bool {
        self.lock_transition().application.phase == RegistryApplicationPhase::ReliableReady
    }

    pub(super) fn claim_legacy_application(
        &self,
    ) -> Result<XhttpH2UnifiedUploadReader, RealityH2ReliableDownlinkRegistryError> {
        let mut state = self.lock_transition();
        match state.application.phase {
            RegistryApplicationPhase::Pending if state.application.pending_attaches == 0 => {
                if state.upload.source == RegistryUploadSource::Closed {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
                }
                if state.upload.reader_taken {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken);
                }
                state.application.phase = RegistryApplicationPhase::LegacyTaken;
                state.downlink_paired = true;
                state.upload.reader_taken = true;
                let promote = state.uplink_anchored;
                drop(state);
                if promote {
                    self.maybe_promote_pending_quota();
                }
                Ok(XhttpH2UnifiedUploadReader {
                    transition: Arc::clone(&self.transition),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    trace84: crate::core_remote_remaining84::ReaderTrace::new(
                        self.transition.identity84,
                    ),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    selected_closed84: None,
                    reader: None,
                    terminal: None,
                })
            }
            RegistryApplicationPhase::Pending
            | RegistryApplicationPhase::ReliableReady
            | RegistryApplicationPhase::ReliableTaken
            | RegistryApplicationPhase::LegacyTaken => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationConflict)
            }
            RegistryApplicationPhase::Closed => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
            }
        }
    }

    pub(super) fn take_reliable_application(
        &self,
    ) -> Result<
        (XhttpH2UnifiedUploadReader, RealityH2ReliableDownlinkServer),
        RealityH2ReliableDownlinkRegistryError,
    > {
        let server = self
            .server()
            .ok_or(RealityH2ReliableDownlinkRegistryError::ApplicationNotReady)?;
        let mut state = self.lock_transition();
        match state.application.phase {
            RegistryApplicationPhase::Pending => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationNotReady)
            }
            RegistryApplicationPhase::ReliableReady => {
                if state.upload.source == RegistryUploadSource::Closed {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
                }
                if state.upload.reader_taken {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken);
                }
                state.application.phase = RegistryApplicationPhase::ReliableTaken;
                #[cfg(feature = "experimental-h1-async")]
                {
                    state.application.claimed_at = Some(Instant::now());
                }
                state.upload.reader_taken = true;
                drop(state);
                Ok((
                    XhttpH2UnifiedUploadReader {
                        transition: Arc::clone(&self.transition),
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        trace84: crate::core_remote_remaining84::ReaderTrace::new(
                            self.transition.identity84,
                        ),
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        selected_closed84: None,
                        reader: None,
                        terminal: None,
                    },
                    server,
                ))
            }
            RegistryApplicationPhase::ReliableTaken => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken)
            }
            RegistryApplicationPhase::LegacyTaken => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationConflict)
            }
            RegistryApplicationPhase::Closed => {
                Err(RealityH2ReliableDownlinkRegistryError::SessionNotFound)
            }
        }
    }

    pub(super) fn admit_packet(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, RealityH2ReliableDownlinkRegistryError> {
        self.admit_packet_with_authority(sequence, &mut Some(payload), None, peer)?
            .ok_or(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    }

    pub(super) fn admit_packet_with_authority(
        &self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        lifetime: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority<'_>>,
        peer: Option<SocketAddr>,
    ) -> Result<Option<PacketUpAccept>, RealityH2ReliableDownlinkRegistryError> {
        let mut state = self.lock_transition();
        if lifetime
            .is_some_and(crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::is_finished)
        {
            return Ok(None);
        }
        if state.application.phase == RegistryApplicationPhase::Closed {
            return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
        }
        match state.upload.source {
            RegistryUploadSource::Unresolved | RegistryUploadSource::Packet => {}
            RegistryUploadSource::Stream => {
                return Err(RealityH2ReliableDownlinkRegistryError::UploadSourceConflict);
            }
            RegistryUploadSource::Closed => {
                return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
            }
        }
        let accepted = self
            .packet_upload
            .admit_with_authority(sequence, payload, lifetime, peer)?;
        if accepted.is_some() && state.upload.source == RegistryUploadSource::Unresolved {
            state.upload.source = RegistryUploadSource::Packet;
            self.transition.notify_readers();
        }
        let mut promote = false;
        if accepted.is_some() && self.packet_upload.has_anchored_first_data() {
            state.uplink_anchored = true;
            promote = state.downlink_paired;
        }
        drop(state);
        if promote {
            self.maybe_promote_pending_quota();
        }
        Ok(accepted)
    }

    pub(super) async fn admit_packet_when_ready_h2(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, RealityH2ReliableDownlinkRegistryError> {
        let mut payload = Some(payload);
        let mut wait: Option<crate::xhttp_h1_packet_backpressure::H1PacketCapacityWait<'_>> = None;
        loop {
            let changed = self.packet_upload.admission_changed();
            tokio::pin!(changed);
            if wait.is_some() {
                changed.as_mut().enable();
            }
            match self.admit_packet_with_authority(
                sequence,
                &mut payload,
                Some(
                    crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::H2(
                        context.lifetime,
                    ),
                ),
                peer,
            ) {
                Err(RealityH2ReliableDownlinkRegistryError::PacketUp(
                    error @ PacketUpServerError::Inbox(
                        PacketInboxError::PacketBudgetExceeded
                        | PacketInboxError::ByteBudgetExceeded,
                    ),
                )) => context.observation.budget_rejected(error),
                Ok(None) => return std::future::pending().await,
                Ok(Some(accepted)) => {
                    if let Some(wait) = wait.as_mut() {
                        wait.admitted();
                    }
                    return Ok(accepted);
                }
                Err(error) => return Err(error),
            }
            if wait.is_none() {
                let Some(pending) = payload.as_ref() else {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
                };
                wait = Some(context.observation.begin(pending, pending.capacity()));
                continue;
            }
            tokio::select! { biased;
                () = self.packet_upload.cancelled() => {},
                () = &mut changed => {},
            }
        }
    }
    pub(super) async fn admit_packet_when_ready(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, RealityH2ReliableDownlinkRegistryError> {
        let mut payload = Some(payload);
        let mut wait: Option<crate::xhttp_h1_packet_backpressure::H1PacketCapacityWait<'_>> = None;
        loop {
            let changed = self.packet_upload.admission_changed();
            tokio::pin!(changed);
            if wait.is_some() {
                changed.as_mut().enable();
            }
            // The existing transition -> inbox lock order remains entirely
            // synchronous. Recheck closure, upload source and dedup on every
            // wake, and publish Packet source only after actual admission.
            match self.admit_packet_with_authority(
                sequence,
                &mut payload,
                Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::H1(context.lifetime)),
                peer,
            ) {
                Err(RealityH2ReliableDownlinkRegistryError::PacketUp(
                    PacketUpServerError::Inbox(
                        PacketInboxError::PacketBudgetExceeded
                        | PacketInboxError::ByteBudgetExceeded,
                    ),
                )) => {}
                Ok(None) => {
                    // The original H1 timeout/forced branch returns its own
                    // typed connection end and drops this entire future.
                    // Do not turn request expiry into a session error/500.
                    return std::future::pending().await;
                }
                Ok(Some(accepted)) => {
                    if let Some(wait) = wait.as_mut() {
                        wait.admitted();
                    }
                    return Ok(accepted);
                }
                Err(error) => return Err(error),
            }
            if wait.is_none() {
                let Some(pending) = payload.as_ref() else {
                    return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
                };
                wait = Some(context.observation.begin(pending, pending.capacity()));
                // The uncontended path does not register a Notify waiter.
                // After the first rejection, register before retrying; a
                // release in this gap is then seen by the recheck, not lost.
                continue;
            }
            tokio::select! {
                biased;
                () = self.packet_upload.cancelled() => {}
                () = &mut changed => {}
            }
        }
    }

    pub(super) fn select_stream(
        &self,
        reader: LegacyUploadReader,
    ) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        let mut state = self.lock_transition();
        if state.application.phase == RegistryApplicationPhase::Closed {
            return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
        }
        match state.upload.source {
            RegistryUploadSource::Unresolved => {
                state.upload.stream_reader = Some(reader);
                state.upload.source = RegistryUploadSource::Stream;
                let packet_reader = state.upload.packet_reader.take();
                self.transition.notify_readers();
                drop(state);
                drop(packet_reader);
                self.packet_upload.close();
                Ok(())
            }
            RegistryUploadSource::Packet => {
                Err(RealityH2ReliableDownlinkRegistryError::UploadSourceConflict)
            }
            RegistryUploadSource::Stream => {
                Err(RealityH2ReliableDownlinkRegistryError::DuplicateStreamUp)
            }
            RegistryUploadSource::Closed => {
                Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
            }
        }
    }

    pub(super) fn close_application(&self) {
        let readers = {
            let mut state = self.lock_transition();
            self.close_transition_locked(&mut state)
        };
        self.finish_close(readers);
    }
}

impl RegistryUploadTerminal {
    pub(super) fn read_result(&self) -> io::Result<usize> {
        match self {
            Self::Eof => Ok(0),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            Self::ClosedEof84(_) => Ok(0),
            Self::Error {
                kind,
                message,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                preserved84,
            } => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(proof) = preserved84 {
                    return Err(proof.rebuild(*kind));
                }
                Err(io::Error::new(*kind, message.to_string()))
            }
        }
    }
}

