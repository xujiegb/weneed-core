// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! First-layer Sync H1 establishment observations with explicit missing identities.

use std::fmt::Debug;
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;

use super::{H1ClientDiagnosticEvent, H1ClientDiagnostics, H1EstablishmentContext};
use crate::VlessXhttpClientSessionError;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H1SyncCancellationState {
    pub endpoint_cancelled: bool,
    pub caller_cancelled: bool,
}

#[derive(Debug)]
pub struct H1SyncEstablishmentFailure {
    /// Unique only within this explicitly attached sink; not a Core accept ID.
    pub observation_id: u64,
    pub started_at: Instant,
    pub at: Instant,
    pub deadline: Instant,
    pub deadline_expired: bool,
    /// `core_session`/`native_session` remain None for this Sync entry.
    pub context: H1EstablishmentContext,
    /// The actual admission owner; not current-upload or physical connection ID.
    pub admission_parent_id: Option<u64>,
    pub stage: &'static str,
    pub raw_source_type: &'static str,
    pub cause_debug: String,
    pub cause_truncated: bool,
    pub returned: VlessXhttpClientSessionError,
    pub cancellation: H1SyncCancellationState,
}

/// Lexical borrow on the existing synchronous begin stack. No thread-local,
/// callback worker, authority clone, or retained endpoint/session is introduced.
pub struct SyncH1BeginObservation<'a> {
    sink: &'a Arc<H1ClientDiagnostics>,
    observation_id: u64,
    started_at: Instant,
    deadline: Instant,
    endpoint: &'a CancellationToken,
    caller: &'a CancellationToken,
    context: H1EstablishmentContext,
    admission_parent_id: Option<u64>,
}

impl<'a> SyncH1BeginObservation<'a> {
    pub fn new(
        sink: &'a Arc<H1ClientDiagnostics>,
        deadline: Instant,
        endpoint: &'a CancellationToken,
        caller: &'a CancellationToken,
    ) -> Box<Self> {
        Box::new(Self {
            sink,
            observation_id: sink.next_identity(),
            started_at: Instant::now(),
            deadline,
            endpoint,
            caller,
            context: H1EstablishmentContext::new(None),
            admission_parent_id: None,
        })
    }

    pub fn bind_admission(&mut self, session: &str, parent: u64) {
        self.context.bind_protocol(session);
        self.admission_parent_id = Some(parent);
    }

    pub fn failure(
        &self,
        stage: &'static str,
        raw_source_type: &'static str,
        raw: &dyn Debug,
        returned: VlessXhttpClientSessionError,
    ) {
        let at = Instant::now();
        let (cause_debug, cause_truncated) = super::establishment_cause(&raw);
        self.sink
            .record(H1ClientDiagnosticEvent::SyncEstablishmentFailure(Box::new(
                H1SyncEstablishmentFailure {
                    observation_id: self.observation_id,
                    started_at: self.started_at,
                    at,
                    deadline: self.deadline,
                    deadline_expired: at >= self.deadline,
                    context: self.context,
                    admission_parent_id: self.admission_parent_id,
                    stage,
                    raw_source_type,
                    cause_debug,
                    cause_truncated,
                    returned,
                    cancellation: H1SyncCancellationState {
                        endpoint_cancelled: self.endpoint.is_cancelled(),
                        caller_cancelled: self.caller.is_cancelled(),
                    },
                },
            )));
    }
}
