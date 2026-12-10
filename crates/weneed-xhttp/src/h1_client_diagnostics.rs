// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit, instance-owned failure observations. Disabled unless a caller
//! attaches a sink before starting its Core; no threads, timers or socket owners.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::H1ClientFailureKind;

mod establishment;
mod sync_establishment;
mod sync_relay;
mod socks_frontend;
pub use socks_frontend::{SocksFrontendFailure, SocksFrontendIoCounts, SocksFrontendPhase, SocksFrontendPosition, SocksFrontendRecordKind};
pub use socks_frontend::SocksFrontendObservation;
pub use sync_relay::{H1SyncRelayFailure, H1SyncRelayFlags, H1SyncRelayIoCounts, H1SyncRelayPosition, H1SyncRelayRecordKind};
pub use sync_relay::{SyncH1RelayContext, SyncRelayObservation};
pub use establishment::establishment_cause;
pub use establishment::{
    H1EstablishmentContext, H1EstablishmentFailure, H1EstablishmentStage, H1EstablishmentState,
};
pub use sync_establishment::{H1SyncCancellationState, H1SyncEstablishmentFailure};
pub use sync_establishment::SyncH1BeginObservation;

pub const H1_DIAGNOSTIC_MAX_EVENTS: usize = 256;
pub const H1_DIAGNOSTIC_MAX_DETAIL_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Default)]
pub struct H1DiagnosticCancellation {
    pub authorities: usize,
    pub cancelled_mask: u64,
    pub omitted: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H1BodyCancellationState {
    pub endpoint_cancelled: bool,
    pub pool_cancelled: bool,
    pub physical_cancelled: Option<bool>,
}

#[derive(Debug)]
pub struct H1BodyFailureDiagnostic {
    pub context: Option<H1EstablishmentContext>,
    pub at: Instant,
    pub session: u64,
    pub operation: u64,
    pub attempt: u8,
    pub role: &'static str,
    pub pool: u64,
    pub physical_connection: Option<u64>,
    pub physical_generation: Option<u64>,
    pub physical_born: Option<Instant>,
    pub physical_last_used: Option<Instant>,
    pub physical_local: Option<std::net::SocketAddr>,
    pub physical_peer: Option<std::net::SocketAddr>,
    pub deadline: Instant,
    pub outer_deadline: Option<Instant>,
    pub deadline_expired: bool,
    pub maximum_lifetime_ns: u128,
    pub kind: H1ClientFailureKind,
    pub io_kind: Option<io::ErrorKind>,
    pub raw_os_error: Option<i32>,
    pub framing: &'static str,
    pub decoder_complete: Option<bool>,
    pub decoder_state: Option<&'static str>,
    pub chunk_bytes_remaining: Option<usize>,
    pub streaming: bool,
    pub body_wire_received: usize,
    pub body_decoded: usize,
    pub body_delivered: usize,
    pub decoded_buffer_remaining: usize,
    pub wire_buffer_remaining: usize,
    pub content_length_remaining: usize,
    pub last_read_started: Option<Instant>,
    pub last_read_returned: Option<Instant>,
    pub last_read_bytes: Option<usize>,
    pub request_before_read: H1DiagnosticCancellation,
    pub request_at_failure: H1DiagnosticCancellation,
    pub cancellation: H1BodyCancellationState,
    pub live_connections: usize,
    pub live_requests: usize,
    pub queued_waiters: usize,
}

#[derive(Debug)]
pub struct H1RequestFailureDiagnostic {
    pub at: Instant,
    pub context: Option<H1EstablishmentContext>,
    pub session: u64,
    pub operation: u64,
    pub attempt: u8,
    pub role: &'static str,
    pub pool: u64,
    pub physical_connection: Option<u64>,
    pub physical_generation: Option<u64>,
    pub physical_born: Option<Instant>,
    pub physical_last_used: Option<Instant>,
    pub physical_local: Option<std::net::SocketAddr>,
    pub physical_peer: Option<std::net::SocketAddr>,
    pub physical_cancelled: Option<bool>,
    pub physical_lifetime_deadline: Option<Instant>,
    pub response_buffered_bytes: usize,
    pub stage: &'static str,
    pub cause_debug: String,
    pub cause_truncated: bool,
    pub deadline: Option<Instant>,
    pub request_cancellation: H1DiagnosticCancellation,
    pub endpoint_cancelled: bool,
    pub pool_cancelled: bool,
}

#[derive(Debug)]
pub enum H1ClientDiagnosticEvent {
    SocksFrontendFailure(Box<SocksFrontendFailure>),
    SyncRelayFailure(Box<H1SyncRelayFailure>),
    SyncEstablishmentFailure(Box<H1SyncEstablishmentFailure>),
    BodyFailure(Box<H1BodyFailureDiagnostic>),
    EstablishmentFailure(H1EstablishmentFailure),
    RequestFailure(H1RequestFailureDiagnostic),
    ConnectFailure {
        at: Instant,
        event: crate::NativeH1ConnectEvent,
    },
}

#[derive(Debug)]
pub struct H1ClientDiagnosticRecord {
    pub sequence: u64,
    pub event: H1ClientDiagnosticEvent,
}

#[derive(Debug)]
pub struct H1ClientDiagnosticReport {
    pub capacity: usize,
    pub observed: u64,
    pub dropped: u64,
    pub records: Vec<H1ClientDiagnosticRecord>,
}

struct State {
    observed: u64,
    dropped: u64,
    records: Vec<H1ClientDiagnosticRecord>,
}

pub struct H1ClientDiagnostics {
    capacity: usize,
    next_identity: AtomicU64,
    state: Mutex<State>,
}

impl H1ClientDiagnostics {
    /// Creates one explicitly enabled bounded failure sink.
    ///
    /// # Errors
    /// Rejects zero capacity or a capacity above the fixed diagnostic ceiling.
    pub fn new(capacity: usize) -> io::Result<Arc<Self>> {
        if !(1..=H1_DIAGNOSTIC_MAX_EVENTS).contains(&capacity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid H1 diagnostic capacity",
            ));
        }
        Ok(Arc::new(Self {
            capacity,
            next_identity: AtomicU64::new(1),
            state: Mutex::new(State {
                observed: 0,
                dropped: 0,
                records: Vec::new(),
            }),
        }))
    }

    pub fn next_identity(&self) -> u64 {
        self.next_identity.fetch_add(1, Ordering::Relaxed)
    }

    pub fn record(&self, event: H1ClientDiagnosticEvent) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.observed += 1;
        let sequence = state.observed;
        if state.records.len() < self.capacity {
            state
                .records
                .push(H1ClientDiagnosticRecord { sequence, event });
        } else {
            // Keep the first observations; later failures cannot overwrite the
            // first recorded cause during whole-round failure containment.
            state.dropped += 1;
        }
    }

    /// Drain only after the caller has joined its Core. Observed/dropped totals
    /// remain cumulative and missing events cannot silently appear as zero.
    #[must_use]
    pub fn take_report(&self) -> H1ClientDiagnosticReport {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        H1ClientDiagnosticReport {
            capacity: self.capacity,
            observed: state.observed,
            dropped: state.dropped,
            records: std::mem::take(&mut state.records),
        }
    }
}

impl weneed_platform_net::hooks::H1ConnectDiagnosticsSink for H1ClientDiagnostics {
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    fn record_connect_failure(&self, at: Instant, event: crate::NativeH1ConnectEvent) {
        self.record(H1ClientDiagnosticEvent::ConnectFailure { at, event });
    }
}

pub trait PlatformNetworkH1DiagnosticsExt {
    fn h1_diagnostics(&self) -> Option<Arc<H1ClientDiagnostics>>;
    fn record_h1_establishment_failure(&self, event: H1EstablishmentFailure);
}

impl PlatformNetworkH1DiagnosticsExt for crate::PlatformNetwork {
    fn h1_diagnostics(&self) -> Option<Arc<H1ClientDiagnostics>> {
        let sink = self.h1_diagnostics_sink()?.clone();
        Arc::downcast::<H1ClientDiagnostics>(sink.as_any_arc()).ok()
    }

    fn record_h1_establishment_failure(&self, event: H1EstablishmentFailure) {
        if let Some(sink) = self.h1_diagnostics() {
            sink.record(H1ClientDiagnosticEvent::EstablishmentFailure(event));
        }
    }
}
