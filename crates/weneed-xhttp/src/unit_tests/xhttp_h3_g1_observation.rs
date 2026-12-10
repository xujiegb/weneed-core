// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Instance-scoped, test-only G1 evidence. Records retain values, never owners.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use weneed_transport_core::{PacketAttempt, PacketParent};

const RECORD_CAPACITY: usize = 64;
const DETAIL_LIMIT: usize = 2048;

#[derive(Clone, Copy, Debug)]
pub struct AttemptValues {
    pub sequence: u64,
    pub attempt: u8,
    pub parent: PacketParent,
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectionValues {
    /// Advances only when this G1 pool actually establishes a new connection.
    pub ordinal: u64,
    /// Diagnostic value only: allocation addresses can repeat after retirement.
    pub raw_stable_id: usize,
    pub local: Option<SocketAddr>,
    pub remote: SocketAddr,
}

#[derive(Clone, Debug)]
pub struct G1Record {
    pub ordinal: usize,
    pub at: Instant,
    pub side: &'static str,
    pub stage: &'static str,
    pub attempt: Option<AttemptValues>,
    pub client_connection: Option<ConnectionValues>,
    pub detail: String,
    pub detail_truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct G1Report {
    pub records: Vec<G1Record>,
    pub dropped: usize,
    pub caps: Vec<CapEvidence>,
    pub controlled_stop_code: Option<u64>,
    pub control_wait_completed: Option<bool>,
    pub expected_rejections: usize,
}

#[derive(Clone, Debug)]
pub struct CapEvidence {
    pub uri: String,
    pub stream: u64,
    pub received: usize,
    pub cap: usize,
    pub client_connection: Option<ConnectionValues>,
}

#[derive(Default)]
struct State {
    report: G1Report,
    attempt: Option<AttemptValues>,
    connection: Option<ConnectionValues>,
    successful_connections: u64,
}

#[derive(Default)]
pub struct G1Observation {
    state: Mutex<State>,
    controlled: bool,
    response_end: tokio::sync::Notify,
}

impl G1Observation {
    #[must_use]
    pub fn controlled() -> Self {
        Self {
            controlled: true,
            ..Self::default()
        }
    }

    pub const fn is_controlled(&self) -> bool {
        self.controlled
    }

    pub async fn wait_response_end(&self) {
        self.response_end.notified().await;
    }

    pub fn response_ended(&self) {
        self.response_end.notify_one();
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn control_wait_finished(&self, completed: bool) {
        self.state.lock().unwrap().report.control_wait_completed = Some(completed);
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn controlled_stop(&self, code: u64) {
        self.state.lock().unwrap().report.controlled_stop_code = Some(code);
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn cap_rejected(&self, uri: String, stream: u64, received: usize, cap: usize) {
        let mut state = self.state.lock().unwrap();
        if state.report.caps.len() == RECORD_CAPACITY {
            state.report.dropped += 1;
            return;
        }
        Self::push(
            &mut state,
            "client",
            "drain_cap",
            format!("uri={uri} stream={stream} received={received} cap={cap}"),
        );
        let client_connection = state.connection;
        state.report.caps.push(CapEvidence {
            uri,
            stream,
            received,
            cap,
            client_connection,
        });
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn matches_cap(
        &self,
        uri: &str,
        stream: u64,
        body_bytes: usize,
        connection_ordinal: usize,
        client: SocketAddr,
        server: SocketAddr,
    ) -> bool {
        let state = self.state.lock().unwrap();
        state.report.dropped == 0
            && state.report.caps.len() == 1
            && state.report.caps.iter().any(|cap| {
                cap.uri == uri
                    && cap.stream == stream
                    && cap.received == body_bytes
                    && cap.cap == crate::xhttp_h3_client::H3_RESPONSE_BODY_DRAIN_CAP
                    && cap.client_connection.is_some_and(|connection| {
                        connection.ordinal == connection_ordinal as u64
                            && connection.local == Some(client)
                            && connection.remote == server
                    })
            })
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn expected_rejection(&self, detail: String) {
        let mut state = self.state.lock().unwrap();
        state.report.expected_rejections += 1;
        Self::push(&mut state, "rogue", "expected_cap_rejection", detail);
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn begin_attempt(&self, attempt: &PacketAttempt) {
        let mut state = self.state.lock().unwrap();
        state.attempt = Some(AttemptValues {
            sequence: attempt.sequence(),
            attempt: attempt.attempt(),
            parent: attempt.parent(),
        });
        Self::push(&mut state, "client", "attempt_start", String::new());
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn connect_started(&self, local: Option<SocketAddr>, remote: SocketAddr) {
        let mut state = self.state.lock().unwrap();
        state.connection = None;
        Self::push(
            &mut state,
            "client",
            "connect_start",
            format!("local={local:?} remote={remote}"),
        );
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn connected(
        &self,
        raw_stable_id: usize,
        local: Option<SocketAddr>,
        remote: SocketAddr,
    ) {
        let mut state = self.state.lock().unwrap();
        state.successful_connections += 1;
        state.connection = Some(ConnectionValues {
            ordinal: state.successful_connections,
            raw_stable_id,
            local,
            remote,
        });
        Self::push(&mut state, "client", "connect_ok", String::new());
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn client(&self, stage: &'static str, detail: String) {
        Self::push(&mut self.state.lock().unwrap(), "client", stage, detail);
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn rogue(&self, stage: &'static str, detail: String) {
        Self::push(&mut self.state.lock().unwrap(), "rogue", stage, detail);
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn report(&self) -> G1Report {
        self.state.lock().unwrap().report.clone()
    }

    pub fn print_report(&self) {
        let report = self.report();
        let start = report.records.first().map(|record| record.at);
        for record in &report.records {
            let attempt = record
                .attempt
                .map(|value| (value.sequence, value.attempt, value.parent));
            let connection = record.client_connection.map(|value| {
                (
                    value.ordinal,
                    value.raw_stable_id,
                    value.local,
                    value.remote,
                )
            });
            eprintln!(
                "H3_G1_EVENT ordinal={} elapsed_us={} side={} stage={} attempt={attempt:?} client_connection={connection:?} truncated={} detail={}",
                record.ordinal,
                start.map_or(0, |start| record.at.duration_since(start).as_micros()),
                record.side,
                record.stage,
                record.detail_truncated,
                record.detail
            );
        }
        eprintln!(
            "H3_G1_REPORT records={} dropped={}",
            report.records.len(),
            report.dropped
        );
        for cap in &report.caps {
            eprintln!(
                "H3_G1_CAP uri={} stream={} received={} cap={}",
                cap.uri, cap.stream, cap.received, cap.cap
            );
        }
        eprintln!("H3_G1_CONTROL stop_code={:?}", report.controlled_stop_code);
        eprintln!("H3_G1_CONTROL_WAIT completed={:?}", report.control_wait_completed);
        eprintln!("H3_G1_REJECTIONS expected={}", report.expected_rejections);
    }

    fn push(buffer: &mut State, side: &'static str, stage: &'static str, mut detail: String) {
        if buffer.report.records.len() == RECORD_CAPACITY {
            buffer.report.dropped = buffer.report.dropped.saturating_add(1);
            return;
        }
        let detail_truncated = detail.len() > DETAIL_LIMIT;
        if detail_truncated {
            let mut end = DETAIL_LIMIT;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        buffer.report.records.push(G1Record {
            ordinal: buffer.report.records.len() + 1,
            at: Instant::now(),
            side,
            stage,
            attempt: (side == "client").then_some(buffer.attempt).flatten(),
            client_connection: (side == "client").then_some(buffer.connection).flatten(),
            detail,
            detail_truncated,
        });
    }
}
