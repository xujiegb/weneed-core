// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-Core test gate for real target acceptance plus original HTTP HEADERS.
use crate::xhttp_h2_parent::{H2RequestJoinReceipt, TestResponseHeaders};
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;
use tokio::sync::Notify;

#[derive(Clone, Debug, Default)]
pub struct ReplyGateSnapshot {
    pub armed: bool,
    pub first_uplink_committed: Option<Instant>,
    pub first_exact_ack: Option<Instant>,
    pub uplink_read_pending: bool,
    pub uplink_idle_at: Option<Instant>,
    pub receipt_count: usize,
    pub expected_responses: usize,
    pub target: Option<(SocketAddr, SocketAddr, Instant)>,
    pub headers: Vec<TestResponseHeaders>,
    pub entered_at: Option<Instant>,
    pub ready_at: Option<Instant>,
    pub invalid: bool,
}
struct State {
    snapshot: ReplyGateSnapshot,
    receipts: Vec<H2RequestJoinReceipt>,
}
pub struct CoreH2ReplyTestGate {
    session_id: usize,
    children: Vec<std::sync::Arc<Self>>,
    expected_responses: usize,
    state: Mutex<State>,
    changed: Notify,
}
impl CoreH2ReplyTestGate {
    /// Creates a new per-Core reply gate for a single session.
    ///
    /// # Panics
    ///
    /// Panics if `expected_responses` is not `1` or `2`.
    #[must_use]
    pub fn new(session_id: usize, expected_responses: usize) -> Self {
        assert!((1..=2).contains(&expected_responses));
        Self {
            session_id,
            children: Vec::new(),
            expected_responses,
            state: Mutex::new(State {
                snapshot: ReplyGateSnapshot::default(),
                receipts: Vec::new(),
            }),
            changed: Notify::new(),
        }
    }
    // Bounded per-Core collection; existing singleton gates are unchanged.
    // Each child retains its own original request receipts and target identity.
    /// Creates a bounded per-Core collection of reply gates.
    ///
    /// # Panics
    ///
    /// Panics if `count` is not in `1..=3` or `expected` is not `1` or `2`.
    #[must_use]
    pub fn for_population(count: usize, expected: usize) -> std::sync::Arc<Self> {
        assert!((1..=3).contains(&count));
        let mut group = Self::new(0, expected);
        group.children = (1..=count)
            .map(|id| std::sync::Arc::new(Self::new(id, expected)))
            .collect();
        std::sync::Arc::new(group)
    }
    pub fn for_session(
        self: &std::sync::Arc<Self>,
        id: usize,
    ) -> Option<std::sync::Arc<Self>> {
        if self.session_id() == id {
            Some(self.clone())
        } else {
            self.children
                .iter()
                .find(|child| child.session_id() == id)
                .cloned()
        }
    }
    pub fn observe_session_event(
        &self,
        event: crate::socks_async_session::AsyncSocksSessionEvent,
        at: Instant,
    ) {
        use crate::socks_async_session::AsyncSocksSessionEvent as E;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match event {
            E::FirstApplicationCommitted(crate::SocksRelayDirection::Uplink) => {
                state.snapshot.first_uplink_committed.get_or_insert(at);
            }
            E::FirstUploadExactAcked => {
                state.snapshot.first_exact_ack.get_or_insert(at);
            }
            E::RelaySocketReadPendingStarted => {
                state.snapshot.uplink_read_pending = true;
                state.snapshot.uplink_idle_at = Some(at);
            }
            E::RelaySocketReadPendingFinished => {
                state.snapshot.uplink_read_pending = false;
            }
            _ => (),
        }
        drop(state);
        self.changed.notify_waiters();
    }
    /// Waits until the test uplink has committed and entered its idle read state.
    ///
    /// # Errors
    ///
    /// This method currently never returns an error, but preserves an `io::Result` signature for test callers.
    pub async fn wait_test_uplink_idle(&self, packet: bool) -> io::Result<()> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let s = self.snapshot();
            if s.uplink_read_pending
                && s.first_uplink_committed.is_some()
                && (!packet || s.first_exact_ack.is_some())
            {
                return Ok(());
            }
            changed.await;
        }
    }
    pub fn session_id(&self) -> usize {
        self.session_id
    }
    pub fn snapshot(&self) -> ReplyGateSnapshot {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .clone()
    }
    pub fn target_accepted(&self, listener: SocketAddr, peer: SocketAddr, at: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.snapshot.target.is_some() {
            state.snapshot.invalid = true;
        } else {
            state.snapshot.target = Some((listener, peer, at));
        }
        drop(state);
        self.changed.notify_waiters();
    }
    pub fn arm(&self, receipts: Vec<H2RequestJoinReceipt>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.snapshot.armed {
            state.snapshot.invalid = true;
            return;
        }
        let mut selected: Vec<H2RequestJoinReceipt> = Vec::new();
        for receipt in receipts {
            if receipt.test_expected_responses() != 0
                && !selected.iter().any(|old| old.same_request(&receipt))
            {
                selected.push(receipt);
            }
        }
        let expected = selected
            .iter()
            .map(H2RequestJoinReceipt::test_expected_responses)
            .sum();
        state.snapshot.armed = true;
        state.snapshot.receipt_count = selected.len();
        state.snapshot.expected_responses = expected;
        state.snapshot.invalid |= expected != self.expected_responses || selected.len() > 2;
        state.receipts = selected;
    }
    /// Waits for all armed HTTP responses and target acceptance.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidData` error if the gate was not validly armed, observed a duplicate event,
    /// or received an unexpected HTTP response population, or propagates request header wait errors.
    pub async fn wait(&self) -> io::Result<()> {
        let receipts = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.snapshot.armed
                || state.snapshot.entered_at.is_some()
                || state.snapshot.invalid
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid per-Core reply gate arm",
                ));
            }
            state.snapshot.entered_at = Some(Instant::now());
            state.receipts.clone()
        };
        let mut headers = Vec::new();
        for receipt in receipts {
            headers.extend(receipt.wait_test_response_headers().await?);
        }
        if headers.len() != self.expected_responses
            || headers.iter().any(|event| event.status != 200)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reply gate lacks exact successful HTTP response population",
            ));
        }
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.snapshot.headers = headers;
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.snapshot.invalid {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate target/response gate observation",
                    ));
                }
                if state.snapshot.target.is_some() {
                    state.snapshot.ready_at = Some(Instant::now());
                    return Ok(());
                }
            }
            changed.await;
        }
    }
}
