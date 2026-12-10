// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-endpoint test-only completion notification gate, never a wire ACK oracle.

use std::sync::Mutex;

use weneed_h3_transport::server::{H3Request, H3ResponseFinishPhase};

use super::H3RequestObservation;
use crate::CancellationToken;

pub struct CloseFinishGate {
    session: String,
    observed: Mutex<Option<H3ResponseFinishPhase>>,
    arrived: CancellationToken,
    released: CancellationToken,
}

pub struct PacketHeadGate {
    session: Option<String>,
    sequence: String,
    observed: Mutex<Option<H3RequestObservation>>,
    arrived: CancellationToken,
    released: CancellationToken,
}

impl PacketHeadGate {
    pub(super) fn new(session: Option<&str>, sequence: &str) -> Self {
        Self {
            session: session.map(str::to_owned),
            sequence: sequence.to_owned(),
            observed: Mutex::new(None),
            arrived: CancellationToken::new(),
            released: CancellationToken::new(),
        }
    }

    pub(super) fn matches(&self, observation: &H3RequestObservation) -> bool {
        observation.role() == "packet"
            && observation.sequence() == Some(self.sequence.as_str())
            && self
                .session
                .as_deref()
                .is_none_or(|session| observation.session_id() == Some(session))
    }

    pub(super) async fn hold(&self, observation: H3RequestObservation) {
        *self.observed.lock().expect("test packet observation lock") = Some(observation);
        self.arrived.cancel();
        self.released.cancelled().await;
    }

    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn wait_entered(&self) -> H3RequestObservation {
        self.arrived.cancelled().await;
        self.observed
            .lock()
            .expect("test packet observation lock")
            .clone()
            .expect("packet gate records identity before arrival")
    }

    pub fn release(&self) {
        self.released.cancel();
    }
}

impl CloseFinishGate {
    pub(super) fn new(session: &str) -> Self {
        Self {
            session: session.to_owned(),
            observed: Mutex::new(None),
            arrived: CancellationToken::new(),
            released: CancellationToken::new(),
        }
    }

    pub(super) fn matches(&self, request: &H3Request) -> bool {
        let head = request.request();
        head.method() == http::Method::GET
            && head.uri().path().rsplit('/').next() == Some(self.session.as_str())
            && head
                .headers()
                .get("x-xhttp-reliable-downlink-close")
                .is_some_and(|value| value == "1")
    }

    pub(super) async fn hold(&self, phase: H3ResponseFinishPhase) {
        *self.observed.lock().expect("test completion lock") = Some(phase);
        self.arrived.cancel();
        self.released.cancelled().await;
    }

    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn wait_observed(&self) -> H3ResponseFinishPhase {
        self.arrived.cancelled().await;
        self.observed
            .lock()
            .expect("test completion lock")
            .expect("arrival records its real completion first")
    }

    pub fn release(&self) {
        self.released.cancel();
    }
}
