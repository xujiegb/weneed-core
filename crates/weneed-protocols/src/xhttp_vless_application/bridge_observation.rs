// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, explicit observation of original default-bridge calls in tests.
//! No observer installs a waker, calls shutdown, starts a task or logs in I/O.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{DirectionCompletion, XhttpVlessDirectionError};

pub const EVENT_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeEventKind {
    TargetBound,
    TargetHandleBound,
    TargetShutdownHandleBefore,
    TargetShutdownHandleAfter,
    UplinkReadEntered,
    UplinkReadReturned,
    UplinkWorkerReturned,
    FirstUplinkCompletion,
    FirstDownlinkCompletion,
    TargetShutdownBoth,
    DownlinkReadEntered,
    DownlinkReadReturned,
    DownlinkWorkerReturned,
    ApplicationCloseReturned,
    StrictActorCloseReturned,
    ApplicationReturned,
}

#[derive(Clone, Debug)]
pub struct BridgeResult {
    pub success: bool,
    pub bytes: Option<usize>,
    pub io_kind: Option<io::ErrorKind>,
    pub raw_os_error: Option<i32>,
    pub detail: String,
}

impl BridgeResult {
    fn success(bytes: Option<usize>) -> Self {
        Self {
            success: true,
            bytes,
            io_kind: None,
            raw_os_error: None,
            detail: String::new(),
        }
    }

    fn io_error(error: &io::Error) -> Self {
        Self {
            success: false,
            bytes: None,
            io_kind: Some(error.kind()),
            raw_os_error: error.raw_os_error(),
            detail: error.to_string().chars().take(256).collect(),
        }
    }

    fn failure(detail: &str) -> Self {
        Self {
            success: false,
            bytes: None,
            io_kind: None,
            raw_os_error: None,
            detail: detail.chars().take(256).collect(),
        }
    }

    #[must_use]
    pub fn from_read(result: &io::Result<usize>) -> Self {
        match result {
            Ok(bytes) => Self::success(Some(*bytes)),
            Err(error) => Self::io_error(error),
        }
    }

    #[must_use]
    pub fn from_unit(result: &io::Result<()>) -> Self {
        match result {
            Ok(()) => Self::success(None),
            Err(error) => Self::io_error(error),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BridgeEvent {
    pub kind: BridgeEventKind,
    pub at: Instant,
    /// The timestamp directly before the original call. Kept only after that
    /// call returns, so logging cannot delay the measured call invocation.
    pub invoked: Option<Instant>,
    pub result: Option<BridgeResult>,
    pub completed_before_shutdown: Option<bool>,
    pub handle: Option<TargetHandleIdentity>,
}

#[derive(Clone, Debug)]
pub struct TargetHandleIdentity {
    pub role: &'static str,
    #[cfg(windows)]
    pub raw_socket: Option<std::os::windows::io::RawSocket>,
    #[cfg(not(windows))]
    pub raw_socket: Option<usize>,
    pub local: Result<SocketAddr, BridgeResult>,
    pub peer: Result<SocketAddr, BridgeResult>,
}

#[derive(Clone, Debug)]
pub struct TargetIdentity {
    pub local: Result<SocketAddr, BridgeResult>,
    pub peer: Result<SocketAddr, BridgeResult>,
}

#[derive(Clone, Debug)]
pub struct BridgeSnapshot {
    pub ordinal: usize,
    pub session_id: String,
    pub target: Option<TargetIdentity>,
    pub events: Vec<BridgeEvent>,
    pub dropped: usize,
    #[cfg(feature = "experimental-h1-async-socks")]
    pub controlled_close: Option<super::controlled_close_observation::ControlledCloseGate>,
}

#[derive(Clone)]
pub struct BridgeProbe(Arc<Mutex<BridgeSnapshot>>);

/// Worker events stay local until the original worker outcome (including its
/// pre/post-shutdown flag) has been captured. No shared observer lock sits
/// between a packet reader's terminal result and the original worker return.
pub(super) struct BridgeWorkerTrace {
    probe: Option<BridgeProbe>,
    events: Vec<BridgeEvent>,
    dropped: usize,
}

impl BridgeWorkerTrace {
    pub(super) fn new(probe: Option<&BridgeProbe>) -> Self {
        Self {
            probe: probe.cloned(),
            events: if probe.is_some() {
                Vec::with_capacity(EVENT_LIMIT)
            } else {
                Vec::new()
            },
            dropped: 0,
        }
    }

    pub(super) fn point(&mut self, kind: BridgeEventKind, at: Instant) {
        self.push(BridgeEvent {
            kind,
            at,
            invoked: None,
            result: None,
            completed_before_shutdown: None,
            handle: None,
        });
    }

    fn push(&mut self, event: BridgeEvent) {
        if self.probe.is_none() {
            return;
        }
        if self.events.len() == EVENT_LIMIT {
            self.dropped += 1;
        } else {
            self.events.push(event);
        }
    }

    pub(super) fn read_returned(
        &mut self,
        kind: BridgeEventKind,
        invoked: Instant,
        at: Instant,
        result: &io::Result<usize>,
    ) {
        let result = match result {
            Ok(bytes) => BridgeResult::success(Some(*bytes)),
            Err(error) => BridgeResult {
                success: false,
                bytes: None,
                io_kind: Some(error.kind()),
                raw_os_error: error.raw_os_error(),
                detail: String::new(),
            },
        };
        self.push(BridgeEvent {
            kind,
            at,
            invoked: Some(invoked),
            result: Some(result),
            completed_before_shutdown: None,
            handle: None,
        });
    }

    pub(super) fn finish(
        self,
        kind: BridgeEventKind,
        at: Instant,
        completion: &DirectionCompletion,
    ) {
        let Some(probe) = self.probe else {
            return;
        };
        for event in self.events {
            probe.push(event);
        }
        probe
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dropped += self.dropped;
        probe.worker_returned(kind, at, completion);
    }
}

impl BridgeProbe {
    #[must_use]
    pub fn new(ordinal: usize, session_id: String) -> Self {
        Self(Arc::new(Mutex::new(BridgeSnapshot {
            ordinal,
            session_id,
            target: None,
            events: Vec::with_capacity(EVENT_LIMIT),
            dropped: 0,
            #[cfg(feature = "experimental-h1-async-socks")]
            controlled_close: None,
        })))
    }

    fn push(&self, event: BridgeEvent) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.events.len() == EVENT_LIMIT {
            state.dropped += 1;
        } else {
            state.events.push(event);
        }
    }

    pub fn snapshot(&self) -> BridgeSnapshot {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn attach_controlled_close(
        &self,
        gate: super::controlled_close_observation::ControlledCloseGate,
    ) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .controlled_close = Some(gate);
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    fn controlled_context(
        &self,
    ) -> Option<(
        super::controlled_close_observation::ControlledCloseGate,
        String,
        Option<SocketAddr>,
    )> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some((
            state.controlled_close.clone()?,
            state.session_id.clone(),
            state
                .target
                .as_ref()
                .and_then(|target| target.peer.as_ref().ok().copied()),
        ))
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    pub(super) fn observe_controlled_write_error(
        &self,
        error: &crate::RealityH2ReliableDownlinkRegistryError,
        at: Instant,
    ) {
        if let Some((gate, session, target)) = self.controlled_context() {
            gate.write_error(session, target, error, at);
        }
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn observe_controlled_application_result(
        &self,
        result: &Result<super::XhttpVlessApplicationTermination, super::XhttpVlessApplicationError>,
        at: Instant,
    ) {
        if let Some((gate, session, _)) = self.controlled_context() {
            gate.application_result(session, result, at);
        }
    }

    fn handle_identity(role: &'static str, target: &TcpStream) -> TargetHandleIdentity {
        #[cfg(windows)]
        let raw_socket = Some(std::os::windows::io::AsRawSocket::as_raw_socket(target));
        #[cfg(not(windows))]
        let raw_socket = None;
        let local = target
            .local_addr()
            .map_err(|error| BridgeResult::io_error(&error));
        let peer = target
            .peer_addr()
            .map_err(|error| BridgeResult::io_error(&error));
        TargetHandleIdentity {
            role,
            raw_socket,
            local,
            peer,
        }
    }

    pub(super) fn bind_target_handles(
        &self,
        target: &TcpStream,
        uplink: &TcpStream,
        shutdown: &TcpStream,
    ) {
        let invoked = Instant::now();
        let identity = Self::handle_identity("original_target", target);
        let at = Instant::now();
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .target = Some(TargetIdentity {
            local: identity.local.clone(),
            peer: identity.peer.clone(),
        });
        self.push(BridgeEvent {
            kind: BridgeEventKind::TargetBound,
            at,
            invoked: Some(invoked),
            result: None,
            completed_before_shutdown: None,
            handle: Some(identity),
        });
        self.target_handle(BridgeEventKind::TargetHandleBound, "target_uplink", uplink);
        self.target_handle(
            BridgeEventKind::TargetHandleBound,
            "target_shutdown",
            shutdown,
        );
    }

    pub(super) fn target_handle(
        &self,
        kind: BridgeEventKind,
        role: &'static str,
        target: &TcpStream,
    ) {
        let invoked = Instant::now();
        let identity = Self::handle_identity(role, target);
        let at = Instant::now();
        self.push(BridgeEvent {
            kind,
            at,
            invoked: Some(invoked),
            result: None,
            completed_before_shutdown: None,
            handle: Some(identity),
        });
    }

    pub(super) fn point(&self, kind: BridgeEventKind, at: Instant) {
        self.push(BridgeEvent {
            kind,
            at,
            invoked: None,
            result: None,
            completed_before_shutdown: None,
            handle: None,
        });
    }

    pub(super) fn shutdown_returned(&self, invoked: Instant, at: Instant, result: &io::Result<()>) {
        let result = BridgeResult::from_unit(result);
        self.push(BridgeEvent {
            kind: BridgeEventKind::TargetShutdownBoth,
            at,
            invoked: Some(invoked),
            result: Some(result),
            completed_before_shutdown: None,
            handle: None,
        });
    }

    pub(super) fn worker_returned(
        &self,
        kind: BridgeEventKind,
        at: Instant,
        completion: &DirectionCompletion,
    ) {
        let result = match &completion.result {
            Ok(()) => BridgeResult::success(None),
            Err(XhttpVlessDirectionError::Io(error)) => BridgeResult::io_error(error),
            Err(error) => BridgeResult::failure(&error.to_string()),
        };
        self.push(BridgeEvent {
            kind,
            at,
            invoked: None,
            result: Some(result),
            completed_before_shutdown: Some(completion.completed_before_shutdown),
            handle: None,
        });
    }

    pub fn application_result(
        &self,
        kind: BridgeEventKind,
        at: Instant,
        result: Result<(), &str>,
    ) {
        let result = match result {
            Ok(()) => BridgeResult::success(None),
            Err(error) => BridgeResult::failure(error),
        };
        self.push(BridgeEvent {
            kind,
            at,
            invoked: None,
            result: Some(result),
            completed_before_shutdown: None,
            handle: None,
        });
    }
}
