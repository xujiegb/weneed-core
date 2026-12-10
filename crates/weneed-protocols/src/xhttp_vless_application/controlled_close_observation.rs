// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only, fixed-size classification of one controlled application close.
//! Never normalizes a product error or matches its text.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{
    XhttpVlessApplicationError, XhttpVlessApplicationTermination, XhttpVlessDirection,
    XhttpVlessDirectionError,
};
use crate::RealityH2ReliableDownlinkRegistryError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlledWriteKind {
    ApplicationClosed,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlledApplicationKind {
    Success,
    DownlinkIoApplicationClosed,
    OtherFailure,
}

#[derive(Clone, Debug)]
pub struct ControlledWriteFailure {
    pub at: Instant,
    pub session_id: String,
    pub target: Option<SocketAddr>,
    pub kind: ControlledWriteKind,
    pub gate_opened_at: Option<Instant>,
    pub fixture_stopped_at_capture: Option<Instant>,
}

#[derive(Clone, Debug)]
pub struct ControlledApplicationResult {
    pub at: Instant,
    pub session_id: String,
    pub kind: ControlledApplicationKind,
}

#[derive(Clone, Debug, Default)]
pub struct ControlledCloseSnapshot {
    pub opened_at: Option<Instant>,
    pub pending_writes_at_open: usize,
    pub fixture_stopped_at: Option<Instant>,
    pub write_errors: usize,
    pub first_write_error: Option<ControlledWriteFailure>,
    pub application_results: usize,
    pub application_result: Option<ControlledApplicationResult>,
}

#[derive(Clone, Debug, Default)]
pub struct ControlledCloseGate(Arc<Mutex<ControlledCloseSnapshot>>);

impl ControlledCloseGate {
    /// Opens the controlled close gate once at least one live socket write is pending.
    ///
    /// # Errors
    ///
    /// Returns an error if no write is pending, the gate was already opened, or the fixture has stopped.
    pub fn open_after_pending(&self, pending: usize, at: Instant) -> io::Result<()> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending == 0 || state.opened_at.is_some() || state.fixture_stopped_at.is_some() {
            return Err(io::Error::other(
                "controlled Close gate requires one live actual socket Pending",
            ));
        }
        state.opened_at = Some(at);
        state.pending_writes_at_open = pending;
        Ok(())
    }

    pub fn fixture_stopping(&self, at: Instant) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fixture_stopped_at
            .get_or_insert(at);
    }

    pub fn snapshot(&self) -> ControlledCloseSnapshot {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn write_error(
        &self,
        session_id: String,
        target: Option<SocketAddr>,
        error: &RealityH2ReliableDownlinkRegistryError,
        at: Instant,
    ) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.write_errors += 1;
        let observation = ControlledWriteFailure {
            at,
            session_id,
            target,
            kind: if matches!(
                error,
                RealityH2ReliableDownlinkRegistryError::ApplicationClosed
            ) {
                ControlledWriteKind::ApplicationClosed
            } else {
                ControlledWriteKind::Other
            },
            gate_opened_at: state.opened_at,
            fixture_stopped_at_capture: state.fixture_stopped_at,
        };
        state.first_write_error.get_or_insert(observation);
    }

    pub(super) fn application_result(
        &self,
        session_id: String,
        result: &Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError>,
        at: Instant,
    ) {
        let kind = match result {
            Ok(_) => ControlledApplicationKind::Success,
            Err(XhttpVlessApplicationError::Direction {
                direction: XhttpVlessDirection::Downlink,
                source: XhttpVlessDirectionError::Io(error),
            }) if error.kind() == io::ErrorKind::Other
                && error
                    .get_ref()
                    .and_then(|source| {
                        source.downcast_ref::<RealityH2ReliableDownlinkRegistryError>()
                    })
                    .is_some_and(|source| {
                        matches!(
                            source,
                            RealityH2ReliableDownlinkRegistryError::ApplicationClosed
                        )
                    }) =>
            {
                ControlledApplicationKind::DownlinkIoApplicationClosed
            }
            Err(_) => ControlledApplicationKind::OtherFailure,
        };
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.application_results += 1;
        state
            .application_result
            .get_or_insert(ControlledApplicationResult {
                at,
                session_id,
                kind,
            });
    }

    /// This only qualifies one expected fixture interruption. The caller must
    /// also retain its original raw Err and pass all existing byte/Close/owner
    /// checks. Missing observations, earlier errors or other types fail closed.
    #[must_use]
    pub fn permits_expected_interruption(
        &self,
        session_id: &str,
        target: SocketAddr,
    ) -> bool {
        let state = self.snapshot();
        let (Some(opened), Some(stopped), Some(write), Some(application)) = (
            state.opened_at,
            state.fixture_stopped_at,
            state.first_write_error,
            state.application_result,
        ) else {
            return false;
        };
        state.pending_writes_at_open > 0
            && state.write_errors == 1
            && state.application_results == 1
            && write.kind == ControlledWriteKind::ApplicationClosed
            && application.kind == ControlledApplicationKind::DownlinkIoApplicationClosed
            && write.session_id == session_id
            && application.session_id == session_id
            && write.target == Some(target)
            && write.gate_opened_at == Some(opened)
            && write.fixture_stopped_at_capture.is_none()
            && opened <= write.at
            && write.at < stopped
            && write.at <= application.at
    }
}
