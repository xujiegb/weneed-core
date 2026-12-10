// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, value-only context and pre-map establishment failure observations.

use std::fmt::{self, Debug, Write as _};
use std::time::Instant;

use crate::VlessXhttpClientSessionError;

pub const H1_ESTABLISHMENT_CAUSE_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1EstablishmentContext {
    pub core_session: Option<usize>,
    pub native_session: Option<u64>,
    pub protocol_session: [u8; 256],
    pub protocol_session_len: u16,
    pub protocol_session_omitted: bool,
}

impl H1EstablishmentContext {
    #[must_use]
    pub const fn new(core_session: Option<usize>) -> Self {
        Self {
            core_session,
            native_session: None,
            protocol_session: [0; 256],
            protocol_session_len: 0,
            protocol_session_omitted: false,
        }
    }

    pub fn bind_protocol(&mut self, actual: &str) {
        let Some(slot) = self.protocol_session.get_mut(..actual.len()) else {
            self.protocol_session_len = 0;
            self.protocol_session_omitted = true;
            return;
        };
        slot.copy_from_slice(actual.as_bytes());
        // The length is known to be <=256 above.
        self.protocol_session_len = u16::try_from(actual.len()).unwrap_or(0);
        self.protocol_session_omitted = false;
    }

    #[must_use]
    pub fn protocol_session(&self) -> Option<&str> {
        if self.protocol_session_len == 0 || self.protocol_session_omitted {
            return None;
        }
        let slice = self
            .protocol_session
            .get(..usize::from(self.protocol_session_len))?;
        std::str::from_utf8(slice).ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1EstablishmentStage {
    QualificationSession,
    RequireRuntime,
    InitialLifetime,
    AdmissionGate,
    AdmissionPermit,
    OwnedResultReceive,
    OwnedLifetime,
    Destination,
    DriverSessionPermit,
    XmuxAdmit,
    DownloadTemplate,
    DownloadTemplateFreeze,
    DownloadTemplateMaterialize,
    DownloadRequestBuild,
    ReliableAdmissionRequest,
    AdmissionPool,
    DownlinkTemplate,
    DownlinkInitialRequest,
    DownlinkOpen,
    DownlinkStatus,
    DownlinkStartState,
    AckWorkerPermit,
    AckTaskSpawn,
    VlessRequestEncode,
    PublishSession,
    HeaderPacketReserve,
    HeaderPacketDrive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent observed cancellation authorities are not mutually exclusive states"
)]
pub struct H1EstablishmentState {
    pub at: Instant,
    pub deadline: Instant,
    pub deadline_expired: bool,
    pub caller_cancelled: bool,
    pub endpoint_cancelled: bool,
    pub driver_cancelled: bool,
    pub owned_cancelled: Option<bool>,
    pub local_cancelled: Option<bool>,
    pub logical_cancelled: Option<bool>,
    pub combined_cancelled: Option<bool>,
    pub shutdown_gate_started: Option<bool>,
    pub admission_slots_available: usize,
    pub session_slots_available: usize,
    pub endpoint_admissions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1EstablishmentFailure {
    pub context: H1EstablishmentContext,
    pub stage: H1EstablishmentStage,
    pub returned: VlessXhttpClientSessionError,
    pub cause_debug: String,
    pub cause_truncated: bool,
    pub state: H1EstablishmentState,
}

// Format without first allocating an unbounded String. Continue accepting
// writes after saturation so Debug implementations receive a valid formatter.
// A truncated cause makes full-cause coverage incomplete; it is never a pass.
struct BoundedDebug {
    text: String,
    truncated: bool,
}

impl fmt::Write for BoundedDebug {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let remaining = H1_ESTABLISHMENT_CAUSE_BYTES.saturating_sub(self.text.len());
        let mut end = remaining.min(value.len());
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&value[..end]);
        self.truncated |= end < value.len();
        Ok(())
    }
}

pub fn establishment_cause(error: &impl Debug) -> (String, bool) {
    let mut writer = BoundedDebug {
        text: String::with_capacity(H1_ESTABLISHMENT_CAUSE_BYTES),
        truncated: false,
    };
    if write!(&mut writer, "{error:?}").is_err() {
        // A custom Debug formatter can independently refuse formatting.
        writer.truncated = true;
    }
    (writer.text, writer.truncated)
}
