// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reliable downlink framing and lifecycle state.

pub const RELIABLE_DOWNLINK_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink";
pub const RELIABLE_DOWNLINK_HEADER_VALUE: &str = "1";
pub const RELIABLE_DOWNLINK_ACK_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Ack";
pub const RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Ack-Only";
pub const RELIABLE_DOWNLINK_CLOSE_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Close";
pub const RELIABLE_DOWNLINK_FENCING_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Fencing";
pub const RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Attempt";
pub const RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Ack-Echo";
pub const RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME: &str = "X-XHTTP-Reliable-Downlink-Ack-Applied";

mod client;
mod decoder;
mod frame;
mod server;

pub use client::{
    DownlinkBodyFailure, DownlinkBodyGeneration, DownlinkBodyMode, DownlinkBodyStart,
    DownlinkCapability, DownlinkClient, DownlinkClientClose, DownlinkClientError,
    DownlinkClientRead, DownlinkFrameObservation, DownlinkInterrupt, DownlinkReadDisposition,
    DownlinkReadStatus, RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT, RELIABLE_DOWNLINK_RECONNECT_DELAY,
    ReconnectFailure, ReconnectOperation, ReconnectPlan,
};
pub use decoder::{DownlinkDecodeError, DownlinkDecodeProgress, DownlinkFrameDecoder};
pub use frame::{
    DownlinkFrame, DownlinkFrameError, DownlinkFrameType, RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD,
    RELIABLE_DOWNLINK_PREFACE, decode_frame, validate_preface,
};
pub use server::{
    AttachCompletion, AttachOutcome, DownlinkAttachFencing, DownlinkAttachOperation,
    DownlinkFencingState, DownlinkRecoveryGeneration, DownlinkReplaySlice, DownlinkServer,
    DownlinkServerClose, DownlinkServerError, DownlinkServerWrite, DownlinkSinkGeneration,
    RELIABLE_DOWNLINK_RECOVERY_TIMEOUT, RELIABLE_DOWNLINK_REPLAY_BYTES, RecoveryExpiry,
    RecoveryObservation, ReliableDownlinkAttachPlan,
};
