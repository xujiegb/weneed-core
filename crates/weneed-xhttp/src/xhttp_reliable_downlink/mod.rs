// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use http::header::{ACCEPT_ENCODING, CACHE_CONTROL, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Uri};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::PacketParent;
use weneed_transport_core::downlink::{
    DownlinkBodyFailure, DownlinkBodyGeneration, DownlinkBodyMode, DownlinkCapability,
    DownlinkClient, DownlinkClientError, DownlinkFrameDecoder, DownlinkFrameObservation,
    DownlinkInterrupt, DownlinkReadDisposition, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE, ReconnectFailure, ReconnectPlan,
};

use crate::PacketPreflightFailure;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use crate::xhttp_ack_observation::{
    AckCheckCause, AckTimingEvent, AckTimingObserver, AckWaitObservation,
    capture_sync_ack_observation,
};
use crate::xhttp_h1_client::{H1PacketConnector, H1PacketParentPool, H1StreamingOpenError};
use crate::xhttp_h2_parent::{
    H2PendingStreamingResponse, H2RequestCancellation, H2StreamingOpenError, H2StreamingResponse,
    RealityH2PacketParentPool,
};
use crate::xhttp_request_cancellation::{XhttpCancellationObservation, XhttpRequestCancellation};
use crate::xhttp_xmux::{
    H2XmuxAckSlowProbeLimiter, H2XmuxAckSlowProbePermit, H2XmuxAckSlowProbeTicket,
    H2XmuxAckWorkerBudget, H2XmuxAckWorkerPermit, H2XmuxContinuationOwner, H2XmuxPacketUpSession,
    H2XmuxPoolHandle, H2XmuxRequestLease,
};

const ACK_FLUSH_DELAY: Duration = Duration::from_millis(100);
const ACK_FLUSH_BYTES: u64 = 1 << 20;
const ACK_MIN_INTERVAL: Duration = Duration::from_millis(50);
const ACK_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const ACK_MAX_BACKOFF: Duration = Duration::from_secs(2);
const ACK_MAX_ATTEMPTS: u8 = 3;
const ACK_MAX_ELAPSED: Duration = Duration::from_secs(8);
const ACK_SLOW_INITIAL: Duration = Duration::from_secs(5);
const ACK_SLOW_MAX: Duration = Duration::from_secs(30);
pub const ACK_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
pub const CLOSE_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const READ_CHUNK_SIZE: usize = 32 * 1024;
#[cfg(feature = "experimental-h1-async-client")]
use crate::xhttp_h1_ack_qualification::{
    H1AckQualificationCause, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationRequest, H1AckQualificationSession, capture_sync_h1_ack_qualification,
};
const CANCELLATION_POLL_INTERVAL: Duration = Duration::from_millis(20);
// This worker enters the synchronous H2/TLS transport stack from a debug-build
// test process. 128 KiB proved insufficient on Windows under a real
// Reality+ML-DSA parent-loss reconnect. Keep explicit headroom while retaining
// the manager's separate hard worker-count budget.
const ACK_WORKER_STACK_BYTES: usize = 512 * 1024;


#[cfg(all(test, feature = "experimental-h3"))]
#[path = "../unit_tests/xhttp_h3_control_response_tests.rs"]
mod h3_control_response_tests;

mod readers_h1_h2;
#[cfg(feature = "experimental-h3")]
mod h3_downlink;
mod transports;
mod ack_controller;
mod core_reader;

#[cfg(test)]
use readers_h1_h2::{
    ReliableReadCancellationPoint, bind_h1_read_cancellation, bind_h2_read_cancellation,
    h1_read_cancel_origin, h2_read_cancel_origin, reliable_read_cancelled,
};
#[cfg(all(test, feature = "experimental-h3"))]
use h3_downlink::{
    H3DownlinkTransport, H3ReadyDownlinkResponse, h3_control_request, observe_h3_control_stage,
};
#[cfg(test)]
use transports::{
    DownlinkClock, DownlinkHttpResponse, DownlinkHttpTransport, H1DownlinkReadContext,
    H2DownlinkReadContext, PendingDownlinkResponse, SystemDownlinkClock, applied_ack,
    protocol_header,
};
#[cfg(all(test, feature = "experimental-h3"))]
use transports::{ControlRequest, ControlResponseCompletion};
#[cfg(test)]
use ack_controller::{AckWorkerFailure, poll_ack_controller};
#[cfg(all(test, feature = "experimental-h3"))]
use ack_controller::AckInFlight;
#[cfg(test)]
use core_reader::{AckWorker, ReliableDownlinkReader};

pub use readers_h1_h2::{RealityH2ReliableDownlinkReader, H1ReliableDownlinkReader, h2_caller_read_was_cancelled, h1_caller_read_was_cancelled};
#[cfg(feature = "experimental-h1-async-client")]
pub use readers_h1_h2::observe_h1_caller_read_cancelled;
#[cfg(feature = "experimental-h3")]
pub use h3_downlink::H3ControlResponseDiagnostics;
#[cfg(feature = "experimental-h3")]
pub use h3_downlink::H3ControlResponseReport;
#[cfg(feature = "experimental-h3")]
pub use h3_downlink::H3ReliableDownlinkReader;
pub use transports::{DownlinkRequestTemplate, capability, ack_echo_capability, DownlinkOpenError, map_h1_streaming_open, map_preflight, map_streaming_open};
pub use ack_controller::{AckStage, AckStageResult, AckController};
#[cfg(any(
feature = "experimental-h1-async-client",
feature = "experimental-h2-async"
))]
pub use ack_controller::AckStageIdentity;
#[cfg(any(
feature = "experimental-h1-async-client",
feature = "experimental-h2-async"
))]
pub use ack_controller::AckStageCompletion;
#[cfg(any(
feature = "experimental-h1-async-client",
feature = "experimental-h2-async"
))]
pub use ack_controller::AckControllerSnapshot;
pub use core_reader::{open_error, client_error};

#[cfg(test)]
#[path = "../unit_tests/inline/xhttp_reliable_downlink_tests.rs"]
mod tests;
