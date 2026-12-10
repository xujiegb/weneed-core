// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Response, StatusCode};
use weneed_reality_server_flight::CancellationToken;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant as TokioInstant, sleep_until, timeout, timeout_at};
use weneed_transport_core::downlink::{
    AttachCompletion, AttachOutcome, DownlinkAttachFencing, DownlinkFrame, DownlinkFrameError,
    DownlinkFrameType, DownlinkRecoveryGeneration, DownlinkServer, DownlinkServerError,
    DownlinkSinkGeneration, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
    RELIABLE_DOWNLINK_FENCING_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE, RELIABLE_DOWNLINK_PREFACE, RELIABLE_DOWNLINK_REPLAY_BYTES,
    RecoveryExpiry, RecoveryObservation, ReliableDownlinkAttachPlan,
};

use crate::xhttp_h1_server::{H1ServerResponseStream, H1ServerStreamEvent};

#[cfg(any(test, feature = "test-support"))]
use weneed_transport_core::downlink::RELIABLE_DOWNLINK_RECOVERY_TIMEOUT;

const SERVER_COMMAND_CAPACITY: usize = 64;
const SESSION_PENDING_WRITE_CALLS: usize = 4;
const GATEWAY_PENDING_WRITE_CALLS: usize = 64;
const GATEWAY_PENDING_WRITE_BYTES: usize = 64 << 20;
const WRITE_TICKET_TIMEOUT: Duration = Duration::from_mins(2);
const SINK_FRAME_CAPACITY: usize = 2;
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);
const CLOSE_OPERATION_TIMEOUT: Duration = Duration::from_millis(750);
const CLOSE_ABORT_TIMEOUT: Duration = Duration::from_millis(250);
const CLOSE_FAILED_TIMEOUT: u8 = 1;
const CLOSE_FAILED_ABORT: u8 = 2;


mod types;
mod server_api;
mod actor_core;
mod actor_sinks;

#[cfg(test)]
use types::protocol_header;
#[cfg(test)]
use server_api::{streaming_response, streaming_response_with_applied};
#[cfg(test)]
use actor_core::{
    ActiveSink, ActorContext, ActorError, ActorEvent, ActorTurn, ReliableDownlinkPhysicalSink,
    ServerCommand, SinkMessage, begin_attach_with_ack, complete_failed_attach, next_actor_turn,
    publish_sink_lost, stage_attach_with_timeout, stop_sink,
};
#[cfg(test)]
use actor_sinks::{forward_h1_sink, process_close, process_write, send_sink_data, wait_cancelled};

pub use types::{ReliableDownlinkRequest, ReliableDownlinkRequestError, classify_reliable_downlink_request, parse_optional_ack, ReliableDownlinkH2Policy, ReliableDownlinkH2Outcome, ReliableDownlinkH1Attach, ReliableDownlinkH1Staging, ReliableDownlinkServerTermination, RealityH2ReliableDownlinkServerError, RealityH2ReliableDownlinkServer, ReliableDownlinkWriteBudget};
pub use server_api::{streaming_response_headers_with_applied, send_empty_response_with_headers, clear_ack_evidence, FencingEcho, clear_fencing_evidence, write_fencing_evidence, write_ack_evidence, attach_rejection_status, attach_rejection_headers};

#[cfg(test)]
#[path = "../unit_tests/inline/xhttp_reliable_downlink_server_tests.rs"]
mod tests;
