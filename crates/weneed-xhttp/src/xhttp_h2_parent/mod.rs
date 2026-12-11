// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc as std_mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use h2::client::SendRequest;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderName, HeaderValue, RANGE,
    TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use http::{Method, Request, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::oneshot;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, sleep, timeout_at};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::{AmbiguousPacketFailure, PacketParent, PacketTerminalFailure};

use crate::connection_budget::{ConnectionBudget, ConnectionPermit};
use crate::deadline::ClientConnectionLifetime;
use crate::reality_async::EstablishedRealityAsyncStream;
pub use crate::xhttp_request_cancellation::XhttpRequestCancellation as H2RequestCancellation;
use crate::xhttp_request_cancellation::with_linked_cancellation;
use crate::{
    EstablishedRealityClient, PacketCommittedOutcome, PacketHttpRequest, PacketMaterializedHeader,
    PacketParentLease, PacketParentPool, PacketPreflightFailure, PacketUncommittedExchange,
    PlatformNetwork, PlatformNetworkPurpose, RealityClientConnector, RealityClientDeadlinePolicy,
    RealityClientPhase,
};

const H2_ALPN: &[u8] = b"h2";
const GO_H2_DEFAULT_USER_AGENT: &str = "Go-http-client/2.0";
const DEFAULT_COMMAND_CAPACITY: usize = 64;
const STREAM_BODY_CAPACITY: usize = 8;
const STREAM_UPLOAD_CHUNK_BYTES: usize = 16 * 1024;
const CANCELLATION_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Bounded grace for the graceful parent close before the original
/// abort path takes over. Aligned with the existing endpoint shutdown
/// observation threshold (3000ms); it never extends any request deadline.
const PARENT_CLOSE_GRACE: Duration = Duration::from_secs(3);
static NEXT_WORKER_ID: AtomicU64 = AtomicU64::new(1);


#[cfg(feature = "experimental-h2-async")]
pub mod asynchronous;
mod frame_observer;
mod response_complete;
mod stream_up_post;
pub use stream_up_post::H2StreamUpPost;
#[cfg(any(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use stream_up_post::H2StreamUpPostError;
use frame_observer::{ControlObserver, ObservedIo};
pub use frame_observer::{
    H2ControlDirectionReport, H2ControlFrameFact, H2ControlFrameReport,
    H2ControlObservationBoundary, H2ControlObservationBoundaryKind,
};
pub use response_complete::{ResponseCompleteFact, ResponseCompletionReport};

mod receipts_registry;
mod pool;
mod commands_streaming;
mod request_prep;
mod driver_loop;
mod streaming_execution;

#[cfg(test)]
use receipts_registry::ParentReply;
#[cfg(all(test, feature = "experimental-h2-async"))]
use receipts_registry::ParentCancellation;
#[cfg(test)]
use pool::ParentSpawner;
#[cfg(test)]
use commands_streaming::{
    LongGetAdmission, PacketCommand, ParentCommand, ParentHandle, StreamingBodyControl,
    StreamingBodyEvent, StreamingCommand,
};
#[cfg(all(test, feature = "experimental-h2-async"))]
use commands_streaming::{
    ParentRetirement, StreamingUploadCommand, StreamingUploadControl, StreamingUploadEvent,
    StreamingUploadReply,
};
#[cfg(test)]
use request_prep::{
    HeaderNormalizationState, append_normalized_header, context_is_cancelled,
    finish_normalized_headers, run_parent_worker,
};
#[cfg(all(test, feature = "experimental-h2-async"))]
use request_prep::{ParentTaskOwnership, drive_parent_commands, run_parent_driver};
#[cfg(test)]
use driver_loop::drive_h2_with_admission;
#[cfg(test)]
use streaming_execution::{
    forward_streaming_body, send_body, send_streaming_body_event, send_streaming_data,
};
#[cfg(all(test, feature = "experimental-h2-async"))]
use streaming_execution::{
    AwaitFailure, observe_streaming_header_error, streaming_open_failure, wait_cancelled,
};

pub use receipts_registry::{H2RequestJoinOutcome, H2RequestJoinReceipt, reality_h2_alpn_is_compatible, H2ParentWorkerRegistry, H2ParentWorkerJoinError};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use receipts_registry::TestResponseHeaders;
pub use pool::{H2SyncStreamingPairRequest, RealityH2PacketParentExchange, RealityH2PacketParentLease, RealityH2PacketParentPool};
pub use commands_streaming::{H2StreamingUploadAbort, H2StreamingUpload, H2PendingStreamingResponse, H2StreamingResponse, H2StreamingOpenError, H2StreamingBodyReadCancelled, H2StreamingBody, H2StreamingBodyAbort};
pub use request_prep::{PreparedRequest, prepare_request, prepare_request_with_version, prepare_native_packet, request_fits_header_budget};

#[cfg(test)]
#[path = "../unit_tests/inline/xhttp_h2_parent_tests.rs"]
mod tests;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
mod response_observation;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use response_observation::{H2ResponseFailureFact, H2ResponseTrailerFact};

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub mod window_probe;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
mod admission_observation;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use admission_observation::H2LongGetAdmissionFact;
