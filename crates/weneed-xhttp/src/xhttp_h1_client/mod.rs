// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, VecDeque};

#[cfg(feature = "experimental-h1-async-client")]
#[path = "../xhttp_h1_async_client.rs"]
pub mod asynchronous;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::XmuxPlan;
use weneed_transport_core::{
    AmbiguousPacketFailure, PACKET_ACK_HEADER_NAME, PacketParent, PacketTerminalFailure,
};

#[cfg(feature = "experimental-h1-async-client")]
use crate::xhttp_h1_ack_qualification::{H1AckQualificationEventKind, H1AckQualificationRequest};
use crate::xhttp_h1_codec::{
    H1BodyFraming, H1ChunkDecoder, H1CodecError, H1CodecLimits, H1EncodedRequest, H1HeadDecode,
    H1Header, H1RequestToEncode, H1ResponseHead, decode_h1_response_head, encode_h1_request,
};
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHttpRequest, PacketParentLease, PacketParentPool,
    PacketPreflightFailure, PacketUncommittedExchange,
};
use crate::xhttp_packet_up::PacketHttpAck;
use crate::xhttp_request_cancellation::{XhttpRequestCancellation, with_linked_cancellation};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

const AUTOMATIC_CONNECTION_LIMIT: usize = 6;

/// Resolves the physical H1 pool connection limit from one XMUX plan.
///
/// legacy Xray pins the physical H1 pool at six across every XMUX topology
/// (`automaticH1ConnectionLimit`): automatic, `maxConnections=4` and uncapped
/// configurations all assert the same physical pool in
/// `TestCreateHTTPClientUsesFixedStandardH1PoolAcrossXmuxTopologies`, and the
/// logical XMUX policy resolves independently on top of it. No XMUX field
/// may therefore narrow or widen the physical pool through this mapping;
/// operator-level narrowing stays available through
/// [`H1PacketPoolPolicy::new`] alone.
#[must_use]
pub const fn h1_physical_connection_limit_for_xmux(xmux: &XmuxPlan) -> usize {
    let _ = xmux;
    AUTOMATIC_CONNECTION_LIMIT
}
const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_mins(1);
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_mins(5);
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SHUTDOWN_REPORT_THRESHOLD: Duration = Duration::from_secs(5);
const ACQUIRE_CANCELLATION_POLL: Duration = Duration::from_millis(20);
const IO_CANCELLATION_POLL: Duration = Duration::from_millis(20);
const IO_CHUNK_BYTES: usize = 8 * 1024;
const MAX_INFORMATIONAL_RESPONSES: usize = 8;


mod connector_policy;
mod pool;
mod exchange_types;
mod wire_io;

#[cfg(test)]
use pool::H1PhysicalConnection;
#[cfg(test)]
use exchange_types::H1PreparedPacketRequest;
#[cfg(test)]
use wire_io::{H1CancellationContext, H1ExchangeExecution, execute_packet_exchange};

pub use connector_policy::{H1ConnectionAbort, H1ConnectionIo, H1EstablishedConnection, H1ConnectError, H1PacketConnector, TcpH1PacketConnector, PlatformH1PacketConnector, H1PacketPoolPolicy, H1PacketPoolPolicyError, H1PacketPoolLifecycle, H1ClientFailureKind, H1PacketPoolSnapshot, H1PacketPoolShutdownReport};
pub use pool::{H1PacketParentPool, H1PacketParentPoolWeak};
pub use exchange_types::{H1PacketParentLease, encode_packet_parts, H1PacketParentExchange, H1StreamingOpenError, H1PendingStreamingResponse, H1StreamingResponse, H1StreamingResponseBody};

#[cfg(test)]
#[path = "../unit_tests/xhttp_h1_client_tests.rs"]
mod tests;
