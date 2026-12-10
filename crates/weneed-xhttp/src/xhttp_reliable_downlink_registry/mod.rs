// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use weneed_tls_certs::tls_client_auth::ClientPrincipalIdentity;

use crate::xhttp_mtls_auth::{
    DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES, RetiredSessionRecord, RetiredSessionTombstones,
    XhttpMtlsRequestAuth, current_xhttp_mtls_auth, retired_tombstone_ttl,
};

use bytes::Bytes;
use h2::server::SendResponse;
use http::header::CACHE_CONTROL;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use weneed_reality_server_flight::CancellationToken;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::sleep;
use weneed_transport_core::{PacketInboxError, PacketInboxLimits, PacketUpAccept};

use crate::xhttp_h1_server::H1ServerResponseStream;
use crate::xhttp_h2_legacy::{LegacySessionControl, LegacyUploadReader};
use crate::xhttp_packet_up_server::{
    ListenerByteBudget, PacketUpServerError, PacketUpServerInbox, PacketUpServerPolicy,
    PacketUpServerReader,
};
use crate::xhttp_reliable_downlink_server::{
    RealityH2ReliableDownlinkServer, RealityH2ReliableDownlinkServerError,
    ReliableDownlinkH1Staging, ReliableDownlinkH2Outcome, ReliableDownlinkH2Policy,
    ReliableDownlinkRequest, ReliableDownlinkServerTermination, ReliableDownlinkWriteBudget,
    attach_rejection_headers, attach_rejection_status, classify_reliable_downlink_request,
    clear_ack_evidence, clear_fencing_evidence, parse_optional_ack,
    send_empty_response_with_headers, streaming_response_headers_with_applied, write_ack_evidence,
};

const DEFAULT_MAX_RELIABLE_DOWNLINK_SESSIONS: usize = 1_024;
const DEFAULT_MAX_RELIABLE_DOWNLINK_SESSIONS_NZ: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_MAX_RELIABLE_DOWNLINK_SESSIONS - 1);
const DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES: usize = 4_096;
const DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES_NZ: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_MAX_RELIABLE_DOWNLINK_SESSION_ID_BYTES - 1);
const DEFAULT_APPLICATION_TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_PENDING_APPLICATION_ATTACHES: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(63);


mod policy_types;
mod routing_admission;
mod lifecycle;
mod session_state;
mod io_adapters;

#[cfg(test)]
use policy_types::{
    BeginApplicationAttachError, FinishApplicationAttach, PendingApplicationAttach,
    SessionAdmissionError,
};
#[cfg(all(test, feature = "experimental-h1-async"))]
use policy_types::RegistrySession;

pub use policy_types::{XhttpH2ApplicationPolicy, XhttpH2ApplicationPolicyError, ReliableDownlinkRegistryPolicy, xhttp_registry_and_transition_policy, ReliableDownlinkH2Route, ReliableDownlinkH1Route, ReliableDownlinkH1Response, ReliableDownlinkH2RouteContext, PacketUpDownlinkAckOutcome, PacketUpAdmission, RealityH2ReliableDownlinkRegistryError, RealityH2ReliableDownlinkRegistry, XhttpH2ApplicationSession, XhttpH2ApplicationDownlink, XhttpH2UnifiedUploadReader, XhttpH2LegacySessionLease, XhttpH2LegacyApplicationBinding};

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "experimental-h1-async"))]
#[path = "../unit_tests/xhttp_reliable_downlink_registry_async_tests.rs"]
mod async_tests;
