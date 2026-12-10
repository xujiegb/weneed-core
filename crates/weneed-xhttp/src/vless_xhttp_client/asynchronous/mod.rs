// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit native H1/plain entry. Protocol decisions remain in the common
//! VLESS, Packet, XMUX and reliable-downlink controllers.

use super::{
    AddressPlan, Arc, AtomicBool, AtomicU64, AtomicUsize, BTreeMap, CancellationToken, Duration,
    H1PacketPoolLifecycle, H2XmuxError, H2XmuxManager, H2XmuxManagerStatus, H2XmuxOperationError,
    H2XmuxPacketUpOperation, H2XmuxPacketUpSession, Instant, Mutex, Ordering, PacketDelivery,
    PacketParent, PacketRequestTemplate, PendingPlainVlessOutbound, PlatformNetwork, Request,
    RoutingDestination, SocketAddr, SystemPacketRequestRandom, Version, VlessAddress,
    VlessDestination, VlessOutboundRuntime, VlessPayloadProgress,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientSessionError,
    VlessXhttpH1ClientEndpointPlan, VlessXhttpPacketAckCapability, Weak,
    XhttpStreamRequestTemplate, io, materialize_stream_request, to_vless_destination,
};
use super::endpoint_h1_establishment::build_streaming_http_request_observed;
use super::halves_and_transport::VlessResponsePhase;
use super::plan_h1_headers::{PreparedH1Security, unsupported};
use crate::h1_client_diagnostics::{
    H1EstablishmentContext, H1EstablishmentFailure, H1EstablishmentStage, H1EstablishmentState,
    establishment_cause,
};
use crate::xhttp_h1_ack_qualification::{
    H1AckQualificationEvent, H1AckQualificationEventKind, H1AckQualificationSession,
};
use crate::xhttp_h1_async_packet::{
    NativePacketMetrics, NativePacketSubmission, drive_operation, drive_operation_observed,
};
use crate::xhttp_h1_async_reliable::{
    AsyncAckCheckCause, AsyncAckObservation, AsyncAckObserver, AsyncDownlinkFuture,
    AsyncDownlinkTasks, AsyncDownlinkTransport, AsyncReliableDownlinkOptions,
    AsyncReliableDownlinkReader,
};
use crate::xhttp_h1_async_timer::{AckCheckTimer, AckCheckTimerHandle};
use crate::xhttp_h1_client::H1PacketPoolSnapshot;
use crate::xhttp_h1_client::asynchronous::{
    AsyncH1Pool, AsyncH1PoolWeak, AsyncH1RequestIdentity, AsyncH1RequestRole, AsyncH1Response,
    AsyncH1RoleCounts,
};
use crate::xhttp_reliable_downlink::{DownlinkOpenError, map_h1_streaming_open};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxContinuationOwner, H2XmuxRequestLease};
use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

const DRIVER_WORKERS: usize = 2;
const DRIVER_DRAIN_BUDGET: Duration = Duration::from_secs(5);


mod driver;
mod endpoint_types;
mod session;
mod endpoint_ops;


pub use driver::{VlessXhttpH1AsyncDriver, VlessXhttpH1AsyncDriverSnapshot, VlessXhttpH1AsyncDriverReport, DriverInner, SessionTasks};
#[cfg(feature = "experimental-h1-async-socks")]
pub use driver::NativeDriverObserver;
pub use endpoint_types::{VlessXhttpH1AsyncClientEndpoint, EndpointInner, BeginDiagnostic, encode_native_vless_request, VlessXhttpH1AsyncAckEvent, VlessXhttpH1AsyncCounters, NativePoolRegistry, VlessXhttpH1AsyncEndpointReport, NativeIoFailure, CapturedNativeReadError};
#[cfg(feature = "experimental-h1-async-socks")]
pub use endpoint_types::NativeH1ResourceObserver;
pub use session::{SessionShared, UploadReadyVlessXhttpH1AsyncSession, EstablishedVlessXhttpH1AsyncSession, VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf, VlessXhttpH1AsyncPacketCounters};
pub use endpoint_ops::require_runtime;

#[cfg(test)]
mod ownership_tests;
