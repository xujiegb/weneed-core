// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit shared-runtime Reality/H2 client. Protocol decisions remain in
//! the original VLESS, Packet, XMUX and stream-down controllers.

#[path = "../../vless_xhttp_h2_normal_close.rs"]
pub mod normal_close;

use super::native_common::{NativePacketWriteSession, NativeReadState};
use super::{
    AddressPlan, Arc, AtomicBool, AtomicU64, AtomicUsize, BTreeMap, CancellationToken,
    CryptoProvider, Duration, H2StreamingOpenError, H2XmuxError, H2XmuxManager,
    H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession, Host, Instant, IpAddr,
    Mutex, Network, Ordering, PacketDelivery, PacketParent, PacketPayloadNotSubmitted,
    PendingPlainVlessOutbound, PreparedRequestSet, Request, RoutingDestination,
    ServerCertVerifier, SocketAddr, SystemPacketRequestRandom, VlessDestination,
    VlessOutboundRuntime, VlessPayloadProgress, VlessXhttpClientEndpointBuildError,
    VlessXhttpClientEndpointPlan, VlessXhttpClientEndpointPolicy, VlessXhttpClientMode,
    VlessXhttpClientSessionError, Weak, XmuxPlan, io, to_vless_destination,
};
use super::endpoint_h1_establishment::{materialize_stream_template, streaming_open_io_error};
use super::halves_and_transport::VlessResponsePhase;
use super::plan_h1_headers::unsupported;
use super::plan_h2::{H2ConnectorBuildParams, PreparedH2Connector};
use crate::xhttp_h2_parent::asynchronous::{
    AsyncH2Body, AsyncH2Upload, NativeH2ParentPool, NativeH2ParentRegistry,
    NativeH2PendingResponse, NativeH2RegistryReport, NativeH2RequestIdentity,
    NativeH2RequestReceipt, StreamSaturation, StreamXmuxTopology,
};
use crate::xhttp_legacy_downlink::{
    AsyncDownlinkFuture, AsyncDownlinkTransport, DownlinkOpenError, NativeLegacyDownlinkReader,
};
use crate::xhttp_native_packet::{
    NativePacketMetrics, NativePacketObserver, NativePacketSubmission,
};
use crate::xhttp_native_response::{NativeHttpResponse, NativeResponseBody};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxContinuationOwner, H2XmuxPolicy, H2XmuxRequestLease};
use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};
#[cfg(any(test, feature = "test-support"))]
use tokio::task::{AbortHandle, JoinHandle};
use tokio::task::JoinSet;
const DRIVER_WORKERS: usize = 2;


mod driver;
mod endpoint_types;
mod session;
mod endpoint_ops;


pub use driver::{VlessXhttpH2AsyncDriver, VlessXhttpH2AsyncDriverSnapshot, VlessXhttpH2AsyncDriverReport, DriverInner, EndpointDropRegistration, NativeDriverObserver};
#[cfg(any(test, feature = "test-support"))]
pub use driver::SharedPressureTask;
pub use endpoint_types::{VlessXhttpH2AsyncPacketCounters, VlessXhttpH2AsyncStreamCounters, VlessXhttpH2AsyncCounters, VlessXhttpH2AsyncEndpointReport, StreamingReadState, H2ReadTransport, EndpointInner, VlessXhttpH2AsyncClientEndpoint};
pub use session::{SessionShared, UploadReadyVlessXhttpH2AsyncSession, VlessXhttpH2AsyncReadHalf, VlessXhttpH2AsyncPacketWriteHalf, VlessXhttpH2AsyncStreamingWriteHalf};

#[cfg(test)]
mod packet_tiered_pile_cap_tests;
