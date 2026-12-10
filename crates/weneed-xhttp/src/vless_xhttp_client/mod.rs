// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use http::{HeaderName, HeaderValue, Method, Request, Uri, Version};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{InvalidDnsNameError, ServerName};
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, DomainStrategyPlan, Int32Range, OutboundHandlerPlan, OutboundProtocolPlan,
    RealityClientPlan, RealityPlan, SendThroughAddressPlan, StreamNetwork, StreamSecurityPlan, TlsPlan,
    VlessOutboundPlan, XhttpMode, XhttpPlan, XmuxPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination as RoutingDestination, DnsResolverId, Host, Network};
use weneed_transport_core::{
    PacketAckCapability, PacketDelivery, PacketDeliveryMode, PacketParent,
};
use weneed_vless_wire::{Address as VlessAddress, Destination as VlessDestination};

use crate::vision_stream::{VisionClientReadHalf, VisionClientWriteHalf};
use crate::vless::PendingPlainVlessOutbound;
use crate::xhttp_h1_client::{
    H1PacketConnector, H1PacketParentPool, H1PacketParentPoolWeak, H1PacketPoolLifecycle,
    H1PacketPoolPolicy, PlatformH1PacketConnector,
};
use crate::xhttp_h1_security::{
    RealityH1PacketConnector, TlsH1PacketConnector, VlessH1PacketConnector,
};
use crate::xhttp_h2_parent::{
    H2ParentWorkerJoinError, H2ParentWorkerRegistry, H2PendingStreamingResponse,
    H2RequestCancellation, H2StreamUpPost, H2StreamingBody, H2StreamingBodyAbort,
    H2StreamingBodyReadCancelled, H2StreamingOpenError,
    H2StreamingUpload, H2StreamingUploadAbort, RealityH2PacketParentPool,
};
#[cfg(feature = "experimental-h3")]
use crate::xhttp_h3_client::{
    H3ClientEndpointPlan, H3PacketParentPool, H3PoolRegistry, H3SharedPool, H3SharedPoolInner,
};
use crate::xhttp_packet_materialize::{PacketRequestParts, materialize_stream_request};
use crate::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, PacketRequestBuildError, PacketRequestTemplate,
    PacketUpSelection, ResolvedPacketFetchHeaders, SystemPacketRequestRandom,
    XhttpStreamRequestKind, XhttpStreamRequestTemplate, sample_post_interval,
};
#[cfg(feature = "experimental-h3")]
use crate::xhttp_reliable_downlink::H3ReliableDownlinkReader;
use crate::xhttp_reliable_downlink::{H1ReliableDownlinkReader, RealityH2ReliableDownlinkReader};
use crate::xhttp_xmux::{
    H2XmuxError, H2XmuxManager, H2XmuxManagerStatus, H2XmuxOperationError, H2XmuxPacketUpOperation,
    H2XmuxPacketUpSession,
};
use crate::{
    PacketHeader, PacketParentPool, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    RealityClientBuildError, RealityClientConnector, RealityClientDeadlinePolicy, VlessBodyMode,
    VlessOutboundRuntime, VlessRuntimeBuildError, VlessTransport,
};


#[cfg(feature = "experimental-h1-async-client")]
pub mod asynchronous;

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
#[path = "../vless_xhttp_native_common.rs"]
pub(crate) mod native_common;

#[cfg(feature = "experimental-h2-async")]
pub mod h2_asynchronous;

mod native_streaming;
#[cfg(feature = "transport-xhttp")]
pub use native_streaming::sample as sample_native_xmux;

#[cfg(feature = "transport-xhttp")]
pub type XhttpDownloadStream = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

mod plan_h2;
mod plan_h1_headers;
mod session_control;
mod halves_and_transport;
mod endpoint_core;
mod endpoint_h1_establishment;
#[cfg(feature = "experimental-h3")]
mod endpoint_h3;

#[cfg(test)]
use plan_h1_headers::effective_packet_payload_bytes;
#[cfg(test)]
use session_control::{
    EndpointLifecycle, PacketVlessReaderOwner, PacketVlessXhttpClientWriteHalf,
    VlessXhttpSessionControlKind, VlessXhttpTransportWriteHalf, packet_payload_write_len,
};
#[cfg(test)]
use halves_and_transport::{PayloadWireEvidence, VlessResponsePhase};
#[cfg(test)]
use endpoint_core::VlessH1ParentPoolRegistry;
#[cfg(all(test, feature = "experimental-h2-async"))]
use endpoint_h1_establishment::streaming_open_io_error;

pub use plan_h2::{VlessXhttpClientEndpointPolicy, VlessXhttpH1ClientEndpointPolicy, VlessXhttpClientEndpointBuildError, VlessXhttpClientMode, PreparedRequestSet, VlessXhttpClientEndpointPlan};
pub use plan_h1_headers::{VlessXhttpH1ClientEndpointPlan, prepare_requests, DEFAULT_NATIVE_XHTTP_USER_AGENT, resolve_fetch_headers};
pub use session_control::{VlessXhttpClientSessionError, VlessXhttpParentWorkerJoinError, VlessXhttpPacketAckCapability, VlessXhttpClientEndpointReport, VlessXhttpSessionControl, VlessXhttpSessionRegistry, VlessXhttpSessionLease, PACKET_WRITE_CHUNK_BYTES, PacketVlessReader, PacketVlessSession, PacketPayloadCommit, PacketPayloadNotSubmitted};
pub use halves_and_transport::{h2_vless_response_caller_read_was_cancelled, VlessXhttpClientReadHalf, VlessPayloadProgress, VlessPayloadDisposition, VlessPayloadWriteFailure, VlessXhttpClientWriteHalf, VlessXhttpClientSessionAbort, EstablishedVlessXhttpClientSession, UploadReadyVlessXhttpClientSession, StreamingVlessTransport, PacketVlessTransport, VlessXhttpTransport};
#[cfg(any(test, feature = "test-support"))]
pub use halves_and_transport::bind_h2_vless_response_read_error_for_test;
pub use endpoint_core::{VlessXhttpClientEndpoint, VlessXhttpH1ClientEndpointReport, VlessXhttpH1ClientEndpoint};
#[cfg(feature = "experimental-h1-async-socks")]
pub use endpoint_core::VlessXhttpH1ResourceSnapshot;
#[cfg(feature = "experimental-h1-async-socks")]
pub use endpoint_core::SyncH1ResourceObserver;
pub use endpoint_h1_establishment::{VlessEstablishmentContext, materialize_stream_template_with_version, to_vless_destination};
#[cfg(feature = "experimental-h3")]
pub use endpoint_h3::VlessXhttpH3ClientEndpointPolicy;
#[cfg(feature = "experimental-h3")]
pub use endpoint_h3::VlessXhttpH3ClientEndpointPlan;
#[cfg(feature = "experimental-h3")]
pub use endpoint_h3::VlessXhttpH3ClientEndpointReport;
#[cfg(feature = "experimental-h3")]
pub use endpoint_h3::VlessXhttpH3ClientEndpoint;

#[cfg(all(test, feature = "experimental-h2-async"))]
#[test]
fn streaming_open_observation_preserves_original_error_mapping() {
    for (source, kind) in [
        (H2StreamingOpenError::Cancelled, io::ErrorKind::Interrupted),
        (H2StreamingOpenError::TimedOut, io::ErrorKind::TimedOut),
        (
            H2StreamingOpenError::ConnectionLost,
            io::ErrorKind::ConnectionAborted,
        ),
        (
            H2StreamingOpenError::Transport,
            io::ErrorKind::ConnectionAborted,
        ),
    ] {
        let error = streaming_open_io_error(source);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(error.to_string(), "XHTTP streaming response failed");
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/vless_xhttp_client_tests.rs"]
mod tests;
