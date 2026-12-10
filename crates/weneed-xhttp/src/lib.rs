// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, feature = "test-support")),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! XHTTP / `SplitHTTP`, XMUX, Reliable Downlink, Reality/VLESS/Vision async stream
//! primitives, and shared transport framing extracted from `weneed-runtime`.
//!
//! Strictly acyclic domain crate depending only on `weneed-platform-net`,
//! `weneed-tls-certs`, and frozen lower-layer protocol crates.

pub mod hooks;

#[cfg(test)]
mod test_support_helpers;

// =========================================================================
// Internal lower-layer compatibility re-exports for moved modules
// =========================================================================

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub(crate) use weneed_platform_net::anti_dpi;
pub(crate) use weneed_platform_net::connection_budget;
pub(crate) use weneed_platform_net::log_runtime;
pub(crate) use weneed_platform_net::network_authority;
pub(crate) use weneed_platform_net::platform_network;
pub(crate) use weneed_platform_net::prefixed_io;
pub(crate) use weneed_tls_certs::browser_tls;
pub(crate) use weneed_tls_certs::client_tls_verifier;
pub(crate) use weneed_tls_certs::ech_client;
pub(crate) use weneed_tls_certs::live_reload;
pub(crate) mod raw_tls_config {
    pub use weneed_tls_certs::raw_tls_config::*;
    pub use crate::hooks::{AcceptServerTlsOutcome, accept_server_tls_for_config_async};
}
pub use weneed_tls_certs::RawTlsConfigError;
pub use weneed_transport_core::diag_observe as h2_diag_observe;

#[cfg(feature = "transport-xhttp")]
pub(crate) mod xhttp_server {
    pub use crate::hooks::DuplexDispatcher;
}

pub(crate) mod ktls_stream {
    pub use weneed_tls_certs::ktls_stream::*;
    #[cfg(target_os = "linux")]
    pub use crate::hooks::probe_ktls_socket;
    pub use crate::hooks::{
        try_activate_client_ktls, try_activate_reality_client_ktls, try_activate_server_ktls,
    };
}

pub(crate) mod socks_handshake {
    pub use crate::hooks::SocksConnectHost;
}

pub(crate) mod ntp_sync {
    pub use crate::hooks::NtpRealityTimeSource;
    pub use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
}

pub(crate) mod config_driven_dns {
    pub(crate) mod state_store {
        pub(crate) use crate::hooks::sha256_bytes;
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) mod reality_server_async_handshake {
    pub use crate::hooks::AuthenticatedRealityServerProof;
}

#[cfg(test)]
pub(crate) mod vless_raw_vision_tests {
    pub(crate) use crate::test_support_helpers::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };
}

#[cfg(test)]
pub(crate) mod socks_session {
    pub(crate) use crate::test_support_helpers::{
        classify_h1_downlink_error_for_test, classify_h2_read_error_for_test,
    };
}

pub mod socks_types;
pub use socks_types::{
    DispatcherCounters, SocksFrontendRestoreFailure, SocksFrontendSocketFailure,
    SocksFrontendSocketOperation, SocksHandshakeError, SocksHandshakeIoError,
    SocksHandshakePrimaryFailure, SocksHandshakeRejection, SocksHandshakeResponse,
    SocksHandshakeResponsePhase, SocksHandshakeTimeoutOperation, SocksRelayDirection,
    SocksRelayOperation, SocksReplyPrimaryFailure, SocksSessionError, SocksSessionTermination,
    TcpDispatchError, TcpDispatcherReport,
};

// Lower-layer types referenced at crate root by moved modules
pub use network_authority::{PathLease, ResolverScope};
pub use platform_network::{
    AllowAllSocketPolicy, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkError, PlatformNetworkPurpose, PlatformNetworkReport,
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy,
    PlatformSocketRef,
};
#[cfg(feature = "experimental-h1-async-client")]
pub use platform_network::{
    NativeH1ConnectEvent, NativeH1ConnectResult, NativeH1ConnectRole, NativeH1ConnectRoleCounters,
    NativeH1ConnectSnapshot, NativeH1ConnectStage, NativeH1ConnectStageCounters,
};
pub use weneed_reality_server_flight::CancellationToken;

// =========================================================================
// Foundation & Framing Modules
// =========================================================================

pub mod deadline;
pub mod error;
pub mod tcp;
pub mod reality_direct;
pub mod vision_direct;
pub mod h2_numeric;
pub mod xhttp_mtls_auth;
#[cfg(feature = "experimental-h1-async-client")]
pub mod h1_client_diagnostics;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod native_frontend_owner;
#[cfg(feature = "experimental-h1-async-socks")]
pub mod h1_async_frontend_owner;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod quic_shared;
#[cfg(feature = "transport-httpupgrade")]
pub mod http_upgrade;
#[cfg(feature = "transport-grpc")]
pub mod grpc_wire;
#[cfg(feature = "transport-grpc")]
pub mod grpc_activity;
pub mod sing_mux;
pub mod tcp_http_header;
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp"))]
pub mod udp_fake_header;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod encryption_direct;
pub mod vless_encryption_handshake;
pub mod vless_encryption_stream;
pub mod reality_server;
pub mod server_service;
pub mod proxy_protocol;

// =========================================================================
// Reality / TLS / VLESS / Vision Async Core
// =========================================================================

pub mod reality_async;
pub mod reality_client;
pub mod ordinary_tls_h2;
pub mod vless;
pub mod vision_stream;
pub mod vision_relay;
pub mod reality_xhttp_h1;
pub mod reality_xhttp_h2;

// =========================================================================
// XHTTP / XMUX / Reliable Downlink / H1-H2-H3 Family
// =========================================================================

pub mod vless_xhttp_client;
pub mod xhttp_application_request;
#[cfg(feature = "experimental-h1-async-client")]
pub mod xhttp_h1_ack_qualification;
pub mod xhttp_h1_application_router;
#[cfg(feature = "experimental-h1-async-client")]
pub mod xhttp_h1_async_packet;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub mod xhttp_h1_async_reliable;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub mod xhttp_h1_async_timer;
pub mod xhttp_h1_client;
#[cfg(feature = "experimental-h1-async")]
pub mod xhttp_h1_close_observation;
pub mod xhttp_h1_codec;
pub mod xhttp_h1_packet_backpressure;
pub mod xhttp_h1_security;
pub mod xhttp_h1_server;
pub mod xhttp_h2_application_router;
pub mod xhttp_h2_connection;
pub mod xhttp_h2_legacy;
pub mod xhttp_h2_packet_backpressure;
pub mod xhttp_h2_parent;
pub mod xhttp_h2_request_envelope;
pub mod xhttp_h3_client;
#[cfg(feature = "experimental-h3")]
pub mod xhttp_h3_server;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub mod xhttp_native_packet;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub mod xhttp_native_response;
pub mod xhttp_packet_application;
pub mod xhttp_packet_materialize;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_packet_pipeline;
pub mod xhttp_packet_request;
pub mod xhttp_packet_session;
pub mod xhttp_packet_up;
pub mod xhttp_packet_up_server;
pub mod xhttp_reliable_downlink;
pub mod xhttp_reliable_downlink_registry;
pub mod xhttp_reliable_downlink_server;
pub mod xhttp_request_cancellation;
pub mod xhttp_xmux;

// =========================================================================
// Test-Support Instrumentation Probes (never compiled into prod builds)
// =========================================================================

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
#[path = "unit_tests/xhttp_h1_test_hooks.rs"]
pub mod xhttp_h1_test_hooks;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/xhttp_ack_observation.rs"]
pub mod xhttp_ack_observation;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/xhttp_h2_ack_qualification.rs"]
pub mod xhttp_h2_ack_qualification;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/core_h2_complete63.rs"]
pub mod core_h2_complete63;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/core_h2_admission50.rs"]
pub mod core_h2_admission50;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/h2_recovery_probe40.rs"]
pub mod h2_recovery_probe40;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/native_security_gate78.rs"]
pub mod native_security_gate78;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/core_h2_remote54.rs"]
pub mod core_h2_remote54;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/h2_packet_submission_test_probe.rs"]
pub mod h2_packet_submission_test_probe;

#[cfg(any(test, feature = "test-support"))]
#[path = "unit_tests/h2_legacy_reset_test_proof.rs"]
pub mod h2_legacy_reset_test_proof;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/core_remote_remaining84.rs"]
pub mod core_remote_remaining84;

// =========================================================================
// Public Root Re-Exports (matching weneed-runtime API surface)
// =========================================================================

pub use deadline::{RealityClientDeadlinePolicy, RealityClientPhase, RealityClientPolicyError};
pub use error::{
    RealityClientBuildError, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityServerBuildError,
};
#[cfg(feature = "experimental-h1-async-client")]
pub use h1_client_diagnostics::{
    H1_DIAGNOSTIC_MAX_DETAIL_BYTES, H1_DIAGNOSTIC_MAX_EVENTS, H1BodyCancellationState,
    H1BodyFailureDiagnostic, H1ClientDiagnosticEvent, H1ClientDiagnosticRecord,
    H1ClientDiagnosticReport, H1ClientDiagnostics, H1DiagnosticCancellation,
    H1SyncCancellationState, H1SyncEstablishmentFailure, H1SyncRelayFailure,
    H1SyncRelayFlags, H1SyncRelayIoCounts, H1SyncRelayPosition, H1SyncRelayRecordKind,
    SocksFrontendFailure, SocksFrontendIoCounts, SocksFrontendPhase, SocksFrontendPosition,
    SocksFrontendRecordKind,
};
pub use h2_numeric::{H2LocalTimingReport, H2NumericReport};
pub use reality_client::{EstablishedRealityClient, RealityClientConnector, RealityClientStream};
pub use reality_server::RealityServer;
pub use server_service::{
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError,
};
pub use reality_xhttp_h1::{RealityXhttpH1ConnectionError, RealityXhttpH1ConnectionService};
pub use reality_xhttp_h2::{RealityXhttpH2ConnectionError, RealityXhttpH2ConnectionService};
pub use vision_direct::VisionDirectIo;
pub use vision_relay::{VisionRelayError, relay_vision_tcp, relay_vision_tcp_with_padding};
pub use vision_stream::{
    SystemPaddingEntropy, SystemPaddingEntropyError, VisionClientReadHalf, VisionClientWriteHalf,
    VisionStream, vision_client_halves,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless::DecryptedVlessRequest;
pub use vless::{
    AcceptedPlainVlessInbound, AcceptedVlessInbound, EstablishedPlainVlessInbound,
    EstablishedPlainVlessOutbound, EstablishedVlessInbound, PendingPlainVlessOutbound,
    PlainVlessInboundRuntime, PlainVlessOutboundRuntime, VlessBodyMode, VlessEncryptionError,
    VlessInboundRuntime, VlessOutboundRuntime, VlessPatchError, VlessRuntimeBuildError,
    VlessRuntimeError, VlessTransport, VlessUserView, vision_padding_params,
};
pub use vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
#[cfg(feature = "experimental-h1-async-client")]
pub use vless_xhttp_client::asynchronous::{
    EstablishedVlessXhttpH1AsyncSession, UploadReadyVlessXhttpH1AsyncSession,
    VlessXhttpH1AsyncAckEvent, VlessXhttpH1AsyncClientEndpoint, VlessXhttpH1AsyncCounters,
    VlessXhttpH1AsyncDriver, VlessXhttpH1AsyncDriverReport, VlessXhttpH1AsyncDriverSnapshot,
    VlessXhttpH1AsyncEndpointReport, VlessXhttpH1AsyncPacketCounters, VlessXhttpH1AsyncReadHalf,
    VlessXhttpH1AsyncWriteHalf,
};
#[cfg(feature = "experimental-h2-async")]
pub use vless_xhttp_client::h2_asynchronous::{
    UploadReadyVlessXhttpH2AsyncSession, VlessXhttpH2AsyncClientEndpoint,
    VlessXhttpH2AsyncCounters, VlessXhttpH2AsyncDriver, VlessXhttpH2AsyncDriverReport,
    VlessXhttpH2AsyncDriverSnapshot, VlessXhttpH2AsyncEndpointReport,
    VlessXhttpH2AsyncPacketCounters, VlessXhttpH2AsyncPacketWriteHalf, VlessXhttpH2AsyncReadHalf,
    VlessXhttpH2AsyncStreamCounters, VlessXhttpH2AsyncStreamingWriteHalf,
};
#[cfg(feature = "experimental-h1-async-socks")]
pub use vless_xhttp_client::VlessXhttpH1ResourceSnapshot;
pub use vless_xhttp_client::{
    EstablishedVlessXhttpClientSession, UploadReadyVlessXhttpClientSession,
    VlessPayloadDisposition, VlessPayloadProgress, VlessPayloadWriteFailure,
    VlessXhttpClientEndpoint, VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, VlessXhttpClientEndpointReport, VlessXhttpClientMode,
    VlessXhttpClientReadHalf, VlessXhttpClientSessionAbort, VlessXhttpClientSessionError,
    VlessXhttpClientWriteHalf, VlessXhttpH1ClientEndpoint, VlessXhttpH1ClientEndpointPlan,
    VlessXhttpH1ClientEndpointPolicy, VlessXhttpH1ClientEndpointReport,
    VlessXhttpPacketAckCapability, VlessXhttpParentWorkerJoinError,
};
#[cfg(feature = "experimental-h3")]
pub use vless_xhttp_client::{
    VlessXhttpH3ClientEndpoint, VlessXhttpH3ClientEndpointPlan, VlessXhttpH3ClientEndpointPolicy,
    VlessXhttpH3ClientEndpointReport,
};
pub use xhttp_application_request::XhttpApplicationRequestPlanError;
#[cfg(feature = "experimental-h1-async-client")]
pub use xhttp_h1_ack_qualification::{
    H1AckQualification, H1AckQualificationCause, H1AckQualificationEvent,
    H1AckQualificationEventKind, H1AckQualificationPeriod, H1AckQualificationSession,
    H1AckQualificationSessionSnapshot, H1AckQualificationSnapshot, H1AckQualificationWait,
    H1AckSyncQualificationScope,
};
pub use xhttp_h1_application_router::{
    H1PacketBackpressureSnapshot, XhttpH1ApplicationRouterBuildError,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointBuildError, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint, XhttpH1VlessApplication,
};
pub use xhttp_h1_client::{
    H1ClientFailureKind, H1ConnectError, H1ConnectionAbort, H1ConnectionIo,
    H1EstablishedConnection, H1PacketConnector, H1PacketParentExchange, H1PacketParentLease,
    H1PacketParentPool, H1PacketPoolLifecycle, H1PacketPoolPolicy, H1PacketPoolPolicyError,
    H1PacketPoolShutdownReport, H1PacketPoolSnapshot, TcpH1PacketConnector,
};
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_h1_close_observation::H1CloseObservation;
pub use xhttp_h1_codec::{
    H1BodyFraming, H1ChunkDecoder, H1ChunkProgress, H1CodecError, H1CodecLimits,
    H1CodecLimitsError, H1EncodedRequest, H1HeadDecode, H1Header, H1RequestHead, H1RequestToEncode,
    H1ResponseHead, H1ResponseToEncode, H1StreamingResponseToEncode, H1Version,
    decode_h1_request_head, decode_h1_response_head, encode_h1_request, encode_h1_response,
    encode_h1_streaming_response_head,
};
#[cfg(feature = "experimental-h1-async-client")]
pub use xhttp_h1_server::{
    H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS, H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES,
    H1ServerCancellationState, H1ServerChunkedCompletion, H1ServerConnectionDiagnostic,
    H1ServerConnectionDiagnosticPhase, H1ServerConnectionDiagnosticReport,
    H1ServerConnectionDiagnostics,
};
pub use xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerEndpoint, H1ServerEndpointBuildError,
    H1ServerEndpointReport, H1ServerEndpointShutdownError, H1ServerHandler, H1ServerLifecycle,
    H1ServerPolicy, H1ServerPolicyError, H1ServerRequest, H1ServerResponse, H1ServerSnapshot,
    H1ServerTimeouts, H1ServerTimeoutsError, serve_h1_connection,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use xhttp_h2_ack_qualification::{
    H2AckCoreIdentity, H2AckCoreSessionSource, H2AckExecutionMode, H2AckQualification,
    H2AckQualificationCause, H2AckQualificationEvent, H2AckQualificationEventKind,
    H2AckQualificationPeriod, H2AckQualificationSession, H2AckQualificationSessionSnapshot,
    H2AckQualificationSnapshot, H2AckQualificationWait, H2AckSyncQualificationScope,
    H2AckTimingEvent, H2AckWaitObservation,
};
pub use xhttp_h2_application_router::{
    XhttpH2ApplicationRoute, XhttpH2ApplicationRouter, XhttpH2ApplicationRouterBuildError,
    XhttpH2ApplicationRouterError, XhttpH2HandledRequest, XhttpH2LegacyKind, XhttpH2LegacyRequest,
    XhttpH2RequestOutcome,
};
pub use xhttp_h2_connection::{
    XhttpH2ConnectionError, XhttpH2ConnectionPolicy, XhttpH2ConnectionPolicyError,
    XhttpH2ConnectionReport, XhttpH2ConnectionService, XhttpH2ConnectionServiceBuildError,
};
pub use xhttp_h2_packet_backpressure::{H2PacketBackpressureSnapshot, H2PacketRequestEnd};
#[cfg(feature = "experimental-h2-async")]
pub use xhttp_h2_parent::asynchronous::NativeH2RegistryReport;
pub use xhttp_h2_parent::{
    H2ControlDirectionReport, H2ControlFrameFact, H2ControlFrameReport,
    H2ControlObservationBoundary, H2ControlObservationBoundaryKind, RealityH2PacketParentExchange,
    RealityH2PacketParentLease, RealityH2PacketParentPool, ResponseCompleteFact,
    ResponseCompletionReport,
};
pub use xhttp_h2_request_envelope::{XhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError};
#[cfg(feature = "experimental-h3")]
pub use xhttp_h3_client::{
    H3_KEEP_ALIVE_INTERVAL, H3_MAX_CONCURRENT_BIDI_STREAMS, H3_MAX_CONCURRENT_UNI_STREAMS,
    H3_MAX_IDLE_TIMEOUT, H3_RESPONSE_BODY_DRAIN_CAP, H3ClientEndpointPlan, H3PacketAttemptDriver,
    H3PacketParentExchange, H3PacketParentLease, H3PacketParentPool, H3PacketPoolShutdownError,
    H3PacketPoolShutdownReport,
};
#[cfg(feature = "experimental-h3")]
pub use xhttp_h3_server::{
    H3AdmissionObservation, H3ConnectionCloseObservation, H3LifecycleStage,
    H3RequestFailureObservation, H3RequestFailureScope, H3RequestOperation,
    H3ServerLifecycleSnapshot, XhttpH3ApplicationRouterBuildError, XhttpH3PacketApplicationRouter,
    XhttpH3PacketEndpointBuildError, XhttpH3PacketEndpointObserver, XhttpH3PacketEndpointReport,
    XhttpH3PacketEndpointShutdownError, XhttpH3PacketServerEndpoint,
};
pub use xhttp_packet_application::PacketAdmissionRejection;
pub use xhttp_packet_materialize::{PacketMaterializedHeader, PacketRequestParts};
pub use xhttp_packet_request::{
    PacketCommittedOutcome, PacketHeader, PacketHttpEndpoint, PacketHttpRequest, PacketHttpScheme,
    PacketMetadataMutation, PacketPaddingMutation, PacketParentLease, PacketParentPool,
    PacketPayloadMutation, PacketPreflightFailure, PacketRequestBuildError, PacketRequestMutation,
    PacketRequestPlan, PacketRequestRandom, PacketRequestRandomError, PacketRequestTemplate,
    PacketUncommittedExchange, PacketUpSelection, PlannedPacketHttpDriver,
    ResolvedPacketFetchHeaders,
};
pub use xhttp_packet_session::{
    PacketAckPeerGeneration, PacketUpOperation, PacketUpSession, PacketUpSessionError,
    PacketUpSessionFailure, PacketUpSessionPhase, PacketUpSessionStatus,
};
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_packet_up::{PacketAttemptMetrics, take_packet_attempt_metrics};
pub use xhttp_packet_up::{
    PacketDriveError, PacketHttpAck, PacketHttpAttemptDriver, PacketHttpAttemptOutcome,
    PacketRetryWait, PacketRetryWaitError, drive_packet_up,
};
pub use xhttp_packet_up_server::{
    PacketUpServerError, PacketUpServerInbox, PacketUpServerPolicy, PacketUpServerPolicyError,
    PacketUpServerReader,
};
pub use xhttp_reliable_downlink::{H1ReliableDownlinkReader, RealityH2ReliableDownlinkReader};
#[cfg(feature = "experimental-h3")]
pub use xhttp_reliable_downlink::{
    H3ControlResponseDiagnostics, H3ControlResponseReport, H3ReliableDownlinkReader,
};
pub use xhttp_reliable_downlink_registry::{
    PacketUpAdmission, PacketUpDownlinkAckOutcome, RealityH2ReliableDownlinkRegistry,
    RealityH2ReliableDownlinkRegistryError, ReliableDownlinkH2Route,
    ReliableDownlinkRegistryPolicy, XhttpH2ApplicationDownlink, XhttpH2ApplicationPolicy,
    XhttpH2ApplicationPolicyError, XhttpH2ApplicationSession,
};
pub use xhttp_reliable_downlink_server::{
    RealityH2ReliableDownlinkServer, RealityH2ReliableDownlinkServerError,
    ReliableDownlinkH2Outcome, ReliableDownlinkH2Policy, ReliableDownlinkRequest,
    ReliableDownlinkRequestError, ReliableDownlinkServerTermination,
    classify_reliable_downlink_request,
};
pub use xhttp_xmux::{
    H2XmuxClientStatus, H2XmuxError, H2XmuxManager, H2XmuxManagerStatus, H2XmuxNumericReport,
    H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession, H2XmuxPolicy,
    SystemXmuxClock, XmuxClock, XmuxRandom,
};
