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

//! Core proxy protocols, server/client protocol runtimes, upper-layer transports
//! (WS, gRPC, Legacy HTTP, `HTTPUpgrade`, mKCP, VLESS QUIC, XHTTP application/server/outbounds),
//! DNS inbounds, and shared protocol infrastructure for weneed-core.
//!
//! Strictly acyclic in the workspace DAG: depends on `weneed-platform-net`,
//! `weneed-tls-certs`, `weneed-dns`, `weneed-xhttp`, and lower wire/session crates,
//! with zero dependency on `weneed-runtime`.

// =========================================================================
// Lower-crate compatible module aliases & re-exports
// =========================================================================

pub use weneed_dns::config_driven_dns;
pub use weneed_dns::configured_doh;
pub use weneed_dns::dns_edns;
pub use weneed_dns::dns_ttl;
pub use weneed_dns::h2_peer_settings;
pub use weneed_dns::tun_dns;

pub use weneed_platform_net::anti_dpi;
pub use weneed_platform_net::connection_budget;
pub use weneed_platform_net::event_bus;
pub use weneed_platform_net::listener_socket;
pub use weneed_platform_net::log_runtime;
pub use weneed_platform_net::netns_runtime;
pub use weneed_platform_net::network_authority;
pub use weneed_platform_net::network_causal;
pub use weneed_platform_net::network_monitor;
pub use weneed_platform_net::platform_network;
pub use weneed_platform_net::prefixed_io;
pub use weneed_platform_net::process_info;
pub use weneed_platform_net::system_proxy;

pub use weneed_tls_certs::browser_tls;
pub use weneed_tls_certs::cert_crypto;
pub use weneed_tls_certs::cert_http;
pub use weneed_tls_certs::cert_manager;
pub use weneed_tls_certs::chrome_roots;
pub use weneed_tls_certs::client_tls_verifier;
pub use weneed_tls_certs::ech_client;
pub use weneed_tls_certs::live_reload;
pub use weneed_tls_certs::tls_client_auth;

pub use weneed_xhttp::deadline;
#[cfg(feature = "experimental-vless-raw-async")]
pub use weneed_xhttp::encryption_direct;
pub use weneed_xhttp::error;
#[cfg(feature = "transport-grpc")]
pub use weneed_xhttp::grpc_activity;
#[cfg(feature = "transport-grpc")]
pub use weneed_xhttp::grpc_wire;
#[cfg(feature = "experimental-h1-async-socks")]
pub use weneed_xhttp::h1_async_frontend_owner;
#[cfg(feature = "experimental-h1-async-client")]
pub use weneed_xhttp::h1_client_diagnostics;
pub use weneed_xhttp::h2_numeric;
#[cfg(feature = "transport-httpupgrade")]
pub use weneed_xhttp::http_upgrade;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub use weneed_xhttp::native_frontend_owner;
pub use weneed_xhttp::ordinary_tls_h2;
pub use weneed_xhttp::proxy_protocol;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub use weneed_xhttp::quic_shared;
pub use weneed_xhttp::reality_async;
pub use weneed_xhttp::reality_client;
pub use weneed_xhttp::reality_direct;
pub use weneed_xhttp::reality_server;
pub use weneed_xhttp::reality_xhttp_h1;
pub use weneed_xhttp::reality_xhttp_h2;
pub use weneed_xhttp::server_service;
pub use weneed_xhttp::sing_mux;
pub use weneed_xhttp::tcp;
pub use weneed_xhttp::tcp_http_header;
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp"))]
pub use weneed_xhttp::udp_fake_header;
pub use weneed_xhttp::vision_direct;
pub use weneed_xhttp::vision_relay;
pub use weneed_xhttp::vision_stream;
pub use weneed_xhttp::vless;
pub use weneed_xhttp::vless_encryption_handshake;
pub use weneed_xhttp::vless_encryption_stream;
pub use weneed_xhttp::vless_xhttp_client;
pub use weneed_xhttp::xhttp_application_request;
pub use weneed_xhttp::xhttp_h1_application_router;
#[cfg(feature = "experimental-h1-async-client")]
pub use weneed_xhttp::xhttp_h1_ack_qualification;
#[cfg(feature = "experimental-h1-async-client")]
pub use weneed_xhttp::xhttp_h1_async_packet;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub use weneed_xhttp::xhttp_h1_async_reliable;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub use weneed_xhttp::xhttp_h1_async_timer;
pub use weneed_xhttp::xhttp_h1_client;
#[cfg(feature = "experimental-h1-async")]
pub use weneed_xhttp::xhttp_h1_close_observation;
pub use weneed_xhttp::xhttp_h1_codec;
pub use weneed_xhttp::xhttp_h1_packet_backpressure;
pub use weneed_xhttp::xhttp_h1_security;
pub use weneed_xhttp::xhttp_h1_server;
pub use weneed_xhttp::xhttp_h2_application_router;
pub use weneed_xhttp::xhttp_h2_connection;
pub use weneed_xhttp::xhttp_h2_legacy;
pub use weneed_xhttp::xhttp_h2_packet_backpressure;
pub use weneed_xhttp::xhttp_h2_parent;
pub use weneed_xhttp::xhttp_h2_request_envelope;
pub use weneed_xhttp::xhttp_h3_client;
pub use weneed_xhttp::xhttp_packet_application;
pub use weneed_xhttp::xhttp_packet_materialize;
#[cfg(feature = "transport-xhttp")]
pub use weneed_xhttp::xhttp_packet_pipeline;
pub use weneed_xhttp::xhttp_packet_request;
pub use weneed_xhttp::xhttp_packet_session;
pub use weneed_xhttp::xhttp_packet_up;
pub use weneed_xhttp::xhttp_packet_up_server;
pub use weneed_xhttp::xhttp_reliable_downlink;
pub use weneed_xhttp::xhttp_reliable_downlink_registry;
pub use weneed_xhttp::xhttp_reliable_downlink_server;
pub use weneed_xhttp::xhttp_request_cancellation;
pub use weneed_xhttp::xhttp_xmux;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::xhttp_ack_observation;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::xhttp_h2_ack_qualification;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::xhttp_h2_ack_qualification::{
    H2AckCoreIdentity, H2AckCoreSessionSource, H2AckExecutionMode, H2AckQualification,
    H2AckQualificationCause, H2AckQualificationEvent, H2AckQualificationEventKind,
    H2AckQualificationPeriod, H2AckQualificationSession, H2AckQualificationSessionSnapshot,
    H2AckQualificationSnapshot, H2AckQualificationWait, H2AckSyncQualificationScope,
    H2AckTimingEvent, H2AckWaitObservation,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
pub use weneed_xhttp::xhttp_h1_test_hooks;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::h2_packet_submission_test_probe;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::h2_recovery_probe40;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::core_h2_admission50;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::core_h2_complete63;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub use weneed_xhttp::native_security_gate78;
#[cfg(any(test, feature = "test-support"))]
pub mod h2_legacy_reset_test_proof {
    pub use weneed_xhttp::h2_legacy_reset_test_proof::*;
    pub use crate::tls_bridge::exact_application_proof;
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub mod core_h2_remote54 {
    pub use weneed_xhttp::core_h2_remote54::*;
    pub use crate::tls_bridge::exact_local_application_proof;
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub mod core_remote_remaining84 {
    pub use weneed_xhttp::core_remote_remaining84::*;
    pub use crate::tls_bridge::{capture_dispatch, exact_application};
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
#[path = "unit_tests/core_h2_reply_test_gate.rs"]
pub mod core_h2_reply_test_gate;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod vless_raw_vision_tests {
    fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![content_type, version[0], version[1]];
        wire.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    fn tls_handshake(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut out = vec![handshake_type, length[1], length[2], length[3]];
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn tls13_client_hello_record() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(1);
        body.push(0);
        let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        tls_record(22, [0x03, 0x01], &tls_handshake(1, &body))
    }

    pub(crate) fn tls13_server_hello_record() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        tls_record(22, [0x03, 0x03], &tls_handshake(2, &body))
    }

    pub(crate) fn tls13_app_record(payload: &[u8]) -> Vec<u8> {
        tls_record(23, [0x03, 0x03], payload)
    }
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub use weneed_xhttp::xhttp_native_packet;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub use weneed_xhttp::xhttp_native_response;

// =========================================================================
// Seam modules bridging `weneed-protocols` <-> `weneed-runtime`
// =========================================================================

#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub mod adaptive_udp_nat_pool;
pub mod dial_detour_hooks;
pub mod hooks;
pub mod inbound_listener;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod plain_tcp;
pub mod policy_types;
pub mod stats_hooks;
pub mod tcp_session;
pub mod tls_bridge;
#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub mod udp_hooks;

// Compatible facade aliases so extracted protocol files preserve `crate::...` paths cleanly.
pub mod api_runtime {
    pub use crate::tls_bridge::sni_or_local_ip_matches_cert;
}
pub mod rule_set_fetcher {
    pub use crate::tls_bridge::{
        RemoteTlsClientOptions, build_remote_ech_outer_verifier, build_remote_tls_client_config,
    };
}
pub mod core_host {
    pub use crate::policy_types::{
        AcceptStopSignal, CoreHostPolicy, CoreHostPolicyError, CoreVlessClientConfig,
        MAX_CORE_INBOUNDS,
    };
}
pub mod outbound_group {
    pub use crate::policy_types::GroupCancellation;
}
pub mod tcp_outbound {
    pub mod raw {
        #[cfg(target_os = "linux")]
        pub use crate::policy_types::LinuxNetnsHandle;
    }
}
pub mod unix_outbound {
    pub use crate::policy_types::UnixDialBuffers;
    #[cfg(all(unix, feature = "experimental-vless-raw-async"))]
    pub use crate::plain_tcp::connect_outbound_unix_stream;
}
pub mod tcp_inbound {
    pub use crate::inbound_listener::*;
}
pub mod tcp_dispatcher {
    pub use crate::policy_types::DirectSocketTarget;
    pub use crate::tcp_session::*;
    pub use weneed_xhttp::socks_types::TcpDispatchError;
}
pub mod dial_detour {
    pub use crate::dial_detour_hooks::*;
}
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_native {
    pub use crate::plain_tcp::*;
}
pub mod stats_runtime {
    pub use crate::stats_hooks::*;
    pub type StatsCollector = dyn crate::stats_hooks::ProtocolStatsSink;
}
#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub mod tun_udp_outbound {
    pub use crate::udp_hooks::*;
}
pub mod outbound_mux_pool {
    pub use crate::hooks::{
        NonSpinningMuxIo, OutboundMuxPoolHandle, XudpMigrationTableHandle,
    };
    #[cfg(feature = "experimental-vless-raw-async")]
    pub use crate::hooks::{
        InboundMuxDispatchContext, MuxRegistryGuard, NullMuxObserver, VisionMuxCarrierIo,
        serve_inbound_forward_mux_cool_io, serve_inbound_sing_mux_io,
    };
    pub type OutboundMuxPool = dyn crate::hooks::OutboundMuxPoolHandle;
    pub type XudpMigrationTable = dyn crate::hooks::XudpMigrationTableHandle;
}
pub mod ntp_sync {
    pub use weneed_platform_net::ntp_clock::*;
}
pub mod routing_resolution {
    pub use crate::server_resolution::RequestResolver;
}
pub mod xhttp_runtime_bridge {
    #[cfg(feature = "experimental-vless-raw-async")]
    pub use crate::tls_bridge::reality_server_run_report_from_async_observer;
}
pub mod raw_tls_config {
    pub use weneed_tls_certs::raw_tls_config::*;
    pub use crate::tls_bridge::{
        AcceptServerTlsOutcome, accept_server_tls_async, accept_server_tls_for_config_async,
    };
}
pub mod ktls_stream {
    pub use weneed_tls_certs::ktls_stream::*;
    pub use crate::tls_bridge::{
        probe_ktls_socket, try_activate_client_ktls, try_activate_reality_client_ktls,
        try_activate_server_ktls,
    };
}

// =========================================================================
// Extracted Protocol, Server, Inbound, and Upper-Transport Modules
// =========================================================================

pub mod connection_policy;
pub mod dns_inbound;
pub mod doh_inbound;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod quic_dns_inbound;
pub mod inbound_accounts;
pub mod server_network;
pub mod server_resolution;
pub mod sniffer;

// WireGuard
pub mod wireguard;

// AnyTLS
pub mod anytls_accounts;
#[cfg(feature = "transport-anytls")]
pub mod anytls_client;
#[cfg(feature = "transport-anytls")]
pub mod anytls_inbound;
#[cfg(feature = "transport-anytls")]
pub mod anytls_native;
#[cfg(feature = "transport-anytls")]
pub mod anytls_stream;
pub mod anytls_uot;

// Hysteria 2 & Realm
pub mod hysteria2;
pub mod hysteria_realm;

// TUIC v5
pub mod tuic;

// Shadowsocks
pub mod shadowsocks_accounts;
pub mod shadowsocks_crypto;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod shadowsocks_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod shadowsocks_outbound;
pub mod shadowsocks_replay;
pub mod shadowsocks_stream;
pub mod shadowsocks_udp;

// Trojan
pub mod trojan_accounts;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_inbound;
pub mod trojan_protocol;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_shadowsocks;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_udp;

// VMess
pub mod vmess_accounts;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_inbound_transports;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_raw_io;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_raw_native;

// VLESS & Raw / TLS / Reality Async Server Stack
#[cfg(feature = "experimental-vless-raw-async")]
pub mod encryption_server_async_buffer;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod plain_vless_server;
pub mod plain_vless_tcp;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_bridge;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_establish;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_observe;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_relay;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_tls_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_app;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_buffer;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_cpu;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_handshake;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_observe;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_vless_server;
pub mod reality_xhttp_h2_endpoint;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod tls_vless_server;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_encryption_server_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_encryption_server_async_vision;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_inbound_transports;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod vless_quic;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_body;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_codec;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_io;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_state;
pub mod vless_reverse;
#[cfg(any(
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
pub mod vless_server_udp;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
pub mod vless_stream_server;

// SOCKS / HTTP Proxy / Direct / SNI Router / Inbound Common
#[cfg(feature = "experimental-vless-raw-async")]
pub mod direct_inbound;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod http_proxy_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_detour;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_fallback;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_reality;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod native_socks_frontend;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod native_socks_relay;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod native_socks_results;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod native_socks_transport;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod sni_router;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod socks_async_auth;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub mod socks_async_session;
pub mod socks_frontend_io;
#[cfg(feature = "experimental-h2-async")]
pub mod socks_h2_async_session;
pub mod socks_handshake;
pub mod socks_listener;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod socks_raw_async_session;
pub mod socks_session;
#[cfg(feature = "experimental-h2-async")]
pub mod sync_socks_results;

// Upper Transports: WebSocket, gRPC, Legacy HTTP, HTTPUpgrade, mKCP, XHTTP application/server/outbounds
#[cfg(feature = "transport-grpc")]
pub mod grpc_client;
pub mod grpc_policy;
#[cfg(feature = "transport-grpc")]
pub mod grpc_response_drain;
#[cfg(feature = "transport-grpc")]
pub mod grpc_server;
#[cfg(feature = "transport-grpc")]
pub mod grpc_server_session;
#[cfg(feature = "transport-grpc")]
pub mod grpc_transport;
#[cfg(feature = "transport-grpc")]
pub mod grpc_vision_relay;
#[cfg(feature = "transport-httpupgrade")]
pub mod http_upgrade_server;
#[cfg(feature = "transport-legacy-http")]
pub mod legacy_http;
#[cfg(feature = "transport-legacy-http")]
pub mod legacy_http_server;
#[cfg(feature = "transport-mkcp")]
pub mod mkcp;
#[cfg(feature = "transport-ws")]
pub mod ws_core;
pub mod ws_resolution;
#[cfg(feature = "transport-ws")]
pub mod ws_server_session;
#[cfg(feature = "transport-ws")]
pub mod ws_transport;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h1_outbound;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h1_packet_outbound;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h2_outbound;
#[cfg(feature = "transport-xhttp-h3")]
pub mod xhttp_h3_outbound;
#[cfg(feature = "experimental-h3")]
#[path = "."]
pub mod xhttp_h3_server {
    pub use weneed_xhttp::xhttp_h3_server::*;
    #[cfg(feature = "transport-xhttp-h3")]
    #[path = "xhttp_h3_inbound.rs"]
    pub mod inbound;
}
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_server;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_stream_io;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_tcp_tasks;
pub mod xhttp_vless_application;

// =========================================================================
// Crate-root re-exports (mirroring `weneed-runtime` crate-root imports)
// =========================================================================

pub use config_driven_dns::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, ConfiguredNetworkOwnerFailure,
    ConfiguredNetworkReport, ConfiguredNetworkSpawnError, ConfiguredRealityTargetError,
    ConfiguredTcpDialer, PreparedDnsPlan,
};
pub use connection_policy::{
    AdmittedPolicySession, PolicyEnforcer, PolicyRejectReason, UdpRateDrop,
};
pub use deadline::{RealityClientDeadlinePolicy, RealityClientPhase, RealityClientPolicyError};
#[cfg(feature = "experimental-vless-raw-async")]
pub use encryption_server_async_buffer::EncryptionServerBufferSnapshot;
pub use error::{
    RealityClientBuildError, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityServerBuildError,
};
pub use event_bus::{EventBus, EventDelivery, EventRecord, EventSubscription};
pub use grpc_policy::{
    GrpcCorePolicy, GrpcFailureKind, GrpcRemoteReset, GrpcRequestEnd, GrpcResponseCompletion,
    GrpcResponsePolicy, GrpcSendSnapshot,
};
#[cfg(feature = "transport-grpc")]
pub use grpc_client::GrpcClientSnapshot;
#[cfg(feature = "transport-grpc")]
pub use grpc_server::GrpcServerRunReport;
#[cfg(feature = "transport-grpc")]
pub use grpc_transport::GrpcDeadlineHandle;
#[cfg(feature = "experimental-h1-async-client")]
pub use h1_client_diagnostics::{
    H1_DIAGNOSTIC_MAX_DETAIL_BYTES, H1_DIAGNOSTIC_MAX_EVENTS, H1BodyFailureDiagnostic,
    H1ClientDiagnosticEvent, H1ClientDiagnosticRecord, H1ClientDiagnosticReport,
    H1ClientDiagnostics, H1DiagnosticCancellation, H1SyncEstablishmentFailure, H1SyncRelayFailure,
    H1SyncRelayFlags, H1SyncRelayIoCounts, H1SyncRelayPosition, H1SyncRelayRecordKind,
    SocksFrontendFailure, SocksFrontendIoCounts, SocksFrontendPhase, SocksFrontendPosition,
    SocksFrontendRecordKind,
};
pub use h2_numeric::{H2LocalTimingReport, H2NumericReport};
pub use live_reload::ResourceReloadSnapshot;
pub use log_runtime::{AccessLogRecord, DnsQueryLogRecord, LogRuntime};
#[cfg(feature = "transport-mkcp")]
pub use mkcp::{MkcpClientSnapshot, MkcpDriverFailure};
pub use network_authority::{
    ConfirmedBindingLoss, NetworkAdmissionError, NetworkAuthority, NetworkAuthoritySnapshot,
    NetworkCandidate, NetworkInterfaceIdentity, NetworkPath, NetworkSource, NetworkSourceError,
    NetworkSourceSnapshot, NetworkUpdateOutcome, PathId, PathLease, ResolverScope,
};
pub use network_causal::{
    NETWORK_CAUSAL_EVENT_CAPACITY, NETWORK_CAUSAL_EXPORT_LIMIT, NetworkCancellationCause,
    NetworkCausalEvent, NetworkCausalEventKind, NetworkCausalExport, NetworkCausalSummary,
    NetworkOwnerKind, NetworkTransportOperation,
};
pub use network_monitor::{
    Completeness as NetworkCompleteness, FactScope as NetworkFactScope, NetworkChangeNotifier,
    NetworkChangeSource, NetworkFactReducer, NetworkMonitor, NetworkMonitorObserver,
    NetworkMonitorStatus, Observation as NetworkObservation, ScopeSnapshot as NetworkScopeSnapshot,
};
#[cfg(windows)]
pub use network_monitor::WindowsNetworkSource;
pub use ntp_sync::{NtpClock, NtpSnapshot};
#[cfg(feature = "experimental-vless-raw-async")]
pub use plain_vless_server::{
    PlainVlessServer, PlainVlessServerBuildError, PlainVlessServerPolicy,
    PlainVlessServerPolicyError, PlainVlessServerRunReport, PlainVlessServerServeError,
    RawServerExecution,
};
pub use plain_vless_tcp::{
    PlainVlessTcpService, PlainVlessTcpServiceBuildError, PlainVlessTcpServiceError,
    PlainVlessTcpServiceTermination, VlessTcpService,
};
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
pub use policy_types::{
    AcceptStopSignal, CoreHostPolicy, CoreHostPolicyError, CoreVlessClientConfig,
    GroupCancellation, UnixDialBuffers,
};
#[cfg(target_os = "linux")]
pub use policy_types::LinuxNetnsHandle;
#[cfg(feature = "experimental-vless-raw-async")]
pub use raw_server_async_observe::RawServerAsyncSnapshot;
pub use reality_client::{EstablishedRealityClient, RealityClientConnector, RealityClientStream};
pub use reality_server::RealityServer;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_buffer::RealityHandshakeBufferSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_cpu::RealityCpuSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_observe::RealityServerAsyncSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_vless_server::{RealityVlessServer, RealityVlessServerBuildError};
pub use reality_xhttp_h1::{RealityXhttpH1ConnectionError, RealityXhttpH1ConnectionService};
pub use reality_xhttp_h2::{RealityXhttpH2ConnectionError, RealityXhttpH2ConnectionService};
pub use reality_xhttp_h2_endpoint::{
    RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError, RealityXhttpH2EndpointHandle,
    RealityXhttpH2EndpointPolicy, RealityXhttpH2EndpointPolicyError, RealityXhttpH2EndpointReport,
    RealityXhttpH2EndpointShutdownError,
};
pub use server_resolution::{LegacyResolutionSnapshot, legacy_resolution_snapshot};
pub use server_service::{
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError,
};
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub use native_socks_results::CoreNativeSocksMemorySnapshot;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub use socks_async_auth::{SocksAsyncAuthReport, SocksAsyncAuthSnapshot};
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-h2-async",
    feature = "experimental-vless-raw-async"
))]
pub use socks_async_session::{
    AsyncSocksDirectionCounters, AsyncSocksSessionCounters, AsyncSocksSessionError,
};
#[cfg(feature = "experimental-h1-async-socks")]
pub use socks_async_session::{
    AsyncSocksSessionReport, AsyncSocksSessionTermination, AsyncSocksSessionTimings,
};
#[cfg(all(
    feature = "experimental-vless-raw-async",
    not(feature = "experimental-h1-async-socks")
))]
pub use socks_async_session::AsyncSocksSessionTimings;
pub use socks_frontend_io::{
    SocksFrontendRestoreFailure, SocksFrontendSocketFailure, SocksFrontendSocketOperation,
};
#[cfg(feature = "experimental-h2-async")]
pub use socks_h2_async_session::{
    AsyncH2SocksSessionReport, AsyncH2SocksSessionTermination, AsyncH2SocksSessionTimings,
    AsyncH2SocksUploadEnd,
};
pub use socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshake, SocksHandshakeError,
    SocksHandshakeIoError, SocksHandshakePolicy, SocksHandshakePolicyError,
    SocksHandshakePrimaryFailure, SocksHandshakeRejection, SocksHandshakeResponse,
    SocksHandshakeResponsePhase, SocksHandshakeStep, SocksHandshakeTimeoutOperation,
    perform_socks_handshake,
};
pub use socks_listener::{
    BoundSocksListener, PreparedSocksListener, SocksListenerBindError, SocksListenerBuildError,
    SocksListenerFailureCategory, SocksListenerPolicy, SocksListenerPolicyError,
    SocksListenerReport, SocksListenerRunReport, SocksListenerService, SocksListenerStartError,
    SocksListenerTermination, prepare_socks_listener,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawAcknowledgement,
    RawSessionFailure,
};
pub use socks_session::{
    SocksRelayDirection, SocksRelayIoFact, SocksRelayIoStage, SocksRelayOperation,
    SocksReplyPrimaryFailure, SocksSessionDispatcher, SocksSessionError, SocksSessionPolicy,
    SocksSessionPolicyError, SocksSessionTermination, serve_socks_session,
};
#[cfg(feature = "experimental-h2-async")]
pub use sync_socks_results::{
    SyncSocksSessionObservationSnapshot, SyncSocksSessionRecord, SyncSocksSessionTimings,
};
pub use stats_hooks::{
    ActiveConnectionCounters, ActiveConnectionGuard, ActiveConnectionSnapshot,
    MAX_CONNECTION_NOTES_BYTES, NewConnectionMetadata, ScopeCounterSnapshot,
    StatsConnectionsDisabledError, StatsRuntimeSnapshot, StatsUserKey, StatsUserRef,
    UserCounterSnapshot, format_vless_account_id,
};
pub use tcp_dispatcher::{
    EstablishedTcpAbortHandle, EstablishedTcpReadHalf, EstablishedTcpSession,
    EstablishedTcpWriteHalf, TcpDispatchError, TcpDispatchOutcome,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use tls_vless_server::{
    TlsVlessServer, TlsVlessServerBuildError, TlsVlessServerPolicy, TlsVlessServerPolicyError,
    TlsVlessServerRunReport, TlsVlessServerServeError,
};
pub use vision_direct::VisionDirectIo;
pub use vision_relay::{VisionRelayError, relay_vision_tcp, relay_vision_tcp_with_padding};
pub use vision_stream::{
    SystemPaddingEntropy, SystemPaddingEntropyError, VisionClientReadHalf, VisionClientWriteHalf,
    VisionStream, vision_client_halves,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless::DecryptedVlessRequest;
pub use anytls_accounts::{
    AnyTlsAuthOutcome, AnyTlsAuthenticatedUser, AnyTlsInboundRuntime, AnyTlsPatchError,
    AnyTlsUserView,
};
pub use hysteria2::{
    Hysteria2AuthOutcome, Hysteria2AuthenticatedUser, Hysteria2InboundRuntime, Hysteria2PatchError,
    Hysteria2UserView,
};
pub use hysteria_realm::{
    HysteriaRealmAuthOutcome, HysteriaRealmAuthenticatedUser, HysteriaRealmInboundRuntime,
    HysteriaRealmPatchError, HysteriaRealmUserView,
};
pub use trojan_accounts::{
    TrojanAuthOutcome, TrojanAuthenticatedUser, TrojanInboundRuntime, TrojanPatchError,
    TrojanUserView,
};
pub use tuic::{
    TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime, TuicPatchError, TuicUserView,
};
pub use vmess_accounts::{
    VmessAuthOutcome, VmessAuthenticatedUser, VmessInboundRuntime, VmessPatchError, VmessUserView,
};
pub use shadowsocks_accounts::{
    ShadowsocksInboundRuntime, ShadowsocksPatchError, ShadowsocksUserView,
};
pub use vless::{
    AcceptedPlainVlessInbound, AcceptedVlessInbound, EstablishedPlainVlessInbound,
    EstablishedPlainVlessOutbound, EstablishedVlessInbound, PendingPlainVlessOutbound,
    PlainVlessInboundRuntime, PlainVlessOutboundRuntime, VlessBodyMode, VlessEncryptionError,
    VlessInboundRuntime, VlessOutboundRuntime, VlessPatchError, VlessRuntimeBuildError,
    VlessRuntimeError, VlessTransport, VlessUserView,
};
pub use vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub use vless_quic::QuicTransportSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_native::VlessRawPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_state::{
    VlessRawBodyMode, VlessRawEncryptionHandshake, VlessRawFailure, VlessRawFailureKind,
    VlessRawIoSnapshot, VlessRawPhase, VlessRawSecurity,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use vmess_raw_native::VmessRawPrepareError;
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
#[cfg(feature = "experimental-h3")]
pub use vless_xhttp_client::{
    VlessXhttpH3ClientEndpoint, VlessXhttpH3ClientEndpointPlan, VlessXhttpH3ClientEndpointPolicy,
    VlessXhttpH3ClientEndpointReport,
};
pub use weneed_reality_server_flight::CancellationToken;
pub use weneed_reality_server_runtime::{
    AcceptedConnection, AuthenticatedRelayHandoff, AuthenticatedRelayTermination,
    AuthenticatedSession, CancellationAwareAuthenticatedSession, PendingRealityConnection,
    RealityListenerError, RealityServerAlpnProfile,
};
pub use weneed_tls_certs::{RawTlsConfigError, ktls_fallback_warning_count};
pub use weneed_transport_core::diag_observe as h2_diag_observe;
#[cfg(feature = "experimental-vision-observation")]
pub use weneed_vision_core::{
    VISION_OBSERVATION_RECORD_LIMIT, VisionObservation, VisionObservationDirection,
    VisionObservationEvent, VisionObservationRecord, VisionObservationSession,
    VisionObservationSnapshot,
};
#[cfg(feature = "transport-ws")]
pub use ws_transport::{
    TlsClosureSnapshot, TlsFailureObservation, TlsFailureOperation, TlsFailureSource,
    WsClosureFailure, WsClosureSnapshot, WsFailureOperation, WsLocalCloseObservation,
    WsPeerCloseObservation, WsProtocolCloseBoundary, WsRetirementError, WsRetirementErrorSource,
    WsRetirementOutcome,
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
pub use xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerEndpoint, H1ServerEndpointBuildError,
    H1ServerEndpointReport, H1ServerEndpointShutdownError, H1ServerHandler, H1ServerLifecycle,
    H1ServerPolicy, H1ServerPolicyError, H1ServerRequest, H1ServerResponse, H1ServerSnapshot,
    H1ServerTimeouts, H1ServerTimeoutsError, serve_h1_connection,
};
#[cfg(feature = "experimental-h1-async-client")]
pub use xhttp_h1_server::{
    H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS, H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES,
    H1ServerConnectionDiagnostic, H1ServerConnectionDiagnosticPhase,
    H1ServerConnectionDiagnosticReport, H1ServerConnectionDiagnostics,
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
pub use xhttp_h2_parent::{
    H2ControlDirectionReport, H2ControlFrameFact, H2ControlFrameReport,
    H2ControlObservationBoundary, H2ControlObservationBoundaryKind, RealityH2PacketParentExchange,
    RealityH2PacketParentLease, RealityH2PacketParentPool, ResponseCompleteFact,
    ResponseCompletionReport,
};
#[cfg(feature = "experimental-h2-async")]
pub use xhttp_h2_parent::asynchronous::NativeH2RegistryReport;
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
#[cfg(feature = "transport-xhttp-h3")]
pub use xhttp_h3_server::inbound::XhttpH3RequestCounts;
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
pub use xhttp_packet_up::{
    PacketDriveError, PacketHttpAck, PacketHttpAttemptDriver, PacketHttpAttemptOutcome,
    PacketRetryWait, PacketRetryWaitError, drive_packet_up,
};
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_packet_up::{PacketAttemptMetrics, take_packet_attempt_metrics};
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
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_vless_application::{
    H1AsyncApplicationDriver, H1AsyncApplicationError, H1AsyncApplicationPolicy,
    H1AsyncApplicationSnapshot,
};
#[cfg(feature = "experimental-h1-async-socks")]
pub use xhttp_vless_application::remote_fixture::{
    H1RemoteFixtureDirection, H1RemoteFixtureEvent, H1RemoteFixtureObservation,
    H1RemoteFixtureOperation, H1RemoteFixtureSnapshot, H1RemoteFixtureStop,
    H1RemoteFixtureTerminal, H1RemoteFixtureValue,
};
pub use xhttp_vless_application::{
    XhttpVlessApplicationError, XhttpVlessApplicationTermination, XhttpVlessDirection,
    XhttpVlessDirectionError,
};
pub use xhttp_xmux::{
    H2XmuxClientStatus, H2XmuxError, H2XmuxManager, H2XmuxManagerStatus, H2XmuxNumericReport,
    H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession, H2XmuxPolicy,
    SystemXmuxClock, XmuxClock, XmuxRandom,
};

// =========================================================================
// Test-Support Shared Helpers (NEVER enabled in production builds)
// =========================================================================

#[cfg(any(test, feature = "test-support"))]
#[path = "unit_tests/network_notification_test_source.rs"]
pub mod network_notification_test_source;

#[cfg(all(test, windows))]
#[path = "unit_tests/socks_windows_frontend_test_support.rs"]
mod socks_windows_frontend_test_support;

// =========================================================================
// Extracted Standalone Protocol Unit Tests
// =========================================================================

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/trojan_external_interop_tests.rs"]
mod trojan_external_interop_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vless_raw_tls_fragment_tests.rs"]
mod vless_raw_tls_fragment_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_encryption_tests.rs"]
mod raw_server_async_encryption_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_tests.rs"]
mod raw_server_async_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_tls_tests.rs"]
mod raw_server_async_tls_tests;

#[cfg(all(test, feature = "experimental-h3"))]
#[path = "unit_tests/xhttp_h3_binding_fault_tests.rs"]
mod xhttp_h3_binding_fault_tests;

#[cfg(all(test, feature = "experimental-h3"))]
#[path = "unit_tests/xhttp_h3_fault_tests.rs"]
mod xhttp_h3_fault_tests;

#[cfg(all(test, feature = "experimental-h3"))]
#[path = "unit_tests/xhttp_h3_reliable_tests.rs"]
mod xhttp_h3_reliable_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/d32a_tls_ech_ktls_tests.rs"]
mod d32a_tls_ech_ktls_tests;

#[cfg(test)]
mod seam_tests;
