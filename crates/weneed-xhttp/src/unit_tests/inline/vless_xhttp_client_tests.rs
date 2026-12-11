// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[path = "../../vless_xhttp_client/tests/stream_up_post.rs"]
mod stream_up_post;
use std::io::Cursor;
use std::sync::Arc;

use bytes::Bytes;
use weneed_config_adapter::{
    CoreConfigPlan, OutboundHandlerPlan, OutboundProtocolPlan, parse_native_config_json,
};
use weneed_routing_core::DomainName;
use weneed_vision_core::{
    PaddingEntropy, PaddingParameters, RawBypassCapability, TlsClassifierLimits,
    VisionReadEffect, VisionReader, VisionWriteProgress, VisionWriteStart, VisionWriter,
    VisionWriterLimits, vision_tls_classifiers,
};
use weneed_vless_wire::decode_request;

use super::*;
use crate::{AllowAllSocketPolicy, PlatformNetworkCoverage};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct TestH2Driver(tokio::task::JoinHandle<()>);

impl TestH2Driver {
    async fn join(self) -> Result<(), tokio::task::JoinError> {
        self.0.await
    }
}

struct LifecyclePacketReader {
    finished: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

impl Read for LifecyclePacketReader {
    fn read(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl PacketVlessReader for LifecyclePacketReader {
    fn finish_establishment(&self) {
        self.finished.store(true, Ordering::Release);
    }

    fn close(&mut self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

struct LifecyclePacketSession {
    closed: Arc<AtomicBool>,
}

impl PacketVlessSession for LifecyclePacketSession {
    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    fn write_payload(
        &self,
        input: &[u8],
        _request_cancellation: H2RequestCancellation,
        _outer_deadline: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit> {
        Ok(PacketPayloadCommit {
            accepted: input.len(),
        })
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

fn endpoint_policy() -> VlessXhttpClientEndpointPolicy {
    VlessXhttpClientEndpointPolicy::new(
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(3),
            Duration::from_secs(5),
            Duration::from_millis(20),
        )
        .unwrap(),
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_secs(2),
    )
    .unwrap()
}

fn h1_endpoint_policy() -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::default(),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap()
}

struct NativeOutboundPlan(CoreConfigPlan);

impl std::ops::Deref for NativeOutboundPlan {
    type Target = OutboundHandlerPlan;

    fn deref(&self) -> &Self::Target {
        &self.0.outbounds()[0]
    }
}

fn parse_native_outbound(outbound: &serde_json::Value) -> NativeOutboundPlan {
    let tag = outbound["tag"].as_str().unwrap().to_owned();
    NativeOutboundPlan(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 24440},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [outbound],
                "route": {"final": tag}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

fn parse_native_xhttp_outbound(settings: &serde_json::Value) -> XhttpPlan {
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24441},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "xhttp-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 8080},
                "settings": {"uuid": ID},
                "transport": {"type": "xhttp", "settings": settings},
                "security": {"type": "none"}
            }],
            "route": {"final": "xhttp-out"}
        })
        .to_string(),
    )
    .unwrap();
    core.outbounds()[0]
        .stream()
        .unwrap()
        .xhttp()
        .unwrap()
        .clone()
}

fn h1_outbound(mode: &str, headers: Option<serde_json::Value>) -> NativeOutboundPlan {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h1",
        "mode": mode,
        "host": "front.example",
        "path": "/api"
    });
    if let Some(headers) = headers {
        xhttp["headers"] = headers;
    }
    parse_native_outbound(&serde_json::json!({
        "tag": "h1-proxy",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 8080},
        "settings": {"uuid": ID},
        "transport": {"type": "xhttp", "settings": xhttp},
        "security": {"type": "none"}
    }))
}

fn h1_tls_outbound(host: &str, alpn: Option<&[&str]>) -> NativeOutboundPlan {
    let mut tls = serde_json::json!({"serverName": "tls.example"});
    let mut xhttp = serde_json::json!({
        "mode": "packet-up",
        "path": "/api",
        "headers": {"User-Agent": "curl"}
    });
    if let Some(alpn) = alpn {
        tls["alpn"] = serde_json::json!(alpn);
        if alpn == ["h2"] {
            xhttp["httpVersion"] = serde_json::json!("h2");
        } else {
            xhttp["httpVersion"] = serde_json::json!("h1");
        }
    } else {
        tls["alpn"] = serde_json::json!(["http/1.1"]);
        xhttp["httpVersion"] = serde_json::json!("h1");
    }
    if !host.is_empty() {
        xhttp["host"] = serde_json::json!(host);
    }
    parse_native_outbound(&serde_json::json!({
        "tag": "h1-tls-proxy",
        "protocol": "vless",
        "server": {"address": "edge.example", "port": 8443},
        "settings": {"uuid": ID},
        "security": {"type": "tls", "settings": tls},
        "transport": {"type": "xhttp", "settings": xhttp}
    }))
}

fn h1_reality_outbound(host: &str) -> NativeOutboundPlan {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h2",
        "mode": "packet-up",
        "path": "/api",
        "headers": {"User-Agent": "curl"}
    });
    if !host.is_empty() {
        xhttp["host"] = serde_json::json!(host);
    }
    parse_native_outbound(&serde_json::json!({
        "tag": "h1-reality-proxy",
        "protocol": "vless",
        "server": {"address": "edge.example", "port": 8443},
        "settings": {"uuid": ID},
        "security": {
            "type": "reality",
            "settings": {
                "fingerprint": "chrome",
                "serverName": "reality.example",
                "publicKey": ZERO_KEY,
                "shortId": "1020304050607080"
            }
        },
        "transport": {"type": "xhttp", "settings": xhttp}
    }))
}

fn h1_platform(covered: bool) -> PlatformNetwork {
    let coverage = if covered {
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
    } else {
        PlatformNetworkCoverage::none()
    };
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn packet_endpoint_plan() -> VlessXhttpClientEndpointPlan {
    VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("packet-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap()
}

fn platform(covered: bool) -> PlatformNetwork {
    let coverage = if covered {
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp)
    } else {
        PlatformNetworkCoverage::none()
    };
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn outbound(
    mode: &str,
    host: &str,
    bind_address4: &str,
    _unused: &str,
) -> NativeOutboundPlan {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h2",
        "mode": mode,
        "path": "/api",
        "headers": {"User-Agent": "chrome", "X-Keep": "configured"}
    });
    if !host.is_empty() {
        xhttp["host"] = serde_json::json!(host);
    }
    let mut obj = serde_json::json!({
        "tag": "proxy",
        "protocol": "vless",
        "server": {"address": "edge.example", "port": 8443},
        "settings": {"uuid": ID},
        "security": {
            "type": "reality",
            "settings": {
                "fingerprint": "chrome",
                "serverName": "reality.example",
                "publicKey": ZERO_KEY,
                "shortId": "1020304050607080"
            }
        },
        "transport": {"type": "xhttp", "settings": xhttp}
    });
    if !bind_address4.is_empty() {
        obj["dial"] = serde_json::json!({"bindAddress4": bind_address4});
    }
    parse_native_outbound(&obj)
}

fn vision_vless_runtime() -> VlessOutboundRuntime {
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24442},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-vision",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 8443},
                "settings": {"uuid": ID, "flow": "vision"},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "edge.example"}
                }
            }],
            "route": {"final": "vless-vision"}
        })
        .to_string(),
    )
    .unwrap();
    let OutboundProtocolPlan::Vless(vless) = core.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    VlessOutboundRuntime::from_plan(vless).unwrap()
}

#[derive(Default)]
struct ZeroVisionEntropy;

impl PaddingEntropy for ZeroVisionEntropy {
    type Error = io::Error;

    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
        assert_ne!(upper_exclusive, 0);
        Ok(0)
    }
}

fn encode_vision_downlink(user_id: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    let mut writer = VisionWriter::downlink(
        user_id,
        server,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let mut entropy = ZeroVisionEntropy;
    let start = writer.start_batch(&[payload], &mut entropy).unwrap();
    let mut frame = match start {
        VisionWriteStart::Frame(frame) => frame,
        VisionWriteStart::Transparent => panic!("first Vision downlink must be framed"),
    };
    let mut encoded = Vec::new();
    loop {
        encoded.extend_from_slice(frame.bytes());
        match writer
            .complete_frame::<io::Error>(frame.operation())
            .unwrap()
        {
            VisionWriteProgress::NextFrame(next) => frame = next,
            VisionWriteProgress::BatchComplete(_) => return encoded,
        }
    }
}

fn decode_vision_uplink(user_id: [u8; 16], encoded: &[u8]) -> Vec<u8> {
    let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
    let mut reader = VisionReader::uplink(user_id, client, RawBypassCapability::BufferedCopy);
    let decoded = reader.push(encoded).unwrap();
    let mut content = decoded.content;
    if let Some(VisionReadEffect::SwitchToRawAfterDelivery { delivery, .. }) = decoded.effect {
        reader.confirm_direct_delivery(delivery).unwrap();
    }
    let finished = reader.finish().unwrap();
    content.extend_from_slice(&finished.content);
    content
}

#[test]
fn pure_plan_closes_shape_authority_source_headers_and_reality_coverage() {
    let outbound = outbound("auto", "front.example", "127.0.0.2", "");
    let platform = platform(true);
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound,
        platform.clone(),
        endpoint_policy(),
    )
    .unwrap();

    assert_eq!(plan.tag(), "proxy");
    assert_eq!(plan.server_port(), 8443);
    assert_eq!(
        plan.native_sources.ipv4,
        Some(std::net::Ipv4Addr::new(127, 0, 0, 2))
    );
    assert_eq!(plan.authority(), "front.example");
    assert_eq!(plan.mode(), VlessXhttpClientMode::StreamOne);
    assert!(
        matches!(plan.server_address(), AddressPlan::Domain(domain) if domain == "edge.example")
    );
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().policy_calls(), 0);

    let xhttp = outbound.stream().unwrap().xhttp().unwrap();
    let headers = resolve_fetch_headers(xhttp).unwrap();
    let user_agent = headers
        .fields()
        .iter()
        .find(|field| field.name().eq_ignore_ascii_case("user-agent"))
        .unwrap();
    assert_eq!(user_agent.value(), b"chrome");
    assert!(headers.fields().iter().any(|field| {
        field.name().eq_ignore_ascii_case("x-keep") && field.value() == b"configured"
    }));
    let default_ua_xhttp = parse_native_xhttp_outbound(&serde_json::json!({
        "httpVersion": "h2",
        "mode": "auto",
        "path": "/api",
        "headers": {"X-Keep": "configured"}
    }));
    let default_headers = resolve_fetch_headers(&default_ua_xhttp).unwrap();
    let default_ua = default_headers
        .fields()
        .iter()
        .find(|field| field.name().eq_ignore_ascii_case("user-agent"))
        .unwrap();
    assert_eq!(default_ua.value(), DEFAULT_NATIVE_XHTTP_USER_AGENT.as_bytes());
}

#[test]
fn packet_transport_failure_cancels_before_closing_pre_establishment_owners() {
    let reader_finished = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::new(AtomicBool::new(false));
    let session_closed = Arc::new(AtomicBool::new(false));
    let cancellation = CancellationToken::new();
    let transport = PacketVlessTransport {
        reader: Some(Box::new(LifecyclePacketReader {
            finished: Arc::clone(&reader_finished),
            closed: Arc::clone(&reader_closed),
        })),
        session: Arc::new(LifecyclePacketSession {
            closed: Arc::clone(&session_closed),
        }),
        cancellation: cancellation.clone(),
        request_cancellation: CancellationToken::new(),
        max_payload_bytes: 1,
        establishment_deadline: Instant::now() + Duration::from_secs(1),
        transferred: false,
    };

    drop(transport);

    assert!(cancellation.is_cancelled());
    assert!(session_closed.load(Ordering::Acquire));
    assert!(reader_closed.load(Ordering::Acquire));
    assert!(!reader_finished.load(Ordering::Acquire));
}

#[test]
fn packet_transport_transfer_preserves_live_established_owners() {
    let reader_finished = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::new(AtomicBool::new(false));
    let session_closed = Arc::new(AtomicBool::new(false));
    let cancellation = CancellationToken::new();
    let transport = PacketVlessTransport {
        reader: Some(Box::new(LifecyclePacketReader {
            finished: Arc::clone(&reader_finished),
            closed: Arc::clone(&reader_closed),
        })),
        session: Arc::new(LifecyclePacketSession {
            closed: Arc::clone(&session_closed),
        }),
        cancellation: cancellation.clone(),
        request_cancellation: CancellationToken::new(),
        max_payload_bytes: 1,
        establishment_deadline: Instant::now() + Duration::from_secs(1),
        transferred: false,
    };

    let parts = transport.into_parts().unwrap();

    assert!(!reader_finished.load(Ordering::Acquire));
    parts.reader.finish_establishment();
    assert!(reader_finished.load(Ordering::Acquire));
    assert!(!cancellation.is_cancelled());
    assert!(!session_closed.load(Ordering::Acquire));
    assert!(!reader_closed.load(Ordering::Acquire));
    drop(parts);
}

#[test]
fn packet_up_close_write_closes_the_exact_logical_session() {
    let reader_finished = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::new(AtomicBool::new(false));
    let session_closed = Arc::new(AtomicBool::new(false));
    let cancellation = CancellationToken::new();
    let reader = Arc::new(PacketVlessReaderOwner::new(Box::new(
        LifecyclePacketReader {
            finished: Arc::clone(&reader_finished),
            closed: Arc::clone(&reader_closed),
        },
    )));
    let session: Arc<dyn PacketVlessSession> = Arc::new(LifecyclePacketSession {
        closed: Arc::clone(&session_closed),
    });
    let registry = Arc::new(VlessXhttpSessionRegistry::default());
    let lease = registry
        .register(Arc::new(VlessXhttpSessionControl {
            kind: VlessXhttpSessionControlKind::Packet {
                session: Arc::clone(&session),
                reader: Arc::clone(&reader),
                cancellation: cancellation.clone(),
            },
            aborted: AtomicBool::new(false),
        }))
        .unwrap();
    let mut writer = VlessXhttpTransportWriteHalf::Packet(PacketVlessXhttpClientWriteHalf {
        session,
        cancellation: cancellation.clone(),
        request_cancellation: CancellationToken::new(),
        max_payload_bytes: 1,
        lease,
        closed: false,
        evidence: Arc::new(PayloadWireEvidence::default()),
        response_phase: Arc::new(VlessResponsePhase {
            deadline: Instant::now() + Duration::from_secs(1),
            validated: AtomicBool::new(true),
        }),
    });

    writer.close_write().unwrap();

    assert!(cancellation.is_cancelled());
    assert!(session_closed.load(Ordering::Acquire));
    assert!(reader_closed.load(Ordering::Acquire));
    assert!(!reader_finished.load(Ordering::Acquire));
    assert_eq!(
        writer.write(b"late").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    writer.close_write().unwrap();
    drop(writer);
    assert!(registry.collect_live().is_empty());
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn sync_h1_diagnostic_preserves_admission_failure_with_held_physical_owner() {
    for _ in 0..3 {
        let sink = crate::H1ClientDiagnostics::new(8).unwrap();
        let platform = h1_platform(true).with_h1_diagnostics(Arc::clone(&sink));
        let outbound = h1_xmux_outbound(Some(serde_json::json!({
            "maxEntries": 1,
            "scaleUpStreams": 1,
            "maxReuseTimes": 1
        })));
        let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
            &outbound,
            platform.clone(),
            Duration::from_secs(2),
            Duration::from_millis(20),
        )
        .unwrap()
        .spawn("127.0.0.1:8080".parse().unwrap())
        .unwrap();
        let mut random = SystemPacketRequestRandom::new();
        let held = endpoint
            .manager
            .admit(Arc::clone(&endpoint.upload), &mut random)
            .unwrap();
        let first_parent = held.diagnostic_admission_parent_id();
        let destination =
            RoutingDestination::new(Network::Tcp, Host::Ip("127.0.0.1".parse().unwrap()), 80);
        let cancellation = CancellationToken::new();
        for logical_closed in [false, true] {
            if logical_closed {
                held.close();
            }
            assert!(matches!(
                endpoint.begin(
                    &destination,
                    Instant::now() + Duration::from_secs(2),
                    &cancellation,
                ),
                Err(VlessXhttpClientSessionError::Internal)
            ));
        }
        let report = sink.take_report();
        assert_eq!(report.observed, 2);
        assert_eq!(report.dropped, 0);
        let mut previous_id = None;
        for record in report.records {
            let crate::H1ClientDiagnosticEvent::SyncEstablishmentFailure(failure) =
                record.event
            else {
                panic!("expected the actual synchronous admission failure");
            };
            assert_eq!(failure.stage, "xmux_admit");
            assert_eq!(failure.raw_source_type, "H2XmuxError");
            assert_eq!(failure.cause_debug, "ClientUnavailable");
            assert_eq!(failure.returned, VlessXhttpClientSessionError::Internal);
            assert!(!failure.deadline_expired);
            assert!(!failure.cancellation.endpoint_cancelled);
            assert!(!failure.cancellation.caller_cancelled);
            assert!(!failure.cause_truncated);
            assert_eq!(failure.context.core_session, None);
            assert_eq!(failure.context.native_session, None);
            assert_eq!(failure.context.protocol_session(), None);
            assert_eq!(failure.admission_parent_id, None);
            assert_ne!(Some(failure.observation_id), previous_id);
            previous_id = Some(failure.observation_id);
        }
        drop(held);
        let next = endpoint
            .manager
            .admit(Arc::clone(&endpoint.upload), &mut random)
            .unwrap();
        assert_ne!(next.diagnostic_admission_parent_id(), first_parent);
        next.close();
        drop(next);
        let terminal = endpoint.shutdown();
        assert_eq!(terminal.live_connections(), 0);
        assert_eq!(terminal.live_requests(), 0);
        assert_eq!(terminal.pool_shutdown_overruns(), 0);
        assert_eq!(platform.report().connects_started(), 0);
    }
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn sync_h1_diagnostic_preserves_initial_cancellation_and_deadline() {
    for _ in 0..3 {
        let sink = crate::H1ClientDiagnostics::new(8).unwrap();
        let platform = h1_platform(true).with_h1_diagnostics(Arc::clone(&sink));
        let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
            &h1_xmux_outbound(None),
            platform.clone(),
            Duration::from_secs(2),
            Duration::from_millis(20),
        )
        .unwrap()
        .spawn("127.0.0.1:8080".parse().unwrap())
        .unwrap();
        let destination =
            RoutingDestination::new(Network::Tcp, Host::Ip("127.0.0.1".parse().unwrap()), 80);
        for cancelled in [true, false] {
            let cancellation = CancellationToken::new();
            let deadline = if cancelled {
                cancellation.cancel();
                Instant::now() + Duration::from_secs(2)
            } else {
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .unwrap()
            };
            let expected = if cancelled {
                VlessXhttpClientSessionError::Cancelled
            } else {
                VlessXhttpClientSessionError::DeadlineExceeded
            };
            assert!(
                matches!(endpoint.begin(&destination, deadline, &cancellation), Err(error) if error == expected)
            );
            let report = sink.take_report();
            assert_eq!(report.records.len(), 1);
            let crate::H1ClientDiagnosticEvent::SyncEstablishmentFailure(failure) =
                &report.records[0].event
            else {
                panic!("expected the actual synchronous initial-context failure");
            };
            assert_eq!(failure.stage, "initial_context");
            assert_eq!(failure.returned, expected);
            assert_eq!(failure.cancellation.caller_cancelled, cancelled);
            assert_eq!(failure.deadline_expired, !cancelled);
            assert!(!failure.cancellation.endpoint_cancelled);
            assert_eq!(failure.admission_parent_id, None);
            assert_eq!(failure.context.protocol_session(), None);
        }
        let terminal = endpoint.shutdown();
        assert_eq!(terminal.parent_pools_observed(), 0);
        assert_eq!(terminal.live_connections(), 0);
        assert_eq!(terminal.live_requests(), 0);
        assert_eq!(platform.report().connects_started(), 0);
    }
}

#[test]
fn h1_parent_registry_observes_without_retaining_retired_pool() {
    let registry = VlessH1ParentPoolRegistry::new();
    let pool = H1PacketParentPool::new(
        VlessH1PacketConnector::Plain(PlatformH1PacketConnector::new(
            "127.0.0.1:9".parse().unwrap(),
            None,
            h1_platform(true),
            Duration::from_millis(1),
        )),
        CancellationToken::new(),
        H1PacketPoolPolicy::default(),
    );
    let observer = pool.downgrade();
    registry.register(&pool);

    drop(pool);

    assert!(observer.upgrade().is_none());
    let (materialized_count, pools) = registry.close();
    assert_eq!(materialized_count, 1);
    assert_eq!(pools.len(), 1);
    assert!(pools[0].upgrade().is_none());
}

#[test]
fn h1_plan_supports_bounded_security_and_requires_an_explicit_non_browser_profile() {
    assert!(matches!(
        VlessXhttpH1ClientEndpointPolicy::new(
            H1PacketPoolPolicy::default(),
            Duration::ZERO,
            Duration::from_millis(1),
        ),
        Err(VlessXhttpClientEndpointBuildError::ZeroDuration {
            field: "h1_header_timeout"
        })
    ));
    assert!(matches!(
        VlessXhttpH1ClientEndpointPolicy::new(
            H1PacketPoolPolicy::default(),
            Duration::from_millis(1),
            Duration::MAX,
        ),
        Err(VlessXhttpClientEndpointBuildError::DurationOverflow {
            field: "h1_connect_poll_interval"
        })
    ));
    let platform = h1_platform(true);
    let plan = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &h1_outbound("packet-up", Some(serde_json::json!({"User-Agent": "curl"}))),
        platform.clone(),
        h1_endpoint_policy(),
    )
    .unwrap();
    assert_eq!(plan.tag(), "h1-proxy");
    assert_eq!(plan.authority(), "front.example");
    assert_eq!(plan.server_port(), 8080);
    assert_eq!(plan.source(), None);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().policy_calls(), 0);
    assert!(matches!(
        plan.clone().spawn("127.0.0.1:8081".parse().unwrap()),
        Err(VlessXhttpClientEndpointBuildError::PhysicalPortMismatch)
    ));
    let idle_endpoint = plan.spawn("127.0.0.1:8080".parse().unwrap()).unwrap();
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().policy_calls(), 0);
    let idle_report = idle_endpoint.shutdown();
    assert_eq!(idle_report.parent_pools_observed(), 0);
    assert_eq!(idle_report.live_connections(), 0);

    // Native XHTTP H1 treats User-Agent headers literally (defaulting to
    // DEFAULT_NATIVE_XHTTP_USER_AGENT when omitted) without legacy browser-profile
    // alias rejection, while still rejecting unsupported H1 modes.
    for outbound in [
        h1_outbound("packet-up", None),
        h1_outbound("packet-up", Some(serde_json::json!({"User-Agent": "chrome"}))),
    ] {
        assert!(
            VlessXhttpH1ClientEndpointPlan::from_outbound(
                &outbound,
                h1_platform(true),
                h1_endpoint_policy(),
            )
            .is_ok()
        );
    }
    assert!(matches!(
        VlessXhttpH1ClientEndpointPlan::from_outbound(
            &h1_outbound("stream-up", Some(serde_json::json!({"User-Agent": "curl"}))),
            h1_platform(true),
            h1_endpoint_policy(),
        ),
        Err(VlessXhttpClientEndpointBuildError::UnsupportedFeature { feature })
            if feature == "streamSettings.xhttpSettings.mode for H1"
    ));
    assert!(matches!(
        VlessXhttpH1ClientEndpointPlan::from_outbound(
            &h1_outbound("packet-up", Some(serde_json::json!({"User-Agent": "curl"}))),
            h1_platform(false),
            h1_endpoint_policy(),
        ),
        Err(VlessXhttpClientEndpointBuildError::PlatformCoverage(
            PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::FreedomTcp
            }
        ))
    ));
}

fn h1_xmux_outbound(xmux: Option<serde_json::Value>) -> NativeOutboundPlan {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h1",
        "mode": "packet-up",
        "host": "front.example",
        "path": "/api",
        "headers": {"User-Agent": "curl"}
    });
    if let Some(xmux) = xmux {
        xhttp["xmux"] = xmux;
    }
    parse_native_outbound(&serde_json::json!({
        "tag": "h1-xmux-proxy",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 8080},
        "settings": {"uuid": ID},
        "transport": {"type": "xhttp", "settings": xhttp},
        "security": {"type": "none"}
    }))
}

#[test]
fn h1_endpoint_policy_for_xmux_pins_the_physical_pool_across_topologies() {
    let policy = VlessXhttpH1ClientEndpointPolicy::for_xmux(
        &XmuxPlan::default(),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    assert_eq!(policy.pool().connection_limit(), 6);

    assert!(matches!(
        VlessXhttpH1ClientEndpointPolicy::for_xmux(
            &XmuxPlan::default(),
            Duration::ZERO,
            Duration::from_millis(20),
        ),
        Err(VlessXhttpClientEndpointBuildError::ZeroDuration {
            field: "h1_header_timeout"
        })
    ));
}

#[test]
fn h1_from_outbound_with_xmux_pool_constructs_fixed_pool_and_preserves_logical_xmux() {
    for (xmux, expected_limit) in [
        (None, 6),
        (Some(serde_json::json!({"maxConnectionsPerEntry": 4})), 4),
        (Some(serde_json::json!({"maxConnectionsPerEntry": 64})), 64),
    ] {
        let outbound = h1_xmux_outbound(xmux.clone());
        let plan = VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
            &outbound,
            h1_platform(true),
            Duration::from_secs(2),
            Duration::from_millis(20),
        )
        .unwrap();
        assert_eq!(
            plan.policy().pool().connection_limit(),
            expected_limit,
            "xmux {xmux:?} must apply the native H1 physical pool cap"
        );
        assert!(plan.native_xmux.is_some());
    }

    // XHTTP extraction failures surface before any pool exists.
    let bare = parse_native_outbound(&serde_json::json!({
        "tag": "bare",
        "protocol": "direct"
    }));
    assert!(matches!(
        VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
            &bare,
            h1_platform(true),
            Duration::from_secs(2),
            Duration::from_millis(20),
        ),
        Err(VlessXhttpClientEndpointBuildError::MissingStream)
    ));
}

#[test]
fn h1_plan_closes_tls_reality_authority_alpn_and_spawn_selection() {
    let tls = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &h1_tls_outbound("", None),
        h1_platform(true),
        h1_endpoint_policy(),
    )
    .unwrap();
    assert_eq!(tls.authority(), "tls.example");
    assert!(matches!(
        tls.spawn("127.0.0.1:8443".parse().unwrap()),
        Err(VlessXhttpClientEndpointBuildError::H1SecurityMismatch {
            configured: "TLS",
            spawn: "plain"
        })
    ));
    assert!(matches!(
        VlessXhttpH1ClientEndpointPlan::from_outbound(
            &h1_tls_outbound("front.example", Some(&["h2"])),
            h1_platform(true),
            h1_endpoint_policy(),
        ),
        Err(VlessXhttpClientEndpointBuildError::UnsupportedFeature { feature })
            if feature == "tlsSettings.alpn without http/1.1 for H1"
    ));

    let reality = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &h1_reality_outbound(""),
        h1_platform(true),
        h1_endpoint_policy(),
    )
    .unwrap();
    assert_eq!(reality.authority(), "reality.example");
    assert!(matches!(
        reality.spawn("127.0.0.1:8443".parse().unwrap()),
        Err(VlessXhttpClientEndpointBuildError::H1SecurityMismatch {
            configured: "Reality",
            spawn: "plain"
        })
    ));
}

#[test]
fn empty_xhttp_host_uses_reality_authority_and_explicit_modes_remain_distinct() {
    for (configured, expected) in [
        ("stream-one", VlessXhttpClientMode::StreamOne),
        ("stream-up", VlessXhttpClientMode::StreamUp),
        ("packet-up", VlessXhttpClientMode::PacketUp),
    ] {
        let outbound = outbound(configured, "", "", "");
        let plan = VlessXhttpClientEndpointPlan::from_outbound(
            &outbound,
            platform(true),
            endpoint_policy(),
        )
        .unwrap();
        assert_eq!(plan.authority(), "reality.example");
        assert_eq!(plan.mode(), expected);
    }
}

#[test]
fn packet_up_write_size_obeys_the_configured_per_post_limit() {
    let configured = parse_native_xhttp_outbound(&serde_json::json!({
        "httpVersion": "h1",
        "mode": "packet-up",
        "packetUp": {"maxEachPostBytes": 4096}
    }));
    let defaulted = parse_native_xhttp_outbound(&serde_json::json!({
        "httpVersion": "h1",
        "mode": "packet-up"
    }));
    let oversized = parse_native_xhttp_outbound(&serde_json::json!({
        "httpVersion": "h1",
        "mode": "packet-up",
        "packetUp": {"maxEachPostBytes": 1_000_000}
    }));

    assert_eq!(effective_packet_payload_bytes(&configured), Ok(4096));
    assert_eq!(
        effective_packet_payload_bytes(&defaulted),
        Ok(PACKET_WRITE_CHUNK_BYTES)
    );
    assert_eq!(
        effective_packet_payload_bytes(&oversized),
        Ok(PACKET_WRITE_CHUNK_BYTES)
    );
    assert!(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 24443},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "xhttp-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 8080},
                    "settings": {"uuid": ID},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h1",
                            "mode": "packet-up",
                            "packetUp": {"maxEachPostBytes": 0}
                        }
                    },
                    "security": {"type": "none"}
                }],
                "route": {"final": "xhttp-out"}
            })
            .to_string(),
        )
        .is_err()
    );
    assert_eq!(packet_payload_write_len(32 * 1024, 4096), 4096);
}

#[test]
fn unsupported_endpoint_shapes_fail_before_platform_side_effects() {
    let uncovered = platform(false);
    let error = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("auto", "", "", ""),
        uncovered.clone(),
        endpoint_policy(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        VlessXhttpClientEndpointBuildError::PlatformCoverage(
            PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::RealityTcp
            }
        )
    ));
    assert_eq!(uncovered.report().sockets_created(), 0);

    // Non-XHTTP transport fails closed with zero platform side effects.
    let tcp_only = parse_native_outbound(&serde_json::json!({
        "tag": "tcp-only",
        "protocol": "vless",
        "server": {"address": "edge.example", "port": 8443},
        "settings": {"uuid": ID},
        "transport": {"type": "tcp"},
        "security": {"type": "none"}
    }));
    let error = VlessXhttpClientEndpointPlan::from_outbound(
        &tcp_only,
        platform(true),
        endpoint_policy(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        VlessXhttpClientEndpointBuildError::UnsupportedFeature { feature }
            if feature == "streamSettings.network"
    ));
}

#[test]
fn plan_debug_redacts_endpoint_and_authority() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("auto", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let debug = format!("{plan:?}");
    assert!(!debug.contains("edge.example"));
    assert!(!debug.contains("front.example"));
    assert!(!debug.contains(ID));
}

#[tokio::test(flavor = "current_thread")]
async fn endpoint_lifecycle_transition_closes_session_registration() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, _server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = VlessXhttpClientEndpoint::from_test_plan(plan, pool, endpoint_cancellation);
    let control = Arc::new(VlessXhttpSessionControl {
        kind: VlessXhttpSessionControlKind::Test {
            cancellation: CancellationToken::new(),
        },
        aborted: AtomicBool::new(false),
    });
    {
        let mut lifecycle = endpoint
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = EndpointLifecycle::ShuttingDown;
    }

    let result = endpoint.register_session(control);

    {
        let mut lifecycle = endpoint
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = EndpointLifecycle::Running;
        endpoint.lifecycle.changed.notify_all();
    }
    assert!(matches!(
        result,
        Err(VlessXhttpClientSessionError::Cancelled)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn stream_one_waits_for_vless_response_and_preserves_upload_half_close() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("target.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(2),
            &establish_cancellation,
        )
    });
    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        assert_eq!(request.method(), Method::POST);

        let first = request.body_mut().data().await.unwrap().unwrap();
        request
            .body_mut()
            .flow_control()
            .release_capacity(first.len())
            .unwrap();
        let mut uploaded = first.to_vec();
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut response_body = respond.send_response(response, false).unwrap();
        response_body
            .send_data(Bytes::from_static(&[0, 0]), false)
            .unwrap();

        while let Some(data) = request.body_mut().data().await {
            let data = data.unwrap();
            request
                .body_mut()
                .flow_control()
                .release_capacity(data.len())
                .unwrap();
            uploaded.extend_from_slice(&data);
        }
        let mut cursor = Cursor::new(&uploaded);
        let request = decode_request(&mut cursor).unwrap();
        assert_eq!(request.destination.unwrap().port, 443);
        let application_offset = usize::try_from(cursor.position()).unwrap();
        assert_eq!(&uploaded[application_offset..], b"request-after-vless");
        response_body
            .send_data(Bytes::from_static(b"reply-after-upload-eof"), true)
            .unwrap();
        TestH2Driver(driver)
    });

    let session = establish.await.unwrap().unwrap();
    assert_eq!(session.body_mode(), VlessBodyMode::Plain);
    let application = tokio::task::spawn_blocking(move || {
        let (mut reader, mut writer) = session.into_parts();
        writer.write_all(b"request-after-vless").unwrap();
        writer.close_write().unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).unwrap();
        reply
    });
    assert_eq!(application.await.unwrap(), b"reply-after-upload-eof");
    let driver = peer.await.unwrap();
    let first_report = endpoint.shutdown();
    let second_report = endpoint.shutdown();
    assert!(Arc::ptr_eq(&first_report, &second_report));
    assert_eq!(first_report.parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn stream_one_vision_uses_independent_directional_transforms() {
    let mut plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    plan.vless = vision_vless_runtime();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("vision-target.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(2),
            &establish_cancellation,
        )
    });
    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let first = request.body_mut().data().await.unwrap().unwrap();
        request
            .body_mut()
            .flow_control()
            .release_capacity(first.len())
            .unwrap();
        let mut uploaded = first.to_vec();
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut response_body = respond.send_response(response, false).unwrap();
        response_body
            .send_data(Bytes::from_static(&[0, 0]), false)
            .unwrap();
        while let Some(data) = request.body_mut().data().await {
            let data = data.unwrap();
            request
                .body_mut()
                .flow_control()
                .release_capacity(data.len())
                .unwrap();
            uploaded.extend_from_slice(&data);
        }
        let mut cursor = Cursor::new(&uploaded);
        let vless = decode_request(&mut cursor).unwrap();
        let application_offset = usize::try_from(cursor.position()).unwrap();
        let vision_wire = &uploaded[application_offset..];
        assert_eq!(
            decode_vision_uplink(vless.user_id, vision_wire),
            b"vision-uplink"
        );
        response_body
            .send_data(
                Bytes::from(encode_vision_downlink(vless.user_id, b"vision-downlink")),
                true,
            )
            .unwrap();
        TestH2Driver(driver)
    });

    let session = establish.await.unwrap().unwrap();
    assert!(matches!(session.body_mode(), VlessBodyMode::Vision { .. }));
    let application = tokio::task::spawn_blocking(move || {
        let (mut reader, mut writer) = session.into_parts();
        writer.write_all(b"vision-uplink").unwrap();
        writer.close_write().unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).unwrap();
        reply
    });
    assert_eq!(application.await.unwrap(), b"vision-downlink");
    let driver = peer.await.unwrap();
    assert_eq!(endpoint.shutdown().parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_pairs_one_session_and_keeps_downlink_after_upload_eof() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("stream-up-target.example").unwrap()),
        443,
    );
    let request_cancellation = CancellationToken::new();
    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(2),
            &establish_cancellation,
        )
    });
    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut upload_request, mut upload_respond) =
            connection.accept().await.unwrap().unwrap();
        let (download_request, mut download_respond) =
            connection.accept().await.unwrap().unwrap();
        assert_eq!(upload_request.method(), Method::POST);
        assert_eq!(download_request.method(), Method::GET);
        assert_eq!(upload_request.uri().path(), download_request.uri().path());
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });

        let first = upload_request.body_mut().data().await.unwrap().unwrap();
        upload_request
            .body_mut()
            .flow_control()
            .release_capacity(first.len())
            .unwrap();
        let mut uploaded = first.to_vec();
        upload_respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                true,
            )
            .unwrap();
        let mut downlink = download_respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        downlink
            .send_data(Bytes::from_static(&[0, 0]), false)
            .unwrap();
        while let Some(data) = upload_request.body_mut().data().await {
            let data = data.unwrap();
            upload_request
                .body_mut()
                .flow_control()
                .release_capacity(data.len())
                .unwrap();
            uploaded.extend_from_slice(&data);
        }
        let mut cursor = Cursor::new(&uploaded);
        decode_request(&mut cursor).unwrap();
        let application_offset = usize::try_from(cursor.position()).unwrap();
        assert_eq!(&uploaded[application_offset..], b"stream-up-uplink");
        downlink
            .send_data(Bytes::from_static(b"stream-up-downlink"), true)
            .unwrap();
        TestH2Driver(driver)
    });

    let session = establish.await.unwrap().unwrap();
    let application = tokio::task::spawn_blocking(move || {
        let (mut reader, mut writer) = session.into_parts();
        writer.write_all(b"stream-up-uplink").unwrap();
        writer.close_write().unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).unwrap();
        reply
    });
    assert_eq!(application.await.unwrap(), b"stream-up-downlink");
    let driver = peer.await.unwrap();
    let _ = endpoint.shutdown();
    tokio::time::timeout(Duration::from_secs(1), driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the gated POST/GET ownership regression and all cleanup in one test"
)]
async fn stream_up_keeps_open_post_response_after_upload_eof_until_session_retirement() {
    fn message(error: impl std::fmt::Display) -> String {
        error.to_string()
    }

    async fn observe_reset(
        response: &mut h2::SendStream<Bytes>,
        point: &str,
        violations: &mut Vec<String>,
    ) {
        // This is a single readiness observation after a completed peer
        // PING/PONG exchange, never a timing sleep or a polling retry loop.
        let reset = std::future::poll_fn(|context| {
            std::task::Poll::Ready(match response.poll_reset(context) {
                std::task::Poll::Ready(result) => Some(format!("{result:?}")),
                std::task::Poll::Pending => None,
            })
        })
        .await;
        if let Some(reset) = reset {
            violations.push(format!("POST reset at {point}: {reset}"));
        }
    }

    const BUDGET: Duration = Duration::from_secs(2);
    const UPLOAD: &[u8] = b"open-post-uplink";
    const DOWNLOAD: &[u8] = b"delayed-get-after-upload-eof";
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let application_endpoint = Arc::clone(&endpoint);
    let application_cancellation = request_cancellation.clone();
    let (read_complete, read_completed) = tokio::sync::oneshot::channel();
    let (retire, retirement_allowed) = std::sync::mpsc::sync_channel(1);
    let (application_done, application_finished) = tokio::sync::oneshot::channel();
    let application = tokio::task::spawn_blocking(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let destination = RoutingDestination::new(
                Network::Tcp,
                Host::Domain(DomainName::new("stream-up-target.example").unwrap()),
                443,
            );
            let session = application_endpoint
                .establish(
                    &destination,
                    Instant::now() + BUDGET,
                    &application_cancellation,
                )
                .map_err(message)?;
            let (mut reader, mut writer) = session.into_parts();
            writer.write_all(UPLOAD).map_err(message)?;
            writer.close_write().map_err(message)?;
            let mut reply = Vec::new();
            reader.read_to_end(&mut reply).map_err(message)?;
            read_complete
                .send(())
                .map_err(|()| "peer gate dropped".to_owned())?;
            // Keep both logical halves owned while the peer checks POST
            // after actual GET consumption. This is a test gate only.
            retirement_allowed.recv_timeout(BUDGET).map_err(message)?;
            drop(reader);
            drop(writer);
            Ok(reply)
        })();
        let _ = application_done.send(());
        result
    });
    let peer = tokio::spawn(async move {
        tokio::time::timeout(BUDGET, async move {
            let server = server_receiver.recv().await.ok_or_else(|| "no parent".to_owned())?;
            let mut connection = h2::server::handshake(server).await.map_err(message)?;
            let (mut upload_request, mut upload_respond) = connection.accept().await
                .ok_or_else(|| "no POST".to_owned())?.map_err(message)?;
            let (download_request, mut download_respond) = connection.accept().await
                .ok_or_else(|| "no GET".to_owned())?.map_err(message)?;
            if upload_request.method() != Method::POST
                || download_request.method() != Method::GET
                || upload_request.uri().path() != download_request.uri().path()
            {
                return Err("stream-up request association mismatch".to_owned());
            }
            let mut ping = connection.ping_pong().ok_or_else(|| "no ping owner".to_owned())?;
            let protocol = async move {
                let mut violations = Vec::new();
                let mut post = upload_respond.send_response(
                    http::Response::builder().status(200).body(()).map_err(message)?,
                    false,
                ).map_err(message)?;
                // Real Rust stream-up holds this response open and may
                // send padding. Unlike the older test, do not end it here.
                post.send_data(Bytes::from_static(b"post-padding"), false).map_err(message)?;
                let mut get = download_respond.send_response(
                    http::Response::builder().status(200).body(()).map_err(message)?,
                    false,
                ).map_err(message)?;
                get.send_data(Bytes::from_static(&[0, 0]), false).map_err(message)?;
                let mut uploaded = Vec::new();
                while let Some(bytes) = upload_request.body_mut().data().await {
                    let bytes = bytes.map_err(|error| {
                        format!(
                            "POST upload body failed after {} accepted HTTP body bytes: {error:?}",
                            uploaded.len()
                        )
                    })?;
                    upload_request.body_mut().flow_control().release_capacity(bytes.len()).map_err(message)?;
                    uploaded.extend_from_slice(&bytes);
                }
                let mut cursor = Cursor::new(&uploaded);
                decode_request(&mut cursor).map_err(message)?;
                let offset = usize::try_from(cursor.position()).map_err(message)?;
                if &uploaded[offset..] != UPLOAD {
                    violations.push("uploaded application bytes differ".to_owned());
                }
                // Actual POST request EOF, followed by same-parent event
                // progress. GET payload has not yet been released.
                ping.ping(h2::Ping::opaque()).await.map_err(message)?;
                observe_reset(&mut post, "upload EOF before GET payload", &mut violations).await;
                get.send_data(Bytes::from_static(DOWNLOAD), true).map_err(message)?;
                read_completed.await.map_err(message)?;
                ping.ping(h2::Ping::opaque()).await.map_err(message)?;
                observe_reset(&mut post, "GET consumed before session retirement", &mut violations).await;
                if let Err(error) = post.send_data(Bytes::new(), true) {
                    violations.push(format!("POST response cannot finish normally: {error}"));
                }
                retire.send(()).map_err(message)?;
                application_finished.await.map_err(message)?;
                Ok::<_, String>(violations)
            };
            tokio::pin!(protocol);
            // Connection and both stream owners are scoped to this peer
            // future. No detached connection task is introduced.
            tokio::select! {
                result = &mut protocol => result,
                () = async { while connection.accept().await.is_some() {} } => {
                    Err("parent ended before gated stream-up control finished".to_owned())
                }
            }
        }).await.map_err(message)?
    });

    // Collect every result before assertions, including the expected
    // original-code POST-reset failure. Cancellation also releases a
    // reader if a peer gate or its watchdog failed.
    let peer_result = peer.await;
    request_cancellation.cancel();
    let shutdown_endpoint = Arc::clone(&endpoint);
    let shutdown = tokio::task::spawn_blocking(move || shutdown_endpoint.shutdown()).await;
    let application_result = application.await;
    drop(endpoint);
    println!(
        "H2_STREAM_UP_OPEN_POST_CONTROL|phase=after_all_owner_joins|peer_joined={}|application_joined={}|endpoint_shutdown_joined={}|peer_result={peer_result:?}|application_result={application_result:?}|endpoint_shutdown={shutdown:?}",
        peer_result.is_ok(),
        application_result.is_ok(),
        shutdown.is_ok(),
    );
    let report = shutdown.expect("endpoint shutdown owner joined");
    assert_eq!(report.parent_workers_remaining(), 0);
    assert!(report.worker_join_error().is_none());
    assert_eq!(
        application_result
            .expect("application owner joined")
            .expect("application completed"),
        DOWNLOAD
    );
    let violations = peer_result
        .expect("peer owner joined")
        .expect("bounded peer protocol completed");
    assert!(
        violations.is_empty(),
        "open POST response ownership violations: {violations:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_goaway_before_response_fails_once_without_publishing_a_session() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("goaway-target.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(2),
            &establish_cancellation,
        )
    });
    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        connection.abrupt_shutdown(h2::Reason::PROTOCOL_ERROR);
        while connection.accept().await.is_some() {}
    });

    let error = tokio::time::timeout(Duration::from_secs(3), establish)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error, VlessXhttpClientSessionError::Vless);
    assert!(server_receiver.try_recv().is_err());
    assert!(endpoint.sessions.collect_live().is_empty());
    let report = endpoint.shutdown();
    assert_eq!(report.sessions_aborted(), 0);
    assert_eq!(report.parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_downlink_eof_before_vless_response_fails_without_replay() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("eof-target.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(2),
            &establish_cancellation,
        )
    });
    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
        respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                true,
            )
            .unwrap();
        while connection.accept().await.is_some() {}
    });

    let error = tokio::time::timeout(Duration::from_secs(3), establish)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error, VlessXhttpClientSessionError::Vless);
    assert!(server_receiver.try_recv().is_err());
    assert!(endpoint.sessions.collect_live().is_empty());
    let report = endpoint.shutdown();
    assert_eq!(report.sessions_aborted(), 0);
    assert_eq!(report.parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn endpoint_shutdown_wakes_a_session_waiting_for_h2_response_headers() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        endpoint_cancellation.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
        plan,
        pool,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("silent-h2.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let (upload_ready, ready_receiver) = tokio::sync::oneshot::channel();
    let establish = tokio::task::spawn_blocking(move || {
        let ready = establish_endpoint.begin(
            &destination,
            Instant::now() + Duration::from_secs(5),
            &establish_cancellation,
        )?;
        upload_ready.send(()).unwrap();
        ready.wait_response()
    });
    let server = server_receiver.recv().await.unwrap();
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (request, respond) = connection.accept().await.unwrap().unwrap();
    ready_receiver.await.unwrap();

    let shutdown_endpoint = Arc::clone(&endpoint);
    let report = tokio::task::spawn_blocking(move || shutdown_endpoint.shutdown())
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), establish)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error, VlessXhttpClientSessionError::Cancelled);
    assert_eq!(report.sessions_aborted(), 1);
    assert_eq!(report.parent_workers_remaining(), 0);
    assert!(endpoint.sessions.entries.lock().unwrap().is_empty());
    assert!(server_receiver.try_recv().is_err());
    drop(request);
    drop(respond);
    connection.abrupt_shutdown(h2::Reason::CANCEL);
}

async fn collect_packet_request_body(request: &mut Request<h2::RecvStream>) -> Vec<u8> {
    let mut payload = Vec::new();
    while let Some(data) = request.body_mut().data().await {
        let data = data.unwrap();
        request
            .body_mut()
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        payload.extend_from_slice(&data);
    }
    payload
}

async fn accept_vless_header_packet(
    request_receiver: &mut tokio::sync::mpsc::UnboundedReceiver<(
        Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )>,
    downlink_path: &str,
    downlink: &mut h2::SendStream<Bytes>,
) {
    let (mut packet, mut respond) = request_receiver.recv().await.unwrap();
    assert_eq!(packet.method(), Method::POST);
    assert!(packet.uri().path().starts_with(downlink_path));
    let payload = collect_packet_request_body(&mut packet).await;
    let mut cursor = Cursor::new(&payload);
    let request = decode_request(&mut cursor).unwrap();
    assert_eq!(request.destination.unwrap().port, 443);
    assert_eq!(usize::try_from(cursor.position()).unwrap(), payload.len());
    respond
        .send_response(http::Response::builder().status(200).body(()).unwrap(), true)
        .unwrap();
    downlink
        .send_data(Bytes::from_static(&[0, 0]), false)
        .unwrap();
}

async fn accept_application_packet_and_close(
    request_receiver: &mut tokio::sync::mpsc::UnboundedReceiver<(
        Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    )>,
    downlink_path: &str,
    downlink: &mut h2::SendStream<Bytes>,
) {
    let (mut packet, mut respond) = request_receiver.recv().await.unwrap();
    assert_eq!(packet.method(), Method::POST);
    assert!(packet.uri().path().starts_with(downlink_path));
    assert_eq!(
        collect_packet_request_body(&mut packet).await,
        b"packet-uplink"
    );
    respond
        .send_response(http::Response::builder().status(200).body(()).unwrap(), true)
        .unwrap();

    downlink
        .send_data(Bytes::from_static(b"packet-downlink"), true)
        .unwrap();
}

async fn run_packet_up_peer(server: tokio::io::DuplexStream) -> TestH2Driver {
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (initial, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(initial.method(), Method::GET);
    let downlink_path = initial.uri().path().to_owned();
    let response = http::Response::builder().status(200).body(()).unwrap();
    let mut downlink = respond.send_response(response, false).unwrap();

    let (requests, mut request_receiver) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn(async move {
        while let Some(request) = connection.accept().await {
            if requests.send(request.unwrap()).is_err() {
                break;
            }
        }
    });
    accept_vless_header_packet(&mut request_receiver, &downlink_path, &mut downlink).await;
    accept_application_packet_and_close(&mut request_receiver, &downlink_path, &mut downlink)
        .await;
    TestH2Driver(driver)
}

async fn run_packet_abort_peer(
    server: tokio::io::DuplexStream,
    unexpected_controls: Arc<AtomicU64>,
) -> TestH2Driver {
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (initial, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(initial.method(), Method::GET);
    let downlink_path = initial.uri().path().to_owned();
    let response = http::Response::builder().status(200).body(()).unwrap();
    let mut downlink = respond.send_response(response, false).unwrap();

    let (requests, mut request_receiver) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn(async move {
        while let Some(request) = connection.accept().await {
            let Ok(request) = request else {
                break;
            };
            if requests.send(request).is_err() {
                break;
            }
        }
    });
    accept_vless_header_packet(&mut request_receiver, &downlink_path, &mut downlink).await;
    let controls = tokio::spawn(async move {
        let _downlink = downlink;
        while let Some((_request, mut respond)) = request_receiver.recv().await {
            unexpected_controls.fetch_add(1, Ordering::AcqRel);
            let _ = respond.send_response(
                http::Response::builder().status(409).body(()).unwrap(),
                true,
            );
        }
    });
    TestH2Driver(tokio::spawn(async move {
        let _ = tokio::join!(driver, controls);
    }))
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_uses_one_xmux_session_and_legacy_downlink() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("packet-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let xmux = plan.xmux.clone();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    let factory_cancellation = endpoint_cancellation.clone();
    let manager = H2XmuxManager::new(&xmux, SystemPacketRequestRandom::new(), move || {
        RealityH2PacketParentPool::with_duplex_test_spawner(
            runtime.clone(),
            servers.clone(),
            factory_cancellation.clone(),
        )
    })
    .unwrap();
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_packet_plan(
        plan,
        manager,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("packet-target.example").unwrap()),
        443,
    );

    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(3),
            &establish_cancellation,
        )
    });

    let server = server_receiver.recv().await.unwrap();
    let peer = tokio::spawn(run_packet_up_peer(server));

    let session = establish.await.unwrap().unwrap();
    assert_eq!(session.body_mode(), VlessBodyMode::Plain);
    let application = tokio::task::spawn_blocking(move || {
        let (mut reader, mut writer) = session.into_parts();
        writer.write_all(b"packet-uplink").unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).unwrap();
        writer.close_write().unwrap();
        reply
    });
    assert_eq!(application.await.unwrap(), b"packet-downlink");
    let driver = peer.await.unwrap();
    assert_eq!(
        endpoint
            .sessions
            .collect_live()
            .iter()
            .filter(|session| !session.aborted.load(Ordering::Acquire))
            .count(),
        0
    );
    let report = endpoint.shutdown();
    assert_eq!(report.parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_session_abort_stops_downlink_without_resume() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("packet-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let xmux = plan.xmux.clone();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    let factory_cancellation = endpoint_cancellation.clone();
    let manager = H2XmuxManager::new(&xmux, SystemPacketRequestRandom::new(), move || {
        RealityH2PacketParentPool::with_duplex_test_spawner(
            runtime.clone(),
            servers.clone(),
            factory_cancellation.clone(),
        )
    })
    .unwrap();
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_packet_plan(
        plan,
        manager,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("packet-abort.example").unwrap()),
        443,
    );
    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(3),
            &establish_cancellation,
        )
    });

    let unexpected_controls = Arc::new(AtomicU64::new(0));
    let server = server_receiver.recv().await.unwrap();
    let peer = run_packet_abort_peer(server, Arc::clone(&unexpected_controls)).await;
    let session = establish.await.unwrap().unwrap();
    let abort = session.abort_handle();
    let (mut reader, writer) = session.into_parts();
    let blocked_read = tokio::task::spawn_blocking(move || {
        let mut byte = [0_u8; 1];
        reader.read(&mut byte)
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    abort.abort();

    let error = tokio::time::timeout(Duration::from_secs(2), blocked_read)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    drop(writer);
    let report = endpoint.shutdown();
    tokio::time::timeout(Duration::from_secs(1), peer.join())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
        ),
        "{error:?}"
    );
    assert_eq!(unexpected_controls.load(Ordering::Acquire), 0);
    assert_eq!(report.parent_workers_remaining(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn packet_session_abort_wakes_a_committed_ack_wait_without_retry() {
    let plan = packet_endpoint_plan();
    let xmux = plan.xmux.clone();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    let factory_cancellation = endpoint_cancellation.clone();
    let manager = H2XmuxManager::new(&xmux, SystemPacketRequestRandom::new(), move || {
        RealityH2PacketParentPool::with_duplex_test_spawner(
            runtime.clone(),
            servers.clone(),
            factory_cancellation.clone(),
        )
    })
    .unwrap();
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_packet_plan(
        plan,
        manager,
        endpoint_cancellation,
    ));
    let request_cancellation = CancellationToken::new();
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("packet-ack-abort.example").unwrap()),
        443,
    );
    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &destination,
            Instant::now() + Duration::from_secs(3),
            &establish_cancellation,
        )
    });

    let server = server_receiver.recv().await.unwrap();
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (initial, mut respond) = connection.accept().await.unwrap().unwrap();
    let downlink_path = initial.uri().path().to_owned();
    let response = http::Response::builder().status(200).body(()).unwrap();
    let mut downlink = respond.send_response(response, false).unwrap();
    let (requests, mut request_receiver) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn(async move {
        while let Some(request) = connection.accept().await {
            let Ok(request) = request else {
                break;
            };
            if requests.send(request).is_err() {
                break;
            }
        }
    });
    accept_vless_header_packet(&mut request_receiver, &downlink_path, &mut downlink).await;

    let session = establish.await.unwrap().unwrap();
    let abort = session.abort_handle();
    let (reader, mut writer) = session.into_parts();
    let blocked_write = tokio::task::spawn_blocking(move || writer.write_all(b"blocked-ack"));
    let (mut packet, pending_response) = request_receiver.recv().await.unwrap();
    assert_eq!(packet.method(), Method::POST);
    assert_eq!(
        collect_packet_request_body(&mut packet).await,
        b"blocked-ack"
    );

    abort.abort();
    let error = tokio::time::timeout(Duration::from_secs(1), blocked_write)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), request_receiver.recv())
            .await
            .is_err(),
        "aborted packet-up operation retried on another request"
    );
    drop(pending_response);
    drop(reader);
    drop(downlink);
    let report = endpoint.shutdown();
    tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.parent_workers_remaining(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_silent_ack_obeys_outer_deadline_without_replay() {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("packet-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let xmux = plan.xmux.clone();
    let endpoint_cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let runtime = tokio::runtime::Handle::current();
    let factory_cancellation = endpoint_cancellation.clone();
    let manager = H2XmuxManager::new(&xmux, SystemPacketRequestRandom::new(), move || {
        RealityH2PacketParentPool::with_duplex_test_spawner(
            runtime.clone(),
            servers.clone(),
            factory_cancellation.clone(),
        )
    })
    .unwrap();
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_packet_plan(
        plan,
        manager,
        endpoint_cancellation,
    ));
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("silent-ack.example").unwrap()),
        443,
    );
    let request_cancellation = CancellationToken::new();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(400);
    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancellation = request_cancellation.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(&destination, deadline, &establish_cancellation)
    });

    let server = server_receiver.recv().await.unwrap();
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (initial, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(initial.method(), Method::GET);
    let response = http::Response::builder().status(200).body(()).unwrap();
    let downlink = respond.send_response(response, false).unwrap();

    let (requests, mut request_receiver) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn(async move {
        while let Some(request) = connection.accept().await {
            let request = request.unwrap();
            if requests.send(request).is_err() {
                break;
            }
        }
    });
    let (mut packet, packet_respond) = request_receiver.recv().await.unwrap();
    assert_eq!(packet.method(), Method::POST);
    let mut packet_body = Vec::new();
    while let Some(data) = packet.body_mut().data().await {
        let data = data.unwrap();
        packet
            .body_mut()
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        packet_body.extend_from_slice(&data);
    }
    assert_ne!(packet_body, [] as [u8; 0]);

    let error = tokio::time::timeout(Duration::from_secs(2), establish)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error, VlessXhttpClientSessionError::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(server_receiver.try_recv().is_err());

    drop(packet_respond);
    drop(downlink);
    drop(request_receiver);
    let _ = endpoint.shutdown();
    tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(feature = "experimental-h2-async")]
mod upload_finish_controls {
    include!("../vless_stream_finish_controls.rs");
}
