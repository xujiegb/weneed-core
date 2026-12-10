// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{io::Read, io::Write, net::Ipv4Addr, net::SocketAddr, net::SocketAddrV4};

use bytes::Bytes;
use http::{Method, Request};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use weneed_config_adapter::parse_xhttp_json;
use weneed_transport_core::downlink::{
    DownlinkFrame, DownlinkFrameType, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE, decode_frame, validate_preface,
};
use weneed_transport_core::{
    PACKET_ACK_HEADER_NAME, PacketAckScope, PacketDeliveryMode, PacketReady,
};

use super::*;
use crate::xhttp_h1_client::{H1PacketParentPool, H1PacketPoolPolicy, TcpH1PacketConnector};
use crate::xhttp_h1_codec::{
    H1BodyFraming, H1CodecLimits, H1HeadDecode, H1ResponseHead, decode_h1_response_head,
};
use crate::xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerPolicy, H1ServerTimeouts, serve_h1_connection,
};
use crate::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, PacketRequestRandom, PacketRequestRandomError,
    PacketRequestTemplate, PacketUpSelection, PlannedPacketHttpDriver, ResolvedPacketFetchHeaders,
};
use crate::xhttp_packet_up::{PacketRetryWait, PacketRetryWaitError, drive_packet_up};
use crate::xhttp_reliable_downlink::H1ReliableDownlinkReader;

struct FixedRandom;

impl PacketRequestRandom for FixedRandom {
    fn sample_inclusive(&mut self, from: i32, _to: i32) -> Result<i32, PacketRequestRandomError> {
        Ok(from)
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

struct NoRetryWait;

impl PacketRetryWait for NoRetryWait {
    fn wait(&mut self, _delay: Duration) -> Result<(), PacketRetryWaitError> {
        Ok(())
    }
}

fn server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        1,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

fn response_heads(mut bytes: &[u8]) -> Vec<H1ResponseHead> {
    let mut heads = Vec::new();
    while !bytes.is_empty() {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_response_head(bytes, "POST", H1CodecLimits::default()).unwrap()
        else {
            panic!("response head was incomplete");
        };
        let body_length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            other => panic!("unexpected response framing: {other:?}"),
        };
        bytes = &bytes[consumed + body_length..];
        heads.push(head);
    }
    heads
}

fn header<'a>(head: &'a H1ResponseHead, name: &str) -> Option<&'a [u8]> {
    head.headers()
        .iter()
        .find(|header| header.name().eq_ignore_ascii_case(name))
        .map(H1Header::value)
}

async fn read_streaming_head(reader: &mut BufReader<TcpStream>) -> H1ResponseHead {
    let mut encoded = Vec::new();
    loop {
        let mut line = Vec::new();
        assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
        let complete = line == b"\r\n";
        encoded.extend_from_slice(&line);
        if complete {
            break;
        }
    }
    let H1HeadDecode::Complete { head, consumed } =
        decode_h1_response_head(&encoded, "GET", H1CodecLimits::default()).unwrap()
    else {
        panic!("streaming response head was incomplete");
    };
    assert_eq!(consumed, encoded.len());
    head
}

async fn read_h1_chunk(reader: &mut BufReader<TcpStream>) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
    let size = line
        .strip_suffix(b"\r\n")
        .and_then(|line| line.split(|byte| *byte == b';').next())
        .and_then(|size| std::str::from_utf8(size).ok())
        .and_then(|size| usize::from_str_radix(size, 16).ok())
        .expect("valid H1 chunk size");
    if size == 0 {
        loop {
            line.clear();
            assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
            if line == b"\r\n" {
                return None;
            }
        }
    }
    let mut data = vec![0_u8; size];
    reader.read_exact(&mut data).await.unwrap();
    let mut terminator = [0_u8; 2];
    reader.read_exact(&mut terminator).await.unwrap();
    assert_eq!(&terminator, b"\r\n");
    Some(data)
}

fn decode_exact_frame(encoded: &[u8]) -> DownlinkFrame {
    let (frame, consumed) = decode_frame(encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    frame
}

fn wait_for_h1_responses(pool: &H1PacketParentPool<TcpH1PacketConnector>, minimum_responses: u64) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while pool.snapshot().responses() < minimum_responses {
        assert!(
            Instant::now() < deadline,
            "H1 ACK-only request did not complete"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

async fn open_manual_reliable_h1(
    address: SocketAddr,
    acknowledged: Option<u64>,
) -> (BufReader<TcpStream>, H1ResponseHead, DownlinkFrame) {
    let stream = TcpStream::connect(address).await.unwrap();
    let mut reader = BufReader::new(stream);
    let acknowledgment = acknowledged.map_or_else(String::new, |offset| {
        format!("{RELIABLE_DOWNLINK_ACK_HEADER_NAME}: {offset}\r\n")
    });
    reader
        .get_mut()
        .write_all(
            format!(
                "GET /xhttp/session HTTP/1.1\r\nHost: example.com\r\n{RELIABLE_DOWNLINK_HEADER_NAME}: {RELIABLE_DOWNLINK_HEADER_VALUE}\r\n{acknowledgment}\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_streaming_head(&mut reader).await;
    assert_eq!(head.status(), 200);
    assert_eq!(head.framing(), H1BodyFraming::Chunked);
    assert_eq!(
        header(&head, RELIABLE_DOWNLINK_HEADER_NAME),
        Some(RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes())
    );
    assert_eq!(header(&head, "cache-control"), Some(&b"no-store"[..]));
    validate_preface(&read_h1_chunk(&mut reader).await.unwrap()).unwrap();
    let hello = decode_exact_frame(&read_h1_chunk(&mut reader).await.unwrap());
    assert_eq!(hello.kind(), DownlinkFrameType::Hello);
    (reader, head, hello)
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_router_matches_atomic_ack_and_conflict_semantics() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body", "scMaxEachPostBytes":32,
            "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&plan, cancellation.clone()).unwrap();
    let (mut client, server) = tokio::io::duplex(8 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        Arc::new(router.clone()),
        CancellationToken::new(),
        CancellationToken::new(),
        server_policy(),
    ));

    client
        .write_all(
            b"POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nsame\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nsame\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndifferent",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();
    let heads = response_heads(&response);

    assert_eq!(
        heads.iter().map(H1ResponseHead::status).collect::<Vec<_>>(),
        [200, 200, 500]
    );
    for head in &heads[..2] {
        assert_eq!(header(head, PACKET_ACK_HEADER_NAME), Some(&b"0"[..]));
        assert_eq!(header(head, "cache-control"), Some(&b"no-store"[..]));
    }
    assert!(header(&heads[2], PACKET_ACK_HEADER_NAME).is_none());
    assert_eq!(report.end(), H1ServerConnectionEnd::ResponseClose);
    assert_eq!(report.requests(), 3);
    assert_eq!(router.session_count(), 1);
    router.close();
    cancellation.cancel();
    assert_eq!(router.session_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_router_preserves_header_payload_rules_and_statuses() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"header", "uplinkDataKey":"X-Data",
            "scMaxEachPostBytes":4, "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&plan, cancellation.clone()).unwrap();
    let (mut client, server) = tokio::io::duplex(8 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        Arc::new(router.clone()),
        CancellationToken::new(),
        CancellationToken::new(),
        server_policy(),
    ));

    client
        .write_all(
            b"POST /wrong/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nX-Data-0: %\r\nContent-Length: 0\r\n\r\n\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nX-Data-0: cGFydA\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();
    let heads = response_heads(&response);

    assert_eq!(
        heads.iter().map(H1ResponseHead::status).collect::<Vec<_>>(),
        [404, 400, 200]
    );
    assert_eq!(header(&heads[2], PACKET_ACK_HEADER_NAME), Some(&b"0"[..]));
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
    assert_eq!(router.session_count(), 1);
    router.close();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn h1_reliable_downlink_streams_replays_and_closes_over_real_tcp() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body", "scMaxEachPostBytes":32,
            "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let policy = H1ServerPolicy::new(
        4,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap();
    let endpoint = XhttpH1PacketApplicationRouter::spawn_endpoint(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        &plan,
        policy,
    )
    .unwrap();

    let (mut first, _, hello) = open_manual_reliable_h1(endpoint.local_address(), None).await;
    assert_eq!(hello.value(), 0);

    let deadline = Instant::now() + Duration::from_secs(1);
    let application = loop {
        match endpoint.take_application("session") {
            Ok(application) => break application,
            Err(RealityH2ReliableDownlinkRegistryError::ApplicationNotReady) => {
                assert!(
                    Instant::now() < deadline,
                    "H1 application handoff timed out"
                );
                tokio::task::yield_now().await;
            }
            Err(error) => panic!("unexpected H1 application handoff failure: {error}"),
        }
    };
    application
        .write_downlink(Bytes::from_static(b"abc"))
        .await
        .unwrap();
    let first_data = decode_exact_frame(&read_h1_chunk(&mut first).await.unwrap());
    assert_eq!(first_data.kind(), DownlinkFrameType::Data);
    assert_eq!(first_data.value(), 0);
    assert_eq!(first_data.payload(), b"abc");
    drop(first);

    let (mut resumed, resumed_head, resumed_hello) =
        open_manual_reliable_h1(endpoint.local_address(), Some(0)).await;
    assert_eq!(
        header(&resumed_head, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME),
        Some(RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes())
    );
    assert_eq!(
        header(&resumed_head, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME),
        Some(&b"0"[..])
    );
    assert_eq!(resumed_hello.value(), 3);
    let replay = decode_exact_frame(&read_h1_chunk(&mut resumed).await.unwrap());
    assert_eq!(replay.kind(), DownlinkFrameType::Data);
    assert_eq!(replay.value(), 0);
    assert_eq!(replay.payload(), b"abc");

    application.close().await.unwrap();
    let close = decode_exact_frame(&read_h1_chunk(&mut resumed).await.unwrap());
    assert_eq!(close.kind(), DownlinkFrameType::Close);
    assert_eq!(close.value(), 3);
    assert_eq!(close.payload(), [] as [u8; 0]);
    assert_eq!(read_h1_chunk(&mut resumed).await, None);
    let mut eof = Vec::new();
    resumed.read_to_end(&mut eof).await.unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    assert_eq!(endpoint.session_count(), 0);

    let report = endpoint.shutdown().unwrap();
    assert_eq!(report.live_sessions(), 0);
    assert_eq!(report.transport().snapshot().live_connections(), 0);
    assert_eq!(report.transport().snapshot().live_requests(), 0);
}

#[test]
fn h1_reliable_client_recovers_parent_loss_against_owned_endpoint() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body", "scMaxEachPostBytes":32,
            "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let server_policy = H1ServerPolicy::new(
        6,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(250),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap();
    let endpoint = XhttpH1PacketApplicationRouter::spawn_endpoint(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        &plan,
        server_policy,
    )
    .unwrap();
    let pool = H1PacketParentPool::new(
        TcpH1PacketConnector::new(endpoint.local_address()),
        CancellationToken::new(),
        H1PacketPoolPolicy::new(
            None,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            H1CodecLimits::default(),
        )
        .unwrap(),
    );
    let request = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/xhttp/session")
        .body(())
        .unwrap();
    let mut reader =
        H1ReliableDownlinkReader::open(pool.clone(), request, CancellationToken::new()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let application = loop {
        match endpoint.take_application("session") {
            Ok(application) => break application,
            Err(RealityH2ReliableDownlinkRegistryError::ApplicationNotReady) => {
                assert!(Instant::now() < deadline, "H1 client handoff timed out");
                std::thread::yield_now();
            }
            Err(error) => panic!("unexpected H1 client handoff failure: {error}"),
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime
        .block_on(application.write_downlink(Bytes::from_static(b"abc")))
        .unwrap();
    let mut first = [0_u8; 3];
    reader.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"abc");

    wait_for_h1_responses(&pool, 2);

    let deadline = Instant::now() + Duration::from_secs(2);
    while endpoint.snapshot().completed_connections() == 0 {
        assert!(
            Instant::now() < deadline,
            "H1 streaming parent did not reach its fixed lifetime"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime
        .block_on(application.write_downlink(Bytes::from_static(b"def")))
        .unwrap();
    let mut recovered = [0_u8; 3];
    reader.read_exact(&mut recovered).unwrap();
    assert_eq!(&recovered, b"def");

    runtime.block_on(application.close()).unwrap();
    let mut eof = [0_u8; 1];
    assert_eq!(reader.read(&mut eof).unwrap(), 0);
    reader.close().unwrap();
    let client_report = pool.shutdown();
    assert_eq!(client_report.snapshot().live_connections(), 0);
    assert_eq!(client_report.snapshot().live_requests(), 0);
    let server_report = endpoint.shutdown().unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
}

#[test]
fn h1_packet_router_rejects_unsupported_mode_and_missing_runtime() {
    let auto = parse_xhttp_json(r#"{"path":"/xhttp/","mode":"auto"}"#).unwrap();
    assert_eq!(
        XhttpH1PacketApplicationRouter::spawn(&auto, CancellationToken::new()).unwrap_err(),
        XhttpH1ApplicationRouterBuildError::UnsupportedMode
    );

    let packet = parse_xhttp_json(r#"{"path":"/xhttp/","mode":"packet-up"}"#).unwrap();
    assert_eq!(
        XhttpH1PacketApplicationRouter::spawn(&packet, CancellationToken::new()).unwrap_err(),
        XhttpH1ApplicationRouterBuildError::RuntimeUnavailable
    );
}

#[test]
fn owned_tcp_endpoint_closes_transport_and_application_state_to_zero() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body", "scMaxEachPostBytes":32,
            "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let endpoint = XhttpH1PacketApplicationRouter::spawn_endpoint(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        &plan,
        server_policy(),
    )
    .unwrap();
    let mut client = std::net::TcpStream::connect(endpoint.local_address()).unwrap();
    client
        .write_all(
            b"POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload",
        )
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    let heads = response_heads(&response);

    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].status(), 200);
    assert_eq!(header(&heads[0], PACKET_ACK_HEADER_NAME), Some(&b"0"[..]));
    assert_eq!(endpoint.session_count(), 1);

    let report = endpoint.shutdown().unwrap();
    assert_eq!(report.live_sessions(), 0);
    let terminal = report.transport().snapshot();
    assert_eq!(terminal.live_workers(), 0);
    assert_eq!(terminal.live_connections(), 0);
    assert_eq!(terminal.live_requests(), 0);
}

#[test]
fn planned_h1_client_round_trips_through_owned_packet_endpoint() {
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body", "xPaddingBytes":"1-1",
            "scMaxEachPostBytes":32, "scMaxBufferedPosts":2
        }"#,
    )
    .unwrap();
    let endpoint = XhttpH1PacketApplicationRouter::spawn_endpoint(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        &plan,
        server_policy(),
    )
    .unwrap();
    let connector = TcpH1PacketConnector::new(endpoint.local_address());
    let pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        H1PacketPoolPolicy::new(
            Some(2),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            H1CodecLimits::default(),
        )
        .unwrap(),
    );
    let template = PacketRequestTemplate::from_xhttp(
        &plan,
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Http, "example.com").unwrap(),
        ResolvedPacketFetchHeaders::new(Vec::new()).unwrap(),
    )
    .unwrap();
    let mut driver = PlannedPacketHttpDriver::new(template, "session", FixedRandom, pool);
    let packet = PacketReady::new(Arc::new(PacketAckScope::new()), 7, b"payload".to_vec()).unwrap();

    let delivery = drive_packet_up(packet, &mut driver, &mut NoRetryWait).unwrap();
    assert_eq!(delivery.mode(), PacketDeliveryMode::ExactAck);
    assert_eq!(endpoint.session_count(), 1);
    let client_report = driver.pool().shutdown();
    assert_eq!(client_report.snapshot().live_connections(), 0);
    let server_report = endpoint.shutdown().unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
}
