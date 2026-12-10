// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use weneed_transport_core::PacketParent;
use weneed_transport_core::downlink::{DownlinkFrame, DownlinkFrameType, RELIABLE_DOWNLINK_PREFACE};

use super::super::accept_loop::{H1ServeOptions, connection_report, serve_h1_connection_observed};
use super::super::{
    H1ServerEndpoint, H1ServerPolicy, H1ServerRequest, H1ServerResponse, H1ServerResponseStream,
    H1ServerStreamEvent, H1ServerTimeouts,
};
use super::*;
use crate::xhttp_h1_client::H1PacketPoolPolicy;
use crate::xhttp_h1_client::asynchronous::{
    AsyncH1Pool, AsyncH1RequestIdentity, AsyncH1RequestRole,
};
use crate::xhttp_h1_codec::H1CodecLimits;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::{H1ClientDiagnosticEvent, H1ClientDiagnostics, H1ClientFailureKind, PlatformNetwork};

const TEST_BOUND: Duration = Duration::from_secs(5);
const SERVER_LIFETIME: Duration = Duration::from_millis(200);

fn short_server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        1,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            SERVER_LIFETIME,
            Duration::from_secs(1),
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

#[allow(
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "Keep bounded real endpoint setup, actual native read, full cleanup and source assertions together"
)]
fn run_real_stream(finish: bool) {
    let hello = DownlinkFrame::new(DownlinkFrameType::Hello, 0, Vec::new())
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(hello.len(), 16);
    let mut expected = RELIABLE_DOWNLINK_PREFACE.to_vec();
    expected.extend_from_slice(&hello);
    let (events, body) = H1ServerResponseStream::channel(4);
    events
        .try_send(H1ServerStreamEvent::Data(Bytes::from_static(
            &RELIABLE_DOWNLINK_PREFACE,
        )))
        .unwrap();
    events
        .try_send(H1ServerStreamEvent::Data(Bytes::from(hello)))
        .unwrap();
    events.try_send(H1ServerStreamEvent::Ready).unwrap();
    if finish {
        events.try_send(H1ServerStreamEvent::Finish).unwrap();
    }
    // The producer remains owned until the native read terminates. In the TTL
    // case, dropping the channel cannot impersonate the MaxLifetime branch.
    let body = Arc::new(Mutex::new(Some(body)));
    let handler = move |_request: H1ServerRequest| {
        let body = body.lock().unwrap().take().expect("one test request");
        async move { H1ServerResponse::streaming(200, Vec::new(), body) }
    };
    let server = H1ServerEndpoint::spawn(
        "127.0.0.1:0".parse().unwrap(),
        handler,
        short_server_policy(),
    )
    .unwrap();
    let server_sink = H1ServerConnectionDiagnostics::new(4).unwrap();
    server.set_connection_diagnostics(Arc::clone(&server_sink));
    let address = server.local_address();
    let client_sink = H1ClientDiagnostics::new(4).unwrap();
    let platform = PlatformNetwork::default().with_h1_diagnostics(Arc::clone(&client_sink));
    let client_policy = H1PacketPoolPolicy::new(
        Some(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(1),
        H1CodecLimits::default(),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (received, terminal, client_snapshot) = runtime.block_on(async move {
        tokio::time::timeout(TEST_BOUND, async move {
            let pool = AsyncH1Pool::new(
                address,
                None,
                platform,
                client_policy,
                CancellationToken::new(),
            );
            let request = Request::get(format!("http://{address}/diag/lifetime"))
                .body(())
                .unwrap();
            let mut response = pool
                .open_stream(
                    PacketParent::Existing,
                    request,
                    Duration::from_secs(1),
                    XhttpRequestCancellation::single(CancellationToken::new()),
                    None,
                    AsyncH1RequestIdentity {
                        diagnostic: None,
                        session: 1,
                        operation: 1,
                        attempt: 0,
                        role: AsyncH1RequestRole::Downlink,
                    },
                )
                .await
                .unwrap();
            let mut received = Vec::new();
            let mut buffer = [0_u8; 32];
            let terminal = loop {
                match response.body.read(&mut buffer).await {
                    Ok(0) => break Ok(()),
                    Ok(read) => received.extend_from_slice(&buffer[..read]),
                    Err(error) => break Err(error.kind()),
                }
            };
            drop(response);
            let snapshot = pool.shutdown().await.snapshot();
            (received, terminal, snapshot)
        })
        .await
        .expect("bounded real server/client test")
    });
    drop(runtime);
    drop(events);
    let server_report = server.shutdown().unwrap();
    let server_records = server_sink.take_report();
    let client_records = client_sink.take_report();

    assert_eq!(received, expected);
    assert_eq!(client_snapshot.live_connections(), 0);
    assert_eq!(client_snapshot.live_requests(), 0);
    assert_eq!(server_report.snapshot().live_connections(), 0);
    assert_eq!(server_report.snapshot().live_requests(), 0);
    assert_eq!(server_records.observed, 1);
    assert_eq!(server_records.dropped, 0);
    assert_eq!(server_records.records.len(), 1);
    assert_eq!(client_records.dropped, 0);
    let record = &server_records.records[0];
    assert_eq!(record.connection, 1);
    assert_eq!(record.local, Some(address));
    assert!(
        record
            .peer
            .is_some_and(|peer| peer.ip().is_loopback() && peer.port() != 0)
    );
    assert_eq!(record.last_request_target, "/diag/lifetime");
    assert!(!record.target_omitted);
    assert_eq!(record.requests, 1);
    assert!(record.bytes_read > 0);
    assert!(record.bytes_written > record.stream_body_wire_bytes);
    assert!(record.response_head_complete);
    assert!(!record.cancellation.forced);
    assert!(!record.cancellation.draining);
    let born = record.born.expect("H1 execution started");
    let deadline = record.lifetime_deadline.expect("H1 deadline exists");
    assert_eq!(deadline.duration_since(born), SERVER_LIFETIME);
    assert!(record.accepted_at <= born);

    if finish {
        assert!(terminal.is_ok());
        assert_eq!(record.end, Some(H1ServerConnectionEnd::ResponseClose));
        assert_eq!(
            record.phase,
            H1ServerConnectionDiagnosticPhase::ResponseComplete
        );
        assert_eq!(record.stream_body_wire_bytes, 41);
        assert!(record.chunked_completion.finish_seen);
        assert!(record.chunked_completion.zero_chunk_write_complete);
        assert!(record.chunked_completion.zero_chunk_flush_complete);
        assert_eq!(client_snapshot.early_closes(), 0);
        assert!(client_records.records.is_empty());
    } else {
        assert_eq!(terminal, Err(io::ErrorKind::UnexpectedEof));
        assert_eq!(record.end, Some(H1ServerConnectionEnd::MaxLifetime));
        assert_eq!(
            record.phase,
            H1ServerConnectionDiagnosticPhase::StreamWaitEvent
        );
        assert!(record.at >= deadline);
        assert_eq!(record.stream_body_wire_bytes, 36);
        assert!(!record.chunked_completion.finish_seen);
        assert!(!record.chunked_completion.zero_chunk_write_complete);
        assert!(!record.chunked_completion.zero_chunk_flush_complete);
        assert_eq!(client_snapshot.early_closes(), 1);
        assert_eq!(client_records.records.len(), 1);
        let H1ClientDiagnosticEvent::BodyFailure(failure) = &client_records.records[0].event else {
            panic!("expected original native body failure");
        };
        assert_eq!(failure.kind, H1ClientFailureKind::EarlyClose);
        assert_eq!(failure.body_wire_received, 36);
        assert_eq!(failure.body_decoded, 25);
        assert_eq!(failure.body_delivered, 25);
        assert_eq!(failure.decoder_state, Some("Size"));
        assert_eq!(failure.decoder_complete, Some(false));
        assert_eq!(failure.last_read_bytes, Some(0));
        assert_eq!(failure.physical_local, record.peer);
        assert_eq!(failure.physical_peer, record.local);
        assert_eq!(failure.request_at_failure.cancelled_mask, 0);
        assert!(!failure.deadline_expired);
    }
}

#[test]
fn real_server_lifetime_after_hello_retains_native_earlyclose() {
    run_real_stream(false);
}

#[test]
fn real_server_finish_flushes_zero_chunk_without_native_earlyclose() {
    run_real_stream(true);
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_pending_serve_has_unknown_end_and_no_duplicate_report() {
    let sink = H1ServerConnectionDiagnostics::new(2).unwrap();
    let forced = CancellationToken::new();
    let draining = CancellationToken::new();
    let diagnostic = sink.start(None, None, forced.clone(), draining.clone());
    let (_peer, io) = tokio::io::duplex(64);
    let handler = Arc::new(|_: H1ServerRequest| async {
        H1ServerResponse::new(200, Vec::new(), Vec::new(), false)
    });
    let mut serving = Box::pin(serve_h1_connection_observed(
        io,
        handler,
        H1ServeOptions {
            draining,
            forced,
            policy: short_server_policy(),
            peer: None,
            endpoint: None,
            observer: None,
            mtls_admission: None,
            diagnostic,
        },
    ));
    let pending = poll_fn(|context| Poll::Ready(serving.as_mut().poll(context).is_pending())).await;
    assert!(pending);
    drop(serving);
    let report = sink.take_report();
    assert_eq!(report.observed, 1);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].end, None);
    assert_eq!(
        report.records[0].phase,
        H1ServerConnectionDiagnosticPhase::RequestIdleRead
    );
    assert!(report.records[0].born.is_some());
    assert_eq!(report.records[0].requests, 0);
    assert!(sink.take_report().records.is_empty());
}

#[test]
fn diagnostic_target_and_event_storage_are_bounded() {
    assert!(H1ServerConnectionDiagnostics::new(0).is_err());
    assert!(H1ServerConnectionDiagnostics::new(8193).is_err());
    let sink = H1ServerConnectionDiagnostics::new(1).unwrap();
    for _ in 0..2 {
        let mut diagnostic = sink
            .start(
                None,
                None,
                CancellationToken::new(),
                CancellationToken::new(),
            )
            .unwrap();
        diagnostic.request_head(&"界".repeat(100));
        diagnostic.finish(connection_report(
            H1ServerConnectionEnd::PeerClosed,
            0,
            0,
            0,
        ));
        drop(diagnostic);
    }
    let report = sink.take_report();
    assert_eq!(report.observed, 2);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.records.len(), 1);
    assert!(report.records[0].target_omitted);
    assert_eq!(report.records[0].last_request_target.len(), 255);
    assert_eq!(report.records[0].last_request_target, "界".repeat(85));
    assert_eq!(
        report.records[0].end,
        Some(H1ServerConnectionEnd::PeerClosed)
    );
}
