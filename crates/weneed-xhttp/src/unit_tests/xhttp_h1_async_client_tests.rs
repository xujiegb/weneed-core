// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded real-loopback tests of native H1 pool and socket ownership.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use weneed_config_adapter::parse_native_config_json;
use weneed_transport_core::PacketReady;

use super::*;
use crate::xhttp_h1_codec::H1CodecLimits;
use crate::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketRequestPlanner, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection, ResolvedPacketFetchHeaders,
};

#[path = "xhttp_h1_async_queue_deadline_tests.rs"]
mod queue_deadline;

const REPEATS: u64 = 3;
const TEST_BUDGET: Duration = Duration::from_secs(5);
const HEADER_BUDGET: Duration = Duration::from_secs(10);
const WRITE_CHUNK_BYTES: usize = 256 * 1024;
const MAX_FILL_WRITES: usize = 256;
const BACKPRESSURE_OBSERVATION: Duration = Duration::from_millis(10);

struct OwnedServer<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> OwnedServer<T> {
    fn spawn(future: impl Future<Output = T> + Send + 'static) -> Self {
        Self {
            handle: Some(tokio::spawn(future)),
        }
    }

    async fn finish(mut self) -> T {
        let mut handle = self
            .handle
            .take()
            .expect("server handle was already joined");
        if let Ok(result) = tokio::time::timeout(TEST_BUDGET, &mut handle).await {
            result.expect("owned loopback server failed")
        } else {
            handle.abort();
            let _ = handle.await;
            panic!("owned loopback server exceeded its exit budget");
        }
    }
}

impl<T> Drop for OwnedServer<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(TEST_BUDGET, future)
        .await
        .expect("native H1 test step exceeded its budget")
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn listener(receive_buffer: Option<usize>) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if let Some(size) = receive_buffer {
        socket.set_recv_buffer_size(size)?;
    }
    socket.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
    socket.listen(16)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

fn pool(address: SocketAddr, limit: usize) -> (AsyncH1Pool, PlatformNetwork) {
    pool_with_platform(address, limit, PlatformNetwork::default())
}

fn pool_with_platform(
    address: SocketAddr,
    limit: usize,
    platform: PlatformNetwork,
) -> (AsyncH1Pool, PlatformNetwork) {
    let policy = H1PacketPoolPolicy::new(
        Some(limit),
        HEADER_BUDGET,
        Duration::from_secs(30),
        Duration::from_mins(1),
        Duration::from_secs(1),
        Duration::from_secs(2),
        H1CodecLimits::default(),
    )
    .unwrap();
    (
        AsyncH1Pool::new(
            address,
            None,
            platform.clone(),
            policy,
            CancellationToken::new(),
        ),
        platform,
    )
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 client/server exchange inline on a test runtime"
)] // Same bounded real body path, with an explicit failure sink.
async fn native_body_diagnostic_distinguishes_delivered_payload_from_complete_framing() {
    for round in 0..REPEATS {
        for (chunked, complete) in [(true, false), (true, true), (false, false)] {
            let listener = listener(None).unwrap();
            let address = listener.local_addr().unwrap();
            let sink = crate::H1ClientDiagnostics::new(2).unwrap();
            let platform = PlatformNetwork::default().with_h1_diagnostics(Arc::clone(&sink));
            let (pool, _) = pool_with_platform(address, 1, platform);
            let server = OwnedServer::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                read_head(&mut stream).await?;
                if chunked {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nABCDEFG\r\n").await?;
                    if complete {
                        stream.write_all(b"0\r\n\r\n").await?;
                    }
                } else {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nABCDEFG")
                        .await?;
                }
                stream.shutdown().await?;
                let mut tail = Vec::new();
                stream.read_to_end(&mut tail).await?;
                Ok::<_, io::Error>(tail)
            });
            let mut response = bounded(pool.open_stream(
                PacketParent::Existing,
                get(address),
                HEADER_BUDGET,
                cancellation(),
                None,
                identity(round, 17, AsyncH1RequestRole::Downlink),
            ))
            .await
            .unwrap();
            let mut bytes = [0; 1];
            for expected in b"ABCDEFG" {
                assert_eq!(bounded(response.body.read(&mut bytes)).await.unwrap(), 1);
                assert_eq!(bytes[0], *expected);
            }
            assert_eq!(response.body.body_bytes, 7);
            let terminal = bounded(response.body.read(&mut bytes)).await;
            if complete {
                assert_eq!(terminal.unwrap(), 0);
            } else {
                assert!(terminal.is_err());
            }
            let report = sink.take_report();
            assert_eq!(report.dropped, 0);
            assert_eq!(report.records.len(), usize::from(!complete));
            if !complete {
                let crate::H1ClientDiagnosticEvent::BodyFailure(failure) = &report.records[0].event
                else {
                    panic!("wrong diagnostic kind")
                };
                assert_eq!(failure.kind, H1ClientFailureKind::EarlyClose);
                assert_eq!(failure.role, "Downlink");
                assert_eq!(failure.session, round);
                assert_eq!(failure.operation, 17);
                assert_ne!(failure.pool, 0);
                assert!(failure.physical_connection.is_some());
                assert_eq!(failure.body_delivered, 7);
                assert_eq!(failure.body_decoded, 7);
                assert_eq!(failure.body_wire_received, if chunked { 12 } else { 7 });
                assert_eq!(failure.decoder_complete, chunked.then_some(false));
                assert_eq!(failure.last_read_bytes, Some(0));
                assert!(failure.last_read_started <= failure.last_read_returned);
                assert!(!failure.deadline_expired);
                assert_eq!(failure.request_at_failure.cancelled_mask, 0);
            }
            drop(response);
            assert_drained(&pool).await;
            assert_eq!(server.finish().await.unwrap(), [] as [u8; 0]);
        }
    }
}

fn cancellation() -> XhttpRequestCancellation {
    XhttpRequestCancellation::single(CancellationToken::new())
}

fn identity(session: u64, operation: u64, role: AsyncH1RequestRole) -> AsyncH1RequestIdentity {
    AsyncH1RequestIdentity {
        diagnostic: None,
        session,
        operation,
        attempt: 0,
        role,
    }
}

fn get(address: SocketAddr) -> Request<()> {
    Request::get(format!("http://{address}/stream"))
        .body(())
        .unwrap()
}

async fn read_head(stream: &mut AsyncTcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == H1CodecLimits::default().max_head_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "test head exceeded limit",
            ));
        }
        let mut byte = [0_u8; 1];
        if stream.read(&mut byte).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "test request head ended",
            ));
        }
        head.push(byte[0]);
    }
    Ok(head)
}

async fn read_packet(stream: &mut AsyncTcpStream) -> io::Result<Vec<u8>> {
    let head = read_head(stream).await?;
    let head = std::str::from_utf8(&head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "test request was not text"))?;
    let mut lengths = head.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then_some(value.trim())
    });
    let length = lengths
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|_| lengths.next().is_none())
        .filter(|length| *length <= H1CodecLimits::default().max_body_bytes())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "test content length was invalid",
            )
        })?;
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn assert_drained(pool: &AsyncH1Pool) {
    let report = bounded(pool.shutdown()).await;
    let snapshot = report.snapshot();
    assert_eq!(snapshot.lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(snapshot.live_connections(), 0);
    assert_eq!(snapshot.live_requests(), 0);
    assert_eq!(snapshot.connecting(), 0);
    assert_eq!(snapshot.queued_waiters(), 0);
    assert_eq!(
        pool.inner.slots.available_permits(),
        snapshot.connection_limit()
    );
}

#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 client/server exchange inline on a test runtime"
)] // Exercise the unchanged bounded native body future directly.
async fn read_body_exact(body: &mut AsyncH1Body, output: &mut [u8]) -> io::Result<()> {
    bounded(async {
        let mut offset = 0;
        while offset < output.len() {
            let count = body.read(&mut output[offset..]).await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "test response body ended",
                ));
            }
            offset += count;
        }
        Ok(())
    })
    .await
}

struct FixedRandom;

impl PacketRequestRandom for FixedRandom {
    fn sample_inclusive(&mut self, from: i32, _to: i32) -> Result<i32, PacketRequestRandomError> {
        Ok(from)
    }

    fn tokenish_padding(&mut self, length: usize) -> Result<String, PacketRequestRandomError> {
        Ok("A".repeat(length))
    }
}

fn packet(address: SocketAddr, sequence: u64, payload: &[u8]) -> PacketHttpRequest {
    let core = parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "proxy",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 80},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "transport": {
                    "type": "xhttp",
                    "settings": {"mode": "packet-up", "path": "/packet", "padding": {"bytes": 1}}
                },
                "security": {"type": "none"}
            }],
            "route": {"final": "proxy"}
        }"#,
    )
    .unwrap();
    let template = PacketRequestTemplate::from_xhttp(
        core.outbounds()[0].stream().unwrap().xhttp().unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Http, address.to_string()).unwrap(),
        ResolvedPacketFetchHeaders::new(vec![
            PacketHeader::new("User-Agent", b"native-pool-test".to_vec()).unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();
    let (_, attempt) =
        PacketReady::new(sequence, payload.to_vec())
            .unwrap()
            .begin();
    PacketRequestPlanner::new(template, "native-session", FixedRandom)
        .bind_request(&attempt)
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn native_pool_precancel_never_connects_on_real_loopback() {
    for round in 0..REPEATS {
        let listener = listener(None).unwrap();
        let (pool, platform) = pool(listener.local_addr().unwrap(), 1);
        let cancellation = cancellation();
        cancellation.first().cancel();
        let result = bounded(pool.acquire(
            PacketParent::Existing,
            cancellation,
            None,
            identity(round, 0, AsyncH1RequestRole::Packet),
        ))
        .await;
        assert!(matches!(result, Err(PacketPreflightFailure::Cancelled)));
        assert_eq!(pool.snapshot().connects(), 0);
        assert_eq!(pool.snapshot().queued_waiters(), 0);
        assert_eq!(platform.report().sockets_created(), 0);
        let mut accept = Box::pin(listener.accept());
        assert!(poll_once(accept.as_mut()).is_pending());
        drop(accept);
        assert_drained(&pool).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_pool_fifo_queue_cancel_returns_permit_without_stopping_siblings() {
    for round in 0..REPEATS {
        let listener = listener(None).unwrap();
        let (pool, platform) = pool(listener.local_addr().unwrap(), 1);
        let server = OwnedServer::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await?;
            Ok::<_, io::Error>(received)
        });
        let held = bounded(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 0, AsyncH1RequestRole::Packet),
        ))
        .await
        .unwrap();
        let connection = held.connection.as_ref().unwrap().id;
        let cancelled = cancellation();
        let mut first = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 1, AsyncH1RequestRole::Packet),
        ));
        let mut removed = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancelled.clone(),
            None,
            identity(round, 2, AsyncH1RequestRole::Packet),
        ));
        let mut last = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 3, AsyncH1RequestRole::Packet),
        ));
        assert!(poll_once(first.as_mut()).is_pending());
        assert!(poll_once(removed.as_mut()).is_pending());
        assert!(poll_once(last.as_mut()).is_pending());
        assert_eq!(pool.snapshot().queued_waiters(), 3);
        assert_eq!(pool.snapshot().live_connections(), 1);
        assert_eq!(pool.inner.slots.available_permits(), 0);
        cancelled.first().cancel();
        assert!(matches!(
            poll_once(removed.as_mut()),
            Poll::Ready(Err(PacketPreflightFailure::Cancelled))
        ));
        drop(removed);
        assert_eq!(pool.snapshot().queued_waiters(), 2);

        drop(held);
        assert!(
            poll_once(last.as_mut()).is_pending(),
            "FIFO tail bypassed its predecessor"
        );
        let first_lease = bounded(&mut first).await.unwrap();
        drop(first);
        assert_eq!(first_lease.connection.as_ref().unwrap().id, connection);
        assert!(poll_once(last.as_mut()).is_pending());
        drop(first_lease);
        let last_lease = bounded(&mut last).await.unwrap();
        drop(last);
        assert_eq!(last_lease.connection.as_ref().unwrap().id, connection);
        drop(last_lease);
        assert_eq!(pool.snapshot().queued_waiters(), 0);
        assert_eq!(pool.snapshot().connects(), 1);
        assert_eq!(platform.report().connects_completed(), 1);
        assert_drained(&pool).await;
        assert_eq!(server.finish().await.unwrap(), [] as [u8; 0]);
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 client/server exchange inline on a test runtime"
)] // Retain both native responses and their existing I/O buffers.
async fn native_response_head_cancel_keeps_another_live_response_exact() {
    for round in 0..REPEATS {
        let listener = listener(None).unwrap();
        let address = listener.local_addr().unwrap();
        let (pool, _) = pool(address, 2);
        let (head_seen, head_ready) = oneshot::channel();
        let server = OwnedServer::spawn(async move {
            let (mut stalled, _) = listener.accept().await?;
            read_head(&mut stalled).await?;
            let _ = head_seen.send(());
            let (mut sibling, _) = listener.accept().await?;
            read_head(&mut sibling).await?;
            sibling
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .await?;
            sibling.flush().await?;
            let mut stalled_tail = Vec::new();
            let mut sibling_tail = Vec::new();
            let (stalled_result, sibling_result) = tokio::join!(
                stalled.read_to_end(&mut stalled_tail),
                sibling.read_to_end(&mut sibling_tail),
            );
            stalled_result?;
            sibling_result?;
            Ok::<_, io::Error>((stalled_tail, sibling_tail))
        });
        let cancelled = cancellation();
        let mut pending = Box::pin(pool.open_stream(
            PacketParent::Existing,
            get(address),
            HEADER_BUDGET,
            cancelled.clone(),
            None,
            identity(round * 2, 0, AsyncH1RequestRole::Downlink),
        ));
        bounded(async {
            tokio::select! {
                result = &mut pending => panic!("stalled response completed before cancellation: {}", result.is_ok()),
                ready = head_ready => ready.expect("server did not observe the request head"),
            }
        })
        .await;
        let mut sibling = bounded(pool.open_stream(
            PacketParent::Existing,
            get(address),
            HEADER_BUDGET,
            cancellation(),
            None,
            identity(round * 2 + 1, 0, AsyncH1RequestRole::Downlink),
        ))
        .await
        .unwrap();
        let mut first = [0_u8; 2];
        read_body_exact(&mut sibling.body, &mut first)
            .await
            .unwrap();
        assert_eq!(&first, b"po");
        cancelled.first().cancel();
        assert!(matches!(
            bounded(&mut pending).await,
            Err(H1StreamingOpenError::Cancelled)
        ));
        drop(pending);
        let mut last = [0_u8; 2];
        read_body_exact(&mut sibling.body, &mut last).await.unwrap();
        assert_eq!(&last, b"ng");
        assert_eq!(bounded(sibling.body.read(&mut last)).await.unwrap(), 0);
        drop(sibling);
        assert_drained(&pool).await;
        let (stalled_tail, sibling_tail) = server.finish().await.unwrap();
        assert!(stalled_tail.is_empty() && sibling_tail.is_empty());
    }
}

async fn park_read_after_wire_progress(body: &mut AsyncH1Body, pool: &AsyncH1Pool, minimum: u64) {
    let mut output = [0_u8; 16];
    let mut read = Box::pin(body.read(&mut output));
    bounded(poll_fn(|context| match read.as_mut().poll(context) {
        Poll::Ready(result) => panic!("incomplete body unexpectedly delivered: {result:?}"),
        Poll::Pending if pool.snapshot().bytes_read() >= minimum => Poll::Ready(()),
        Poll::Pending => Poll::Pending,
    }))
    .await;
    drop(read);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 client/server exchange inline on a test runtime"
)] // Test partial native body state without a different buffer strategy.
async fn native_body_read_future_drop_preserves_partial_chunk_and_delivered_offset() {
    for round in 0..REPEATS {
        for chunked in [false, true] {
            let listener = listener(None).unwrap();
            let address = listener.local_addr().unwrap();
            let (pool, _) = pool(address, 1);
            let head: &'static [u8] = if chunked {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"
            };
            let prefix: &'static [u8] = if chunked { b"4\r" } else { b"" };
            let middle: &'static [u8] = if chunked { b"\nAB" } else { b"AB" };
            let tail: &'static [u8] = if chunked {
                b"CD\r\n3\r\nEFG\r\n0\r\n\r\n"
            } else {
                b"CDEFG"
            };
            let (middle_send, middle_wait) = oneshot::channel();
            let (tail_send, tail_wait) = oneshot::channel();
            let server = OwnedServer::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                read_head(&mut stream).await?;
                stream.write_all(head).await?;
                stream.write_all(prefix).await?;
                stream.flush().await?;
                middle_wait
                    .await
                    .map_err(|_| io::Error::other("middle gate dropped"))?;
                stream.write_all(middle).await?;
                stream.flush().await?;
                tail_wait
                    .await
                    .map_err(|_| io::Error::other("tail gate dropped"))?;
                stream.write_all(tail).await?;
                stream.flush().await?;
                let mut request_tail = Vec::new();
                stream.read_to_end(&mut request_tail).await?;
                Ok::<_, io::Error>(request_tail)
            });
            let mut response = bounded(pool.open_stream(
                PacketParent::Existing,
                get(address),
                HEADER_BUDGET,
                cancellation(),
                None,
                identity(round, u64::from(chunked), AsyncH1RequestRole::Downlink),
            ))
            .await
            .unwrap();
            park_read_after_wire_progress(
                &mut response.body,
                &pool,
                (head.len() + prefix.len()) as u64,
            )
            .await;
            middle_send.send(()).unwrap();
            let mut delivered = Vec::new();
            let mut byte = [0_u8; 1];
            for _ in 0..2 {
                assert_eq!(bounded(response.body.read(&mut byte)).await.unwrap(), 1);
                delivered.push(byte[0]);
            }
            assert_eq!(&delivered, b"AB");
            assert_eq!(
                response.body.body_bytes, 2,
                "delivered HTTP payload, including Chunked"
            );
            park_read_after_wire_progress(
                &mut response.body,
                &pool,
                (head.len() + prefix.len() + middle.len()) as u64,
            )
            .await;
            tail_send.send(()).unwrap();
            let mut chunk = [0_u8; 2];
            loop {
                let read = bounded(response.body.read(&mut chunk)).await.unwrap();
                if read == 0 {
                    break;
                }
                delivered.extend_from_slice(&chunk[..read]);
            }
            assert_eq!(&delivered, b"ABCDEFG");
            assert_eq!(
                response.body.body_bytes, 7,
                "cumulative delivery must survive partial reads"
            );
            drop(response);
            assert_drained(&pool).await;
            assert_eq!(server.finish().await.unwrap(), [] as [u8; 0]);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 client/server exchange inline on a test runtime"
)] // Keep the real commit/drain future and its bounded buffers unchanged.
async fn native_stage_expired_deadline_never_commits_and_reuses_the_unwritten_parent() {
    for round in 0..REPEATS {
        let listener = listener(None).unwrap();
        let address = listener.local_addr().unwrap();
        let (pool, platform) = pool(address, 1);
        let server = OwnedServer::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let received = read_packet(&mut stream).await?;
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(response.as_bytes()).await?;
            stream.flush().await?;
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).await?;
            Ok::<_, io::Error>((received, trailing))
        });
        let mut lease = bounded(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 6, AsyncH1RequestRole::Packet),
        ))
        .await
        .unwrap();
        let first_id = lease.connection.as_ref().unwrap().id;
        // Deterministic phase seam: acquisition completed on real TCP; the
        // stage sees an already-expired deadline without waiting on a timer.
        lease.outer_deadline = Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        assert!(matches!(
            lease.stage_packet(packet(address, 6, b"not submitted")),
            Err(PacketPreflightFailure::Unavailable)
        ));
        assert_eq!(pool.snapshot().requests(), 0);
        assert_eq!(pool.snapshot().bytes_written(), 0);
        assert_eq!(pool.snapshot().preflight_failures(), 1);
        let lease = bounded(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 7, AsyncH1RequestRole::Packet),
        ))
        .await
        .unwrap();
        assert_eq!(lease.connection.as_ref().unwrap().id, first_id);
        let exchange = lease.stage_packet(packet(address, 7, b"payload")).unwrap();
        assert_eq!(
            bounded(exchange.commit()).await,
            PacketCommittedOutcome::Response { status: 200 }
        );
        assert_eq!(platform.report().connects_completed(), 1);
        assert_drained(&pool).await;
        let (received, trailing) = server.finish().await.unwrap();
        assert_eq!(&received, b"payload");
        assert_eq!(trailing, [] as [u8; 0]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_socket_upload_backpressure_cancel_keeps_exact_written_prefix() {
    for round in 0..REPEATS {
        let listener = listener(Some(4096)).unwrap();
        let address = listener.local_addr().unwrap();
        let (pool, _) = pool(address, 1);
        let (peer_ready, peer_seen) = oneshot::channel();
        let (drain_send, drain_wait) = oneshot::channel();
        let server = OwnedServer::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            socket2::SockRef::from(&stream).set_recv_buffer_size(4096)?;
            let receive_buffer = socket2::SockRef::from(&stream).recv_buffer_size()?;
            let _ = peer_ready.send(receive_buffer);
            drain_wait
                .await
                .map_err(|_| io::Error::other("drain gate dropped"))?;
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await?;
            Ok::<_, io::Error>(received)
        });
        let cancelled = cancellation();
        let mut lease = bounded(pool.acquire(
            PacketParent::Existing,
            cancelled.clone(),
            None,
            identity(round, 0, AsyncH1RequestRole::Packet),
        ))
        .await
        .unwrap();
        let stream = lease.connection.as_ref().unwrap().stream.stream.connected_tcp_stream().unwrap();
        socket2::SockRef::from(stream)
            .set_send_buffer_size(4096)
            .unwrap();
        let send_buffer = socket2::SockRef::from(stream).send_buffer_size().unwrap();
        let receive_buffer = bounded(peer_seen).await.unwrap();
        assert!(send_buffer <= 65_536 && receive_buffer <= 65_536);
        assert!(WRITE_CHUNK_BYTES <= pool.inner.policy.codec().max_body_bytes());
        lease.begin_request();
        let payload = vec![0x5a_u8; WRITE_CHUNK_BYTES];
        // Establish a known nonempty prefix even on a platform whose first
        // large write becomes pending before reporting any accepted bytes.
        let prefix_bytes = 1024;
        bounded(lease.write(&payload[..prefix_bytes], Instant::now() + HEADER_BUDGET))
            .await
            .unwrap();
        let mut blocked = false;
        for _ in 0..MAX_FILL_WRITES {
            let mut write = Box::pin(lease.write(&payload, Instant::now() + HEADER_BUDGET));
            if let Ok(result) = tokio::time::timeout(BACKPRESSURE_OBSERVATION, &mut write).await {
                result.unwrap();
            } else {
                assert!(pool.snapshot().bytes_written() > 0);
                cancelled.first().cancel();
                assert!(matches!(
                    bounded(&mut write).await,
                    Err(H1CommittedFailure::Cancelled)
                ));
                blocked = true;
                break;
            }
        }
        let written = pool.snapshot().bytes_written();
        assert!(
            blocked,
            "bounded fixture never reached actual socket write backpressure"
        );
        assert!(written <= (MAX_FILL_WRITES * WRITE_CHUNK_BYTES + prefix_bytes) as u64);
        // This is a socket-writer unit qualification, not a large Packet POST:
        // per-write payload and production HTTP codec caps are unchanged.
        // After cancellation no further bytes are written; a fixture FIN lets
        // the peer drain precisely the prefix accepted before cancellation.
        drain_send.send(()).unwrap();
        bounded(lease.connection.as_mut().unwrap().stream.stream.shutdown())
            .await
            .unwrap();
        let received = server.finish().await.unwrap();
        assert_eq!(received.len() as u64, written);
        assert!(received.iter().all(|byte| *byte == 0x5a));
        drop(lease);
        assert_drained(&pool).await;
    }
}

// Caller-supplied deadlines for the existing native wait primitives. No
// product default or fixture retry count is changed by these qualifications.
const ACTUAL_WAIT_DEADLINE: Duration = Duration::from_millis(250);

#[cfg(windows)]
fn pending_non_listener() -> (socket2::Socket, SocketAddr) {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let address = socket.local_addr().unwrap().as_socket().unwrap();
    (socket, address) // Deliberately no listen: one owned target, no filler loop.
}

#[cfg(windows)]
fn assert_pending_connect_terminal(
    pool: &AsyncH1Pool,
    platform: &PlatformNetwork,
    identity: &AsyncH1RequestIdentity,
    cancelled: bool,
) {
    use crate::platform_network::{
        NativeH1ConnectResult, NativeH1ConnectRole, NativeH1ConnectStage,
    };

    let report = platform.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 0);
    assert_eq!(report.failures(), 1);
    let role = platform.experimental_native_h1_connect_snapshot().roles
        [NativeH1ConnectRole::Packet.index()];
    assert_eq!(role.started, 1);
    assert_eq!(role.active, 0);
    assert_eq!(role.completed, 0);
    assert_eq!(role.terminal_count(), 1);
    assert_eq!(role.finish_tokio.cancelled, usize::from(cancelled));
    assert_eq!(role.finish_tokio.errors, usize::from(!cancelled));
    assert_eq!(role.finish_tokio.dropped, 0);
    let events = platform.experimental_take_native_h1_connect_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].session, identity.session);
    assert_eq!(events[0].operation, identity.operation);
    assert_eq!(events[0].attempt, identity.attempt);
    assert_eq!(events[0].platform_attempt_id, Some(1));
    assert_eq!(events[0].role, NativeH1ConnectRole::Packet);
    assert_eq!(events[0].stage, NativeH1ConnectStage::FinishTokio);
    assert_eq!(
        events[0].result,
        if cancelled {
            NativeH1ConnectResult::Cancelled
        } else {
            NativeH1ConnectResult::Error(PlatformNetworkError::DeadlineExceeded)
        }
    );
    assert_eq!(
        platform.experimental_failure_snapshot(),
        vec![(
            "finish_tokio",
            if cancelled {
                "cancelled"
            } else {
                "deadline_exceeded"
            },
            1
        )]
    );
    let snapshot = pool.snapshot();
    assert_eq!(snapshot.connect_failures(), 1);
    assert_eq!(snapshot.cancellations(), u64::from(cancelled));
    assert_eq!(snapshot.deadline_expiries(), u64::from(!cancelled));
    assert_eq!(snapshot.requests(), 0);
    assert_eq!(snapshot.bytes_written(), 0);
}

#[cfg(windows)]
async fn native_pending_connect_case(round: u64, cancel: bool) {
    let (target, address) = pending_non_listener();
    let (pool, platform) = pool(address, 1);
    platform.experimental_set_native_h1_connect_trace_capacity(1);
    let mut pending = platform.observe_next_native_h1_writable_pending();
    let cancellation = cancellation();
    let request_identity = identity(round, u64::from(cancel), AsyncH1RequestRole::Packet);
    let started = Instant::now();
    let deadline = started + ACTUAL_WAIT_DEADLINE;
    let mut acquire = Box::pin(pool.acquire(
        PacketParent::Existing,
        cancellation.clone(),
        Some(deadline),
        request_identity.clone(),
    ));
    let first = poll_once(acquire.as_mut());
    let first_pending = first.is_pending();
    let observed = pending.try_recv();
    let before = pool.snapshot();
    let before_platform = platform.report();
    let before_role = platform.experimental_native_h1_connect_snapshot().roles
        [crate::platform_network::NativeH1ConnectRole::Packet.index()];
    let mut cancel_invoked = None;
    let result = match first {
        Poll::Ready(result) => Some(Ok(result.map(drop))),
        Poll::Pending if observed.is_ok() => {
            if cancel {
                cancel_invoked = Some(Instant::now());
                cancellation.first().cancel();
            }
            Some(
                tokio::time::timeout(TEST_BUDGET, &mut acquire)
                    .await
                    .map(|result| result.map(drop)),
            )
        }
        Poll::Pending => None, // Missing source witness is a fixture failure, never zero.
    };
    let finished = Instant::now();
    drop(acquire);
    assert_drained(&pool).await;
    drop(target);
    let rebound = std::net::TcpListener::bind(address).map(drop);
    let pending_ns = observed
        .as_ref()
        .ok()
        .and_then(|witness| witness.polled_at.checked_duration_since(started))
        .map(|duration| duration.as_nanos());
    let cancel_ns = cancel_invoked
        .and_then(|at| at.checked_duration_since(started))
        .map(|duration| duration.as_nanos());
    eprintln!(
        "H1_NATIVE_WRITABLE_PENDING round={round} cancel={cancel} first_pending={first_pending} observed={observed:?} budget_ms={} pending_ns={pending_ns:?} cancel_invoked_ns={cancel_ns:?} returned_ns={} result={result:?} before={before:?} platform_before={before_platform:?} role_before={before_role:?} after={:?} platform_after={:?} rebound={rebound:?}",
        ACTUAL_WAIT_DEADLINE.as_millis(),
        finished.duration_since(started).as_nanos(),
        pool.snapshot(),
        platform.report(),
    );
    rebound.unwrap();
    assert!(
        first_pending,
        "native connect completed before actual writable Pending"
    );
    let witness =
        observed.expect("actual writable poll never returned Pending; no fallback authorized");
    assert_eq!(witness.deadline, deadline);
    assert!(witness.polled_at >= started && witness.polled_at < deadline);
    assert_eq!(before.connecting(), 1);
    assert_eq!(before.leased_connections(), 0);
    assert_eq!(before_platform.connects_started(), 1);
    assert_eq!(before_platform.connects_completed(), 0);
    assert_eq!(before_role.active, 1);
    if cancel {
        assert!(cancel_invoked.unwrap() >= witness.polled_at);
        assert!(
            finished < deadline,
            "connect cancellation waited for the original deadline"
        );
        assert!(matches!(
            result,
            Some(Ok(Err(PacketPreflightFailure::Cancelled)))
        ));
    } else {
        assert!(finished >= deadline, "native connect deadline fired early");
        assert!(!cancellation.is_cancelled());
        assert!(matches!(
            result,
            Some(Ok(Err(PacketPreflightFailure::Unavailable)))
        ));
    }
    assert_pending_connect_terminal(&pool, &platform, &request_identity, cancel);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
async fn native_pool_actual_writable_pending_cancel_reclaims_connect_permit() {
    for round in 0..REPEATS {
        native_pending_connect_case(round, true).await;
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
async fn native_pool_actual_writable_pending_deadline_reclaims_connect_permit() {
    for round in 0..REPEATS {
        native_pending_connect_case(round, false).await;
    }
}

#[derive(Debug)]
struct DeadlineFill {
    calls: usize,
    before_last_write: u64,
    outcome: Result<(), H1CommittedFailure>,
    observation: NativeWriteWaitObservation,
}

async fn fill_until_native_write_deadline(
    lease: &mut AsyncH1Lease,
    pool: &AsyncH1Pool,
    payload: &[u8],
    deadline: Instant,
) -> DeadlineFill {
    let mut result = DeadlineFill {
        calls: 0,
        before_last_write: pool.snapshot().bytes_written(),
        outcome: Ok(()),
        observation: NativeWriteWaitObservation::default(),
    };
    for call in 0..MAX_FILL_WRITES {
        let observation = Arc::new(Mutex::new(NativeWriteWaitObservation::default()));
        lease.write_wait_observation = Some(Arc::clone(&observation));
        result.calls = call + 1;
        result.before_last_write = pool.snapshot().bytes_written();
        result.outcome = lease.write(payload, deadline).await;
        result.observation = *observation.lock().unwrap();
        if result.outcome.is_err() {
            break;
        }
    }
    result // All writes succeeding is an explicit finite-cap fixture failure.
}

#[tokio::test(flavor = "current_thread")]
async fn native_socket_upload_backpressure_deadline_keeps_exact_written_prefix() {
    for round in 0..REPEATS {
        let listener = listener(Some(4096)).unwrap();
        let address = listener.local_addr().unwrap();
        let (pool, platform) = pool(address, 1);
        let (peer_ready, peer_seen) = oneshot::channel();
        let (drain_send, drain_wait) = oneshot::channel();
        let server = OwnedServer::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            socket2::SockRef::from(&stream).set_recv_buffer_size(4096)?;
            let receive_buffer = socket2::SockRef::from(&stream).recv_buffer_size()?;
            let _ = peer_ready.send(receive_buffer);
            drain_wait
                .await
                .map_err(|_| io::Error::other("drain gate dropped"))?;
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await?;
            Ok::<_, io::Error>(received)
        });
        let cancellation = cancellation();
        let mut lease = bounded(pool.acquire(
            PacketParent::Existing,
            cancellation.clone(),
            None,
            identity(round, 0, AsyncH1RequestRole::Packet),
        ))
        .await
        .unwrap();
        let stream = lease.connection.as_ref().unwrap().stream.stream.connected_tcp_stream().unwrap();
        socket2::SockRef::from(stream)
            .set_send_buffer_size(4096)
            .unwrap();
        let send_buffer = socket2::SockRef::from(stream).send_buffer_size().unwrap();
        let receive_buffer = bounded(peer_seen).await.unwrap();
        assert!(send_buffer <= 65_536 && receive_buffer <= 65_536);
        assert!(WRITE_CHUNK_BYTES <= pool.inner.policy.codec().max_body_bytes());
        lease.begin_request();
        let payload = vec![0x5a_u8; WRITE_CHUNK_BYTES];
        let prefix_bytes = 1024;
        bounded(lease.write(&payload[..prefix_bytes], Instant::now() + HEADER_BUDGET))
            .await
            .unwrap();
        let started = Instant::now();
        let deadline = started + ACTUAL_WAIT_DEADLINE;
        let fill = tokio::time::timeout(
            TEST_BUDGET,
            fill_until_native_write_deadline(&mut lease, &pool, &payload, deadline),
        )
        .await;
        let finished = Instant::now();
        let written = pool.snapshot().bytes_written();
        drain_send.send(()).unwrap();
        let fin = bounded(lease.connection.as_mut().unwrap().stream.stream.shutdown()).await;
        let received = server.finish().await;
        drop(lease);
        assert_drained(&pool).await;
        let rebound = std::net::TcpListener::bind(address).map(drop);
        eprintln!(
            "H1_NATIVE_UPLOAD_WRITE_DEADLINE round={round} budget_ms={} elapsed_ns={} send_buffer={send_buffer} receive_buffer={receive_buffer} fill={fill:?} accepted_total={written} received={:?} fin={fin:?} after={:?} platform={:?} rebound={rebound:?}",
            ACTUAL_WAIT_DEADLINE.as_millis(),
            finished.duration_since(started).as_nanos(),
            received.as_ref().map(Vec::len),
            pool.snapshot(),
            platform.report(),
        );
        rebound.unwrap();
        fin.unwrap();
        let fill = fill.expect("native write deadline did not terminate inside its safety guard");
        assert!(matches!(fill.outcome, Err(H1CommittedFailure::Deadline)));
        assert!(fill.calls <= MAX_FILL_WRITES);
        assert!(finished >= deadline);
        assert!(!cancellation.is_cancelled());
        let pending = fill
            .observation
            .pending
            .expect("final write never returned Pending");
        let selected = fill
            .observation
            .deadline_selected
            .expect("deadline did not win the real backpressured write select");
        assert!(pending >= started && pending < deadline);
        assert!(selected >= deadline && selected <= finished);
        assert_eq!(
            fill.observation.deadline_offset.map(|count| count as u64),
            Some(written - fill.before_last_write)
        );
        assert!(
            fill.observation.pending_offset.unwrap() <= fill.observation.deadline_offset.unwrap()
        );
        assert!(fill.observation.deadline_offset.unwrap() < WRITE_CHUNK_BYTES);
        assert!(written >= prefix_bytes as u64);
        assert!(written <= (MAX_FILL_WRITES * WRITE_CHUNK_BYTES + prefix_bytes) as u64);
        let received = received.unwrap();
        assert_eq!(received.len() as u64, written);
        assert!(received.iter().all(|byte| *byte == 0x5a));
        assert_eq!(pool.snapshot().bytes_written(), written);
        assert_eq!(platform.report().connects_completed(), 1);
        assert_eq!(platform.report().failures(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5e_xhttp_h1_async_client_tfo_roundtrip_and_keep_alive_reuse() {
    let listener = listener(None).unwrap();
    let address = listener.local_addr().unwrap();
    let platform = PlatformNetwork::default().with_outbound_dial(
        crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..Default::default()
        },
    );
    let (pool, platform) = pool_with_platform(address, 1, platform);

    let server = OwnedServer::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let head1 = read_head(&mut stream).await?;
        assert!(head1.starts_with(b"GET "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\nTFO-H1-FIRST")
            .await?;
        stream.flush().await?;

        let head2 = read_head(&mut stream).await?;
        assert!(head2.starts_with(b"GET "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nTFO-H1-SECOND")
            .await?;
        stream.flush().await?;
        stream.shutdown().await?;
        Ok::<_, io::Error>(())
    });

    // First request sends HTTP/1.1 request bytes directly inside OS TFO SYN+data on Windows.
    let mut response1 = Box::pin(bounded(pool.open_stream(
        PacketParent::Existing,
        get(address),
        HEADER_BUDGET,
        cancellation(),
        None,
        identity(1, 1, AsyncH1RequestRole::Downlink),
    )))
    .await
    .unwrap();
    let used_tfo_syn_data = response1
        .body
        .lease
        .as_ref()
        .and_then(|lease| lease.connection.as_ref())
        .is_some_and(|conn| conn.stream.stream.used_tfo_syn_data());
    #[cfg(windows)]
    assert!(
        used_tfo_syn_data,
        "expected XHTTP H1 async client first request to transmit via Windows ConnectEx TFO SYN+data"
    );
    #[cfg(not(windows))]
    let _ = used_tfo_syn_data;

    let mut body1 = Vec::new();
    let mut buf = [0_u8; 64];
    loop {
        let n = Box::pin(bounded(response1.body.read(&mut buf)))
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        body1.extend_from_slice(&buf[..n]);
    }
    assert_eq!(body1, b"TFO-H1-FIRST");
    drop(response1);

    // Second request reuses the keep-alive TFO-established connection from idle.
    let mut response2 = Box::pin(bounded(pool.open_stream(
        PacketParent::Existing,
        get(address),
        HEADER_BUDGET,
        cancellation(),
        None,
        identity(1, 2, AsyncH1RequestRole::Downlink),
    )))
    .await
    .unwrap();
    let mut body2 = Vec::new();
    loop {
        let n = Box::pin(bounded(response2.body.read(&mut buf)))
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        body2.extend_from_slice(&buf[..n]);
    }
    assert_eq!(body2, b"TFO-H1-SECOND");
    drop(response2);

    assert_eq!(pool.snapshot().connects(), 1);
    assert_eq!(pool.snapshot().reuses(), 1);
    assert_eq!(platform.report().connects_completed(), 1);
    assert_eq!(platform.report().failures(), 0);
    assert_drained(&pool).await;
    server.finish().await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5e_xhttp_h1_unconnected_tfo_lease_drop_does_not_park_pending_in_idle() {
    let listener = listener(None).unwrap();
    let address = listener.local_addr().unwrap();
    let platform = PlatformNetwork::default().with_outbound_dial(
        crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..Default::default()
        },
    );
    let (pool, _platform) = pool_with_platform(address, 1, platform);

    let lease = bounded(pool.acquire(
        PacketParent::Existing,
        cancellation(),
        None,
        identity(2, 1, AsyncH1RequestRole::Packet),
    ))
    .await
    .unwrap();
    assert!(
        lease
            .connection
            .as_ref()
            .unwrap()
            .stream
            .stream
            .connected_tcp_stream()
            .is_none(),
        "deferred TFO lease must remain unconnected until first write"
    );
    drop(lease);
    assert_eq!(
        pool.snapshot().idle_connections(),
        0,
        "unconnected deferred TFO socket must be retired instead of parked in idle"
    );
    assert_drained(&pool).await;
}
