// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::pin::Pin;
use tokio::io::ReadBuf;

struct CapturedIo {
    inner: tokio::io::DuplexStream,
    sent: Arc<Mutex<Vec<u8>>>,
    written: Arc<Notify>,
}

impl AsyncRead for CapturedIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for CapturedIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            let mut sent = this.sent.lock().unwrap();
            assert!(sent.len() + count <= 64 * 1024, "bounded fixture wire capture");
            sent.extend_from_slice(&bytes[..count]);
            this.written.notify_waiters();
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn peer(server: tokio::io::DuplexStream, eof: oneshot::Sender<()>) -> Vec<u32> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(1);
    let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    let mut accepted = vec![request.body().stream_id().as_u32()];
    let response = respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    let body_task = tokio::spawn(async move {
        let mut body = request.into_body();
        while let Some(data) = body.data().await {
            let data = data.unwrap();
            assert!(data.is_empty(), "fixture has no request payload");
            body.flow_control().release_capacity(data.len()).unwrap();
        }
        let _ = eof.send(());
    });
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request.unwrap();
        accepted.push(request.body().stream_id().as_u32());
        respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    }
    body_task.await.unwrap();
    drop(response);
    accepted
}

fn frame_order(bytes: &[u8], old: u32, new: u32) -> (usize, usize) {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert!(bytes.starts_with(PREFACE));
    let mut cursor = PREFACE.len();
    let mut frames = Vec::new();
    while cursor < bytes.len() {
        assert!(cursor + 9 <= bytes.len());
        let length = (usize::from(bytes[cursor]) << 16) | (usize::from(bytes[cursor + 1]) << 8) | usize::from(bytes[cursor + 2]);
        assert!(cursor + 9 + length <= bytes.len());
        let stream = u32::from_be_bytes(bytes[cursor + 5..cursor + 9].try_into().unwrap()) & 0x7fff_ffff;
        frames.push((bytes[cursor + 3], bytes[cursor + 4], stream));
        cursor += 9 + length;
    }
    let end = frames.iter().position(|&(kind, flags, stream)| kind == 0 && flags & 1 != 0 && stream == old).unwrap();
    let headers = frames.iter().position(|&(kind, _, stream)| kind == 1 && stream == new).unwrap();
    (end, headers)
}

async fn check_order(queued: bool) {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (eof_tx, eof_rx) = oneshot::channel();
    let server_task = tokio::spawn(peer(server, eof_tx));
    let (sender, connection) = h2::client::handshake(CapturedIo { inner: client, sent: Arc::clone(&sent), written: Arc::new(Notify::new()) }).await.unwrap();
    let client_task = tokio::spawn(connection);
    let mut first_sender = sender.ready().await.unwrap();
    let (first, mut upload) = first_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/old228").body(()).unwrap(), false).unwrap();
    let old = first.stream_id().as_u32();
    let response = first.await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.body().is_end_stream());
    assert_eq!(first_sender.current_max_send_streams(), 1);
    let mut second_sender = first_sender.clone().ready().await.unwrap();
    if !queued {
        upload.send_data(Bytes::new(), true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), eof_rx).await.unwrap().unwrap();
    }
    let (second, second_body) = second_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/new228").body(()).unwrap(), true).unwrap();
    let new = second.stream_id().as_u32();
    if queued {
        assert!(second_sender.poll_ready(&mut Context::from_waker(Waker::noop())).is_pending());
        // No await between the queued replacement and the original End: the
        // current-thread driver cannot poll in this controlled interval.
        upload.send_data(Bytes::new(), true).unwrap();
    }
    let second_result = tokio::time::timeout(Duration::from_secs(2), second).await.unwrap();
    let status = second_result.as_ref().ok().map(http::Response::status);
    let reason = second_result.as_ref().err().and_then(h2::Error::reason);
    drop(second_result);
    drop((second_body, response, upload, second_sender, first_sender));
    tokio::time::timeout(Duration::from_secs(2), client_task).await.unwrap().unwrap().unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), server_task).await.unwrap().unwrap();
    let (end, headers) = frame_order(&sent.lock().unwrap(), old, new);
    println!("END_ORDER_CONTROL|queued={queued}|peer_limit=1|old={old}|new={new}|end_frame={end}|new_headers_frame={headers}|status={status:?}|reason={reason:?}|accepted={accepted:?}|drivers_joined=true");
    assert!(end < headers, "NEW_HEADERS_OVERTOOK_QUEUED_END");
    assert_eq!(status, Some(http::StatusCode::OK), "REPLACEMENT_REFUSED_AFTER_QUEUED_END");
    assert_eq!(accepted, [old, new]);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded cap1 memory-duplex wire-order control, not C1000"]
async fn peer_consumed_end_before_replacement() {
    check_order(false).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded cap1 queued-open diagnostic, no dependency changes"]
async fn queued_replacement_preserves_end_before_headers() {
    check_order(true).await;
}

#[derive(Default)]
struct PeerPollGate {
    held: AtomicBool,
    wake: Mutex<Option<Waker>>,
}

impl PeerPollGate {
    fn blocked(&self, cx: &Context<'_>) -> bool {
        if !self.held.load(Ordering::Acquire) { return false }
        *self.wake.lock().unwrap() = Some(cx.waker().clone());
        self.held.load(Ordering::Acquire)
    }
    fn release(&self) {
        self.held.store(false, Ordering::Release);
        let wake = self.wake.lock().unwrap().take();
        if let Some(wake) = wake { wake.wake(); }
    }
}

async fn early_response_peer(
    server: CapturedIo,
    gate: Arc<PeerPollGate>,
    body_tx: oneshot::Sender<h2::RecvStream>,
    reset_capacity: usize,
    prefill: bool,
) -> Vec<u32> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(1);
    builder.max_concurrent_reset_streams(reset_capacity);
    let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
    let mut accepted = Vec::new();
    if prefill {
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        accepted.push(request.body().stream_id().as_u32());
        respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
        drop((request, respond));
    }
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    accepted.push(request.body().stream_id().as_u32());
    respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    drop(respond);
    body_tx.send(request.into_body()).unwrap();
    loop {
        let next = std::future::poll_fn(|cx| {
            if gate.blocked(cx) { Poll::Pending } else { connection.poll_accept(cx) }
        }).await;
        let Some(request) = next else { break };
        let (request, mut respond) = request.unwrap();
        accepted.push(request.body().stream_id().as_u32());
        respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    }
    accepted
}

fn has_headers(bytes: &[u8], wanted: u32) -> bool {
    let mut cursor = 24;
    while cursor + 9 <= bytes.len() {
        let length = (usize::from(bytes[cursor]) << 16) | (usize::from(bytes[cursor + 1]) << 8) | usize::from(bytes[cursor + 2]);
        if cursor + 9 + length > bytes.len() { break }
        let stream = u32::from_be_bytes(bytes[cursor + 5..cursor + 9].try_into().unwrap()) & 0x7fff_ffff;
        if bytes[cursor + 3] == 1 && stream == wanted { return true }
        cursor += 9 + length;
    }
    false
}

fn server_resets(bytes: &[u8]) -> Vec<(u32, u32)> {
    let mut cursor = 0;
    let mut resets = Vec::new();
    while cursor < bytes.len() {
        assert!(cursor + 9 <= bytes.len());
        let length = (usize::from(bytes[cursor]) << 16) | (usize::from(bytes[cursor + 1]) << 8) | usize::from(bytes[cursor + 2]);
        assert!(cursor + 9 + length <= bytes.len());
        if bytes[cursor + 3] == 3 {
            assert_eq!(length, 4);
            resets.push((u32::from_be_bytes(bytes[cursor + 5..cursor + 9].try_into().unwrap()) & 0x7fff_ffff, u32::from_be_bytes(bytes[cursor + 9..cursor + 13].try_into().unwrap())));
        }
        cursor += 9 + length;
    }
    resets
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded scheduled NO_ERROR reset/receive-slot control, no injected REFUSED_STREAM"]
async fn request_end_releases_receive_slot_while_no_error_reset_is_pending() {
    check_reset_retention(50, false).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded zero reset-retention receive-slot regression"]
async fn zero_reset_retention_preserves_receive_slot_after_request_end() {
    check_reset_retention(0, false).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded full nonzero reset-retention receive-slot regression"]
async fn full_reset_retention_preserves_receive_slot_after_request_end() {
    check_reset_retention(1, true).await;
}

async fn check_reset_retention(reset_capacity: usize, prefill: bool) {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let returned = Arc::new(Mutex::new(Vec::new()));
    let peer_written = Arc::new(Notify::new());
    let written = Arc::new(Notify::new());
    let gate = Arc::new(PeerPollGate::default());
    let (body_tx, body_rx) = oneshot::channel();
    let peer = tokio::spawn(early_response_peer(CapturedIo { inner: server, sent: Arc::clone(&returned), written: Arc::clone(&peer_written) }, Arc::clone(&gate), body_tx, reset_capacity, prefill));
    let (sender, connection) = h2::client::handshake(CapturedIo { inner: client, sent: Arc::clone(&sent), written: Arc::clone(&written) }).await.unwrap();
    let client_task = tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let mut expected = Vec::new();
    if prefill {
        let (first, first_body) = sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/prefill240").body(()).unwrap(), false).unwrap();
        let id = first.stream_id().as_u32();
        let response = tokio::time::timeout(Duration::from_secs(2), first).await.unwrap().unwrap();
        assert_eq!(response.status(), 200);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let change = peer_written.notified();
                tokio::pin!(change);
                change.as_mut().enable();
                if server_resets(&returned.lock().unwrap()).contains(&(id, 0)) { break; }
                change.await;
            }
        }).await.unwrap();
        drop((response, first_body));
        expected.push(id);
    }
    let (first, mut upload) = sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/early229").body(()).unwrap(), false).unwrap();
    let old = first.stream_id().as_u32();
    let peer_body = body_rx.await.unwrap();
    let response = first.await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.body().is_end_stream());
    assert_eq!(sender.current_max_send_streams(), 1);
    // Pause the real peer driver after its response EOS was received. Dropping
    // its still-open request receiver schedules the library's own NO_ERROR;
    // this test never asks either side to emit REFUSED_STREAM.
    gate.held.store(true, Ordering::Release);
    drop(peer_body);
    upload.send_data(Bytes::new(), true).unwrap();
    let mut second_sender = sender.clone().ready().await.unwrap();
    let (second, second_body) = second_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/reuse229").body(()).unwrap(), true).unwrap();
    let new = second.stream_id().as_u32();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let change = written.notified();
            tokio::pin!(change);
            change.as_mut().enable();
            if has_headers(&sent.lock().unwrap(), new) { break }
            change.await;
        }
    }).await.unwrap();
    gate.release();
    let outcome = tokio::time::timeout(Duration::from_secs(2), second).await.unwrap();
    let status = outcome.as_ref().ok().map(http::Response::status);
    let reason = outcome.as_ref().err().and_then(h2::Error::reason);
    let remote_reset = outcome.as_ref().err().is_some_and(|e| e.is_remote() && e.is_reset());
    drop((outcome, second_body, response, upload, second_sender, sender));
    tokio::time::timeout(Duration::from_secs(2), client_task).await.unwrap().unwrap().unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), peer).await.unwrap().unwrap();
    let (end, headers) = frame_order(&sent.lock().unwrap(), old, new);
    let resets = server_resets(&returned.lock().unwrap());
    println!("RECV_RETENTION240|reset_capacity={reset_capacity}|prefill={prefill}|old={old}|new={new}|end_frame={end}|new_headers_frame={headers}|status={status:?}|reason={reason:?}|remote_reset={remote_reset}|peer_resets={resets:?}|accepted={accepted:?}|drivers_joined=true");
    assert!(end < headers, "client END must precede replacement HEADERS on wire");
    assert!(resets.contains(&(old, 0)), "the original scheduled NO_ERROR reset must still be sent");
    assert_eq!(status, Some(http::StatusCode::OK), "RECEIVE_SLOT_HELD_BY_PENDING_NO_ERROR_RESET");
    expected.extend([old, new]);
    assert_eq!(accepted, expected);
}

fn has_request_end(bytes: &[u8], wanted: u32) -> bool {
    let mut cursor = 24;
    while cursor + 9 <= bytes.len() {
        let length = (usize::from(bytes[cursor]) << 16)
            | (usize::from(bytes[cursor + 1]) << 8)
            | usize::from(bytes[cursor + 2]);
        if cursor + 9 + length > bytes.len() { break }
        let stream = u32::from_be_bytes(bytes[cursor + 5..cursor + 9].try_into().unwrap()) & 0x7fff_ffff;
        if bytes[cursor + 3] == 0 && bytes[cursor + 4] & 1 != 0 && stream == wanted { return true }
        cursor += 9 + length;
    }
    false
}

struct ReceivedIo {
    inner: CapturedIo,
    received: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for ReceivedIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        if let Poll::Ready(Ok(())) = result {
            let mut received = this.received.lock().unwrap();
            let bytes = &buffer.filled()[before..];
            assert!(received.len() + bytes.len() <= 64 * 1024, "bounded received frame capture");
            received.extend_from_slice(bytes);
        }
        result
    }
}

impl AsyncWrite for ReceivedIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn queued_response_peer(io: ReceivedIo, end_polled: oneshot::Sender<()>) -> Vec<u32> {
    let received = Arc::clone(&io.received);
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(1);
    let mut connection = builder.handshake::<_, Bytes>(io).await.unwrap();
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    let old = request.body().stream_id().as_u32();
    let mut accepted = vec![old];
    let mut response = respond.send_response(http::Response::builder().status(200).body(()).unwrap(), false).unwrap();
    response.send_data(Bytes::from_static(b"ok"), true).unwrap();
    // The response exceeds the client's one-byte stream window. Dropping all
    // application handles schedules the ordinary NO_ERROR while DATA remains.
    drop((request, respond, response));
    let mut end_polled = Some(end_polled);
    loop {
        let next = std::future::poll_fn(|cx| {
            let outcome = connection.poll_accept(cx);
            if has_request_end(&received.lock().unwrap(), old)
                && let Some(signal) = end_polled.take()
            {
                let _ = signal.send(());
            }
            outcome
        }).await;
        let Some(request) = next else { break };
        let (request, mut respond) = request.unwrap();
        accepted.push(request.body().stream_id().as_u32());
        respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    }
    accepted
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded two-byte response/one-byte window, request END before response queue drains"]
async fn request_end_before_response_drain_preserves_next_stream() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let returned = Arc::new(Mutex::new(Vec::new()));
    let received = Arc::new(Mutex::new(Vec::new()));
    let (end_tx, end_rx) = oneshot::channel();
    let peer = tokio::spawn(queued_response_peer(ReceivedIo {
        inner: CapturedIo { inner: server, sent: Arc::clone(&returned), written: Arc::new(Notify::new()) },
        received,
    }, end_tx));
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1);
    let (sender, connection) = builder.handshake(CapturedIo {
        inner: client, sent: Arc::clone(&sent), written: Arc::new(Notify::new()),
    }).await.unwrap();
    let client_task = tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let (first, mut upload) = sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/queued235").body(()).unwrap(), false).unwrap();
    let old = first.stream_id().as_u32();
    let mut response = tokio::time::timeout(Duration::from_secs(2), first).await.unwrap().unwrap();
    let first_byte = tokio::time::timeout(Duration::from_secs(2), response.body_mut().data()).await.unwrap().unwrap().unwrap();
    assert_eq!(&first_byte[..], b"o");
    assert!(!response.body().is_end_stream());
    upload.send_data(Bytes::new(), true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), end_rx).await.unwrap().unwrap();
    // No receive credit was returned until the server polled the request END.
    response.body_mut().flow_control().release_capacity(1).unwrap();
    let second_byte = tokio::time::timeout(Duration::from_secs(2), response.body_mut().data()).await.unwrap().unwrap().unwrap();
    assert_eq!(&second_byte[..], b"k");
    assert!(response.body().is_end_stream());
    response.body_mut().flow_control().release_capacity(1).unwrap();
    let mut second_sender = sender.clone().ready().await.unwrap();
    let (second, second_body) = second_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/next235").body(()).unwrap(), true).unwrap();
    let new = second.stream_id().as_u32();
    let outcome = tokio::time::timeout(Duration::from_secs(2), second).await.unwrap();
    let status = outcome.as_ref().ok().map(http::Response::status);
    let reason = outcome.as_ref().err().and_then(h2::Error::reason);
    drop((outcome, response, upload, second_sender, second_body, sender));
    tokio::time::timeout(Duration::from_secs(2), client_task).await.unwrap().unwrap().unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), peer).await.unwrap().unwrap();
    let (end, headers) = frame_order(&sent.lock().unwrap(), old, new);
    let resets = server_resets(&returned.lock().unwrap());
    println!("QUEUED_RESPONSE235|peer_limit=1|response_bytes=2|initial_window=1|request_end_before_credit=true|end_frame={end}|new_headers_frame={headers}|status={status:?}|reason={reason:?}|resets={resets:?}|accepted={accepted:?}|drivers_joined=true");
    assert!(end < headers);
    assert!(resets.contains(&(old, 0)), "original NO_ERROR must remain");
    assert_eq!(status, Some(http::StatusCode::OK), "REQUEST_END_BEFORE_RESPONSE_DRAIN_REFUSED");
    assert_eq!(accepted, [old, new]);
}

struct ReadGatedIo {
    inner: CapturedIo,
    gate: Arc<PeerPollGate>,
}
impl AsyncRead for ReadGatedIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.gate.blocked(cx) { return Poll::Pending; }
        Pin::new(&mut this.inner).poll_read(cx, buffer)
    }
}
impl AsyncWrite for ReadGatedIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "three-request local capacity boundary; observation must preserve refusal and recovery"]
async fn actual_capacity_refusal_preserves_reason_and_next_request() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let returned = Arc::new(Mutex::new(Vec::new()));
    let written = Arc::new(Notify::new());
    let peer_io = CapturedIo { inner: server, sent: Arc::clone(&returned), written: Arc::clone(&written) };
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(1);
        let mut connection = builder.handshake::<_, Bytes>(peer_io).await.unwrap();
        let mut accepted = Vec::new();
        let mut first_held = None;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) = request.unwrap();
            accepted.push(request.body().stream_id().as_u32());
            let response = respond.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
            if first_held.is_none() { first_held = Some((request, respond, response)); }
        }
        drop(first_held);
        accepted
    });
    // SETTINGS cannot reach the client yet. Two initial requests are permitted
    // by its original initial limit; the real server cap1 rejects the second.
    let gate = Arc::new(PeerPollGate::default());
    gate.held.store(true, Ordering::Release);
    let (sender, connection) = h2::client::handshake(ReadGatedIo {
        inner: CapturedIo { inner: client, sent: Arc::clone(&sent), written: Arc::new(Notify::new()) },
        gate: Arc::clone(&gate),
    }).await.unwrap();
    let client_task = tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let (first, mut first_body) = sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/held237").body(()).unwrap(), false).unwrap();
    let first_id = first.stream_id().as_u32();
    let mut second_sender = sender.clone().ready().await.unwrap();
    let (second, second_body) = second_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/refused237").body(()).unwrap(), true).unwrap();
    let second_id = second.stream_id().as_u32();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let change = written.notified();
            tokio::pin!(change);
            change.as_mut().enable();
            if server_resets(&returned.lock().unwrap()).contains(&(second_id, 7)) { break; }
            change.await;
        }
    }).await.unwrap();
    gate.release();
    let first_response = tokio::time::timeout(Duration::from_secs(2), first).await.unwrap().unwrap();
    assert_eq!(first_response.status(), 200);
    let error = tokio::time::timeout(Duration::from_secs(2), second).await.unwrap().unwrap_err();
    let reason = error.reason();
    let remote_reset = error.is_remote() && error.is_reset();
    first_body.send_data(Bytes::new(), true).unwrap();
    let mut third_sender = sender.clone().ready().await.unwrap();
    let (third, third_body) = third_sender.send_request(Request::builder().method(Method::POST).uri("https://example.com/recovered237").body(()).unwrap(), true).unwrap();
    let third_id = third.stream_id().as_u32();
    let third_response = tokio::time::timeout(Duration::from_secs(2), third).await.unwrap().unwrap();
    let status = third_response.status();
    drop((first_response, first_body, second_body, second_sender, third_response, third_body, third_sender, sender));
    tokio::time::timeout(Duration::from_secs(2), client_task).await.unwrap().unwrap().unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), peer).await.unwrap().unwrap();
    let resets = server_resets(&returned.lock().unwrap());
    println!("CAPACITY_REFUSAL237|peer_limit=1|first={first_id}|refused={second_id}|next={third_id}|reason={reason:?}|remote_reset={remote_reset}|next_status={status}|accepted={accepted:?}|resets={resets:?}|drivers_joined=true");
    assert_eq!(reason, Some(h2::Reason::REFUSED_STREAM));
    assert!(remote_reset);
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(accepted, [first_id, third_id]);
    assert_eq!(resets, [(second_id, 7)]);
}
