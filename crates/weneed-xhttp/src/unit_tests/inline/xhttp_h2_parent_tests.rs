// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read as _, Write as _};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use http::header::TE;
use tokio::sync::oneshot;

use super::*;

#[cfg(feature = "experimental-h2-async")]
mod header_error225 {
    include!("../../xhttp_h2_parent/header_error225_controls.rs");
}

#[cfg(feature = "experimental-h2-async")]
mod end_order228 {
    include!("../../xhttp_h2_parent/end_order228_controls.rs");
}

#[cfg(feature = "experimental-h2-async")]
mod closure_drain {
    include!("../../xhttp_h2_parent/closure_drains_controls.rs");
}

#[test]
fn parent_reply_preserves_sync_delivery_and_dropped_value() {
    let (send, receive) = std_mpsc::sync_channel(1);
    assert_eq!(ParentReply::from(send).send(17_u8), Ok(()));
    assert_eq!(receive.recv().unwrap(), 17);
    let (send, receive) = std_mpsc::sync_channel(1);
    drop(receive);
    assert_eq!(ParentReply::from(send).send(19_u8), Err(19));
}

#[cfg(feature = "experimental-h2-async")]
async fn assert_native_reply_channels() {
    let (send, receive) = oneshot::channel();
    ParentReply::Native {
        sender: send,
        receipt: H2RequestJoinReceipt::new(Arc::default()),
    }
    .send(23_u8)
    .unwrap();
    assert_eq!(receive.await.unwrap(), 23);
    let (send, receive) = oneshot::channel();
    drop(receive);
    assert_eq!(
        ParentReply::Native {
            sender: send,
            receipt: H2RequestJoinReceipt::new(Arc::default())
        }
        .send(29_u8),
        Err(29)
    );
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "current_thread")]
async fn native_parent_reply_body_readiness_and_upload_full_cancel() {
    let event_token = CancellationToken::new();
    let mut wait = Box::pin(wait_cancelled(ParentCancellation::native(
        event_token.clone(),
    )));
    assert!(
        wait.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    event_token.cancel();
    assert!(
        wait.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
    assert_native_reply_channels().await;

    let token = CancellationToken::new();
    let cancellation = H2RequestCancellation::single(token.clone());
    let (events, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (cancel, _cancelled) = oneshot::channel();
    let mut body = H2StreamingBody {
        events: receiver,
        current: Bytes::new(),
        control: Arc::new(StreamingBodyControl::new(cancel)),
        finished: false,
        discard_error: None,
    };
    let mut bytes = [0_u8; 2];
    assert_eq!(body.consume_native(&mut bytes).unwrap(), None);
    events
        .send(StreamingBodyEvent::Data(Bytes::from_static(b"abc")))
        .await
        .unwrap();
    body.ensure_native(None, &cancellation).await.unwrap();
    assert_eq!(body.current.as_ref(), b"abc");
    assert_eq!(body.consume_native(&mut bytes).unwrap(), Some(2));
    assert_eq!(&bytes, b"ab");
    assert_eq!(body.consume_native(&mut bytes).unwrap(), Some(1));
    assert_eq!(bytes[0], b'c');
    assert_eq!(body.consume_native(&mut bytes).unwrap(), None);
    events.send(StreamingBodyEvent::End).await.unwrap();
    body.ensure_native(None, &cancellation).await.unwrap();
    assert_eq!(body.consume_native(&mut bytes).unwrap(), Some(0));
    drop(body);

    let (body, mut receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    for _ in 0..STREAM_BODY_CAPACITY {
        body.try_send(StreamingUploadEvent::Data(Bytes::new()))
            .unwrap();
    }
    let (abort, _aborted) = oneshot::channel();
    let mut upload = H2StreamingUpload {
        control: Arc::new(StreamingUploadControl {
            body,
            abort_changed: Notify::new(),
            abort: Mutex::new(Some(abort)),
            aborted: AtomicBool::new(false),
            parent_cancellation: CancellationToken::new(),
            request_cancellation: cancellation,
            stream_up_post: None,
        }),
        write_closed: false,
    };
    let mut write =
        Box::pin(upload.write_native(b"xyz", Some(Instant::now() + Duration::from_secs(1))));
    assert!(
        write
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(receiver.recv().await.unwrap());
    assert_eq!(write.await.unwrap(), 3);
    let abort = upload.abort_handle();
    let mut finish = Box::pin(upload.close_write_native(None));
    assert!(
        finish
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    abort.abort();
    let error = tokio::time::timeout(Duration::from_secs(1), finish)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(!upload.write_closed);
    let mut accepted = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        if let StreamingUploadEvent::Data(bytes) = event {
            accepted.extend_from_slice(&bytes);
        } else {
            panic!("cancelled End must not be queued");
        }
    }
    assert_eq!(accepted, b"xyz");
}

struct TestH2Driver(tokio::task::JoinHandle<()>);

impl TestH2Driver {
    async fn join(self) -> Result<(), tokio::task::JoinError> {
        self.0.await
    }
}

#[test]
fn reality_h2_accepts_prior_knowledge_or_h2_but_rejects_explicit_downgrade() {
    assert!(reality_h2_alpn_is_compatible(None));
    assert!(reality_h2_alpn_is_compatible(Some(b"h2")));
    assert!(!reality_h2_alpn_is_compatible(Some(b"http/1.1")));
}

fn values<const N: usize>(values: [&[u8]; N]) -> Vec<Vec<u8>> {
    values.into_iter().map(<[u8]>::to_vec).collect()
}

fn normalize_test_headers<'a, I>(
    target: &mut http::HeaderMap,
    method: &Method,
    fields: I,
    content_length: u64,
) -> Result<(), PacketPreflightFailure>
where
    I: IntoIterator<Item = (&'a str, Vec<Vec<u8>>)>,
{
    let mut state = HeaderNormalizationState::default();
    for (name, values) in fields {
        append_normalized_header(target, &mut state, name, &values)?;
    }
    finish_normalized_headers(target, method, content_length, &state)
}

#[derive(Default)]
struct FakeSpawner {
    calls: AtomicUsize,
    receivers: Mutex<Vec<mpsc::Receiver<ParentCommand>>>,
}

impl ParentSpawner for FakeSpawner {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        _outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        let (commands, receiver) = mpsc::channel(command_capacity);
        self.receivers.lock().unwrap().push(receiver);
        Ok(ParentHandle {
            commands,
            healthy: Arc::new(AtomicBool::new(true)),
            cancellation: cancellation.clone(),
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        })
    }
}

fn empty_streaming_body() -> (
    H2StreamingBody,
    mpsc::Sender<StreamingBodyEvent>,
    oneshot::Receiver<()>,
) {
    let (events, receiver) = mpsc::channel(1);
    let (cancel, cancelled) = oneshot::channel();
    (
        H2StreamingBody {
            events: receiver,
            current: Bytes::new(),
            control: Arc::new(StreamingBodyControl::new(cancel)),
            finished: false,
            discard_error: None,
        },
        events,
        cancelled,
    )
}

fn prepared_request() -> PreparedRequest {
    prepared_request_with(None, Duration::from_secs(1), Duration::from_secs(1))
}

fn prepared_request_with(
    body: Option<Arc<[u8]>>,
    write_timeout: Duration,
    response_timeout: Duration,
) -> PreparedRequest {
    PreparedRequest {
        request: Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(Version::HTTP_2)
            .body(())
            .unwrap(),
        body,
        write_timeout,
        response_timeout,
        inspect_exact_ack: true,
    }
}

async fn submit_request(
    commands: &mpsc::Sender<ParentCommand>,
    prepared: PreparedRequest,
) -> PacketCommittedOutcome {
    let write_deadline = Instant::now().checked_add(prepared.write_timeout).unwrap();
    let (reply, outcome) = std_mpsc::sync_channel(1);
    commands
        .send(ParentCommand::Packet(PacketCommand {
            #[cfg(all(test, feature = "experimental-h2-async"))]
            test_packet: None,
            prepared,
            write_deadline,
            outer_deadline: None,
            request_cancellation: None,
            reply: reply.into(),
        }))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || outcome.recv().unwrap())
        .await
        .unwrap()
}

async fn submit_streaming_request(
    commands: &mpsc::Sender<ParentCommand>,
    header_timeout: Duration,
) -> Result<H2StreamingResponse, H2StreamingOpenError> {
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let header_deadline = Instant::now().checked_add(header_timeout).unwrap();
    let (reply, response) = std_mpsc::sync_channel(1);
    commands
        .send(ParentCommand::Streaming(StreamingCommand {
            request,
            header_deadline,
            request_cancellation: None,
            reply: reply.into(),
            preserve_packet_upload_slot: true,
        }))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || response.recv().unwrap())
        .await
        .unwrap()
}

async fn collect_request_body(request: &mut Request<h2::RecvStream>) -> Vec<u8> {
    let mut collected = Vec::new();
    let body = request.body_mut();
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        collected.extend_from_slice(&data);
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    collected
}

fn ack_response(respond: &mut h2::server::SendResponse<Bytes>, status: u16, values: &[&str]) {
    let mut response = http::Response::builder().status(status).body(()).unwrap();
    let name = HeaderName::from_bytes(PACKET_ACK_HEADER_NAME.as_bytes()).unwrap();
    for value in values {
        response
            .headers_mut()
            .append(name.clone(), HeaderValue::from_str(value).unwrap());
    }
    respond.send_response(response, true).unwrap();
}

fn in_memory_parent(
    capacity: usize,
) -> (
    mpsc::Sender<ParentCommand>,
    Arc<AtomicBool>,
    CancellationToken,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<()>,
) {
    let (client, server) = tokio::io::duplex(capacity);
    let (commands, receiver) = mpsc::channel(4);
    let healthy = Arc::new(AtomicBool::new(true));
    let cancellation = CancellationToken::new();
    let worker = tokio::spawn(run_parent_worker(
        client,
        receiver,
        Arc::clone(&healthy),
        cancellation.clone(),
    ));
    (commands, healthy, cancellation, server, worker)
}

fn staged_exchange(
    cancellation: CancellationToken,
) -> (RealityH2PacketParentExchange, mpsc::Receiver<ParentCommand>) {
    let (sender, receiver) = mpsc::channel(1);
    let permit = sender.try_reserve_owned().unwrap();
    (
        RealityH2PacketParentExchange {
            permit,
            prepared: prepared_request(),
            cancellation,
            request_cancellation: None,
            outer_deadline: None,
        },
        receiver,
    )
}

#[test]
fn normalizes_go_h2_transport_owned_headers() {
    let mut headers = http::HeaderMap::new();
    normalize_test_headers(
        &mut headers,
        &Method::POST,
        [
            ("Host", values([b"ignored.example"])),
            ("Content-Length", values([b"999"])),
            ("Connection", values([b"keep-alive"])),
            ("Proxy-Connection", values([b"keep-alive"])),
            ("Transfer-Encoding", values([b"chunked"])),
            ("Upgrade", values([b"chunked"])),
            ("TE", values([b"gzip"])),
            ("Cookie", values([b"a=1; b=2"])),
        ],
        7,
    )
    .unwrap();

    assert_eq!(headers[CONTENT_LENGTH], "7");
    assert_eq!(headers[ACCEPT_ENCODING], "gzip");
    assert_eq!(headers[USER_AGENT], GO_H2_DEFAULT_USER_AGENT);
    assert_eq!(headers[TE], "gzip");
    assert!(!headers.contains_key(HOST));
    assert!(!headers.contains_key(CONNECTION));
    assert!(!headers.contains_key(TRANSFER_ENCODING));
    assert!(!headers.contains_key(UPGRADE));
    assert_eq!(
        headers
            .get_all(COOKIE)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        vec![b"a=1".as_slice(), b"b=2".as_slice()]
    );
}

#[test]
fn explicit_empty_user_agent_disables_default() {
    let mut headers = http::HeaderMap::new();
    normalize_test_headers(
        &mut headers,
        &Method::POST,
        [("User-Agent", values([b""]))],
        0,
    )
    .unwrap();

    assert!(!headers.contains_key(USER_AGENT));
    assert_eq!(headers[CONTENT_LENGTH], "0");
}

#[test]
fn requires_exact_chunked_transfer_encoding_like_go_h2() {
    let mut headers = http::HeaderMap::new();
    assert_eq!(
        normalize_test_headers(
            &mut headers,
            &Method::POST,
            [("Transfer-Encoding", values([b"ChUnKeD"]))],
            0,
        ),
        Err(PacketPreflightFailure::LocalConstruction)
    );
}

#[test]
fn normalizes_streaming_get_before_parent_handoff() {
    let spawner = Arc::new(FakeSpawner::default());
    let erased: Arc<dyn ParentSpawner> = spawner.clone();
    let pool = RealityH2PacketParentPool::with_spawner(erased, CancellationToken::new());
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download")
        .version(Version::HTTP_11)
        .header(HOST, "ignored.example")
        .header(CONTENT_LENGTH, "99")
        .header(CONNECTION, "keep-alive")
        .header(COOKIE, "a=1; b=2")
        .body(())
        .unwrap();

    let _pending = pool
        .stage_streaming_request(PacketParent::Existing, request, Duration::from_secs(1))
        .unwrap();
    let mut receiver = spawner.receivers.lock().unwrap().pop().unwrap();
    let ParentCommand::Streaming(command) = receiver.try_recv().unwrap() else {
        panic!("expected streaming command");
    };

    assert_eq!(command.request.version(), Version::HTTP_2);
    assert_eq!(command.request.headers()[ACCEPT_ENCODING], "gzip");
    assert_eq!(
        command.request.headers()[USER_AGENT],
        GO_H2_DEFAULT_USER_AGENT
    );
    assert!(!command.request.headers().contains_key(HOST));
    assert!(!command.request.headers().contains_key(CONTENT_LENGTH));
    assert!(!command.request.headers().contains_key(CONNECTION));
    assert_eq!(
        command
            .request
            .headers()
            .get_all(COOKIE)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        vec![b"a=1".as_slice(), b"b=2".as_slice()]
    );
}

#[test]
fn streaming_header_deadline_is_clamped_and_expiry_precedes_parent_acquisition() {
    let spawner = Arc::new(FakeSpawner::default());
    let erased: Arc<dyn ParentSpawner> = spawner.clone();
    let pool = RealityH2PacketParentPool::with_spawner(erased, CancellationToken::new());
    let outer_deadline = Instant::now() + Duration::from_millis(200);
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download")
        .body(())
        .unwrap();

    let _pending = pool
        .stage_streaming_request_with_deadline(
            PacketParent::Existing,
            request,
            Duration::from_secs(10),
            Some(outer_deadline),
        )
        .unwrap();
    let mut receiver = spawner.receivers.lock().unwrap().pop().unwrap();
    let ParentCommand::Streaming(command) = receiver.try_recv().unwrap() else {
        panic!("expected streaming command");
    };
    assert!(command.header_deadline <= outer_deadline);

    let expired = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download")
        .body(())
        .unwrap();
    assert!(matches!(
        pool.stage_streaming_request_with_deadline(
            PacketParent::Fresh,
            expired,
            Duration::from_secs(1),
            Some(Instant::now()),
        ),
        Err(PacketPreflightFailure::Unavailable)
    ));
    assert_eq!(spawner.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn linked_request_cancellation_wakes_operation_without_cancelling_parent() {
    let parent = CancellationToken::new();
    let request = CancellationToken::new();
    let session = CancellationToken::new();
    let cancel_session = session.clone();
    let cancel_worker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        cancel_session.cancel();
    });
    let started = Instant::now();

    let cancellation = H2RequestCancellation::from_tokens([request.clone(), session.clone()]);
    let observed = with_linked_cancellation(&parent, Some(&cancellation), |linked| {
        while !linked.is_cancelled() && started.elapsed() < Duration::from_secs(1) {
            thread::sleep(Duration::from_millis(1));
        }
        linked.is_cancelled()
    });

    cancel_worker.join().unwrap();
    assert!(observed);
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(!parent.is_cancelled());
    assert!(!request.is_cancelled());
    assert!(session.is_cancelled());
}

#[test]
fn streaming_body_context_aborts_on_cancellation_and_deadline() {
    let endpoint = CancellationToken::new();
    let request = CancellationToken::new();
    let (mut cancelled_body, _events, mut cancelled) = empty_streaming_body();
    request.cancel();
    let error = cancelled_body
        .read_with_context(
            &mut [0_u8; 1],
            Instant::now() + Duration::from_secs(1),
            &endpoint,
            &request,
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(cancelled.try_recv(), Ok(()));
    let unrelated = CancellationToken::new();
    unrelated.cancel();
    let source = H2StreamingBodyReadCancelled::from_error(&error).unwrap();
    assert!(source.was_cancelled_by(&request.clone()));
    assert!(!source.was_cancelled_by(&unrelated));

    let endpoint = CancellationToken::new();
    let request = CancellationToken::new();
    let (mut expired_body, _events, mut cancelled) = empty_streaming_body();
    let error = expired_body
        .read_with_context(&mut [0_u8; 1], Instant::now(), &endpoint, &request)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(cancelled.try_recv(), Ok(()));
}

#[test]
fn streaming_body_keeps_the_selected_authority_and_a_queued_wire_error() {
    use crate::socks_session::classify_h2_read_error_for_test;
    use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

    let endpoint = CancellationToken::new();
    let request = CancellationToken::new();
    let (mut body, _events, _cancelled) = empty_streaming_body();
    endpoint.cancel();
    let error = body
        .read_with_cancellations(&mut [0; 1], None, &[&endpoint, &request])
        .unwrap_err();
    request.cancel();
    let cancelled = H2StreamingBodyReadCancelled::from_error(&error).unwrap();
    assert!(cancelled.was_cancelled_by(&endpoint));
    assert!(!cancelled.was_cancelled_by(&request));
    let terminal = io::Error::new(io::ErrorKind::ConnectionAborted, cancelled.clone());
    assert!(matches!(
        classify_h2_read_error_for_test(SocksRelayDirection::Downlink, &terminal, &request),
        Err(SocksSessionError::RelayIo {
            kind: io::ErrorKind::ConnectionAborted,
            ..
        })
    ));
    assert_eq!(
        classify_h2_read_error_for_test(SocksRelayDirection::Downlink, &terminal, &endpoint),
        Ok(crate::SocksSessionTermination::Cancelled)
    );

    let (mut body, events, _cancelled) = empty_streaming_body();
    assert!(
        events
            .try_send(StreamingBodyEvent::Error(h2::Reason::REFUSED_STREAM.into()))
            .is_ok()
    );
    let error = body
        .read_with_cancellations(&mut [0; 1], None, &[&request])
        .unwrap_err();
    let source = error.get_ref().unwrap().downcast_ref::<h2::Error>().unwrap();
    assert_eq!(source.reason(), Some(h2::Reason::REFUSED_STREAM));
    assert_eq!(
        classify_h2_read_error_for_test(SocksRelayDirection::Downlink, &error, &request),
        Err(SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Read,
            kind: io::ErrorKind::Other,
        })
    );
}

#[test]
fn worker_registry_joins_every_handle_before_reporting_a_panic() {
    let registry = H2ParentWorkerRegistry::new();
    let completed = Arc::new(AtomicBool::new(false));
    registry
        .register(thread::spawn(|| panic!("intentional worker panic")))
        .unwrap();
    let completed_by_worker = Arc::clone(&completed);
    registry
        .register(thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            completed_by_worker.store(true, Ordering::Release);
        }))
        .unwrap();

    assert_eq!(
        registry.join_all(
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        ),
        Err(H2ParentWorkerJoinError::Panicked)
    );
    assert!(completed.load(Ordering::Acquire));
    assert_eq!(registry.active_count(), 0);
}

#[test]
fn worker_registry_never_relinquishes_a_handle_after_join_deadline() {
    let registry = H2ParentWorkerRegistry::new();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let completed = Arc::new(AtomicBool::new(false));
    let completed_by_worker = Arc::clone(&completed);
    registry
        .register(thread::spawn(move || {
            release_rx.recv().unwrap();
            completed_by_worker.store(true, Ordering::Release);
        }))
        .unwrap();
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        release_tx.send(()).unwrap();
    });

    let result = registry.join_all(
        Instant::now() + Duration::from_millis(5),
        Duration::from_millis(1),
    );
    releaser.join().unwrap();

    assert_eq!(result, Err(H2ParentWorkerJoinError::TimedOut));
    assert!(completed.load(Ordering::Acquire));
    assert_eq!(registry.active_count(), 0);
}

#[test]
fn worker_registry_reaps_finished_handles_during_live_churn() {
    let registry = H2ParentWorkerRegistry::new();
    for _ in 0..128 {
        let (done_tx, done_rx) = std_mpsc::sync_channel(1);
        registry
            .register(thread::spawn(move || {
                done_tx.send(()).unwrap();
            }))
            .unwrap();
        done_rx.recv().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while registry.active_count() != 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(registry.active_count(), 0);
    }
    assert_eq!(registry.admitted_count(), 128);
    assert_eq!(
        registry.join_all(
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        ),
        Ok(())
    );
}

#[test]
fn worker_registry_remembers_a_panic_reaped_before_shutdown() {
    let registry = H2ParentWorkerRegistry::new();
    let (started_tx, started_rx) = std_mpsc::sync_channel(1);
    registry
        .register(thread::spawn(move || {
            started_tx.send(()).unwrap();
            panic!("intentional reaped worker panic");
        }))
        .unwrap();
    started_rx.recv().unwrap();

    let deadline = Instant::now() + Duration::from_secs(1);
    while registry.active_count() != 0 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(registry.active_count(), 0);
    assert_eq!(
        registry.join_all(
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        ),
        Err(H2ParentWorkerJoinError::Panicked)
    );
}

#[test]
fn rejects_invalid_streaming_headers_before_parent_acquisition() {
    let spawner = Arc::new(FakeSpawner::default());
    let erased: Arc<dyn ParentSpawner> = spawner.clone();
    let pool = RealityH2PacketParentPool::with_spawner(erased, CancellationToken::new());
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download")
        .header(CONNECTION, "upgrade")
        .body(())
        .unwrap();

    assert!(matches!(
        pool.stage_streaming_request(PacketParent::Existing, request, Duration::from_secs(1)),
        Err(PacketPreflightFailure::LocalConstruction)
    ));
    assert_eq!(spawner.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn streaming_upload_normalizes_without_a_false_zero_content_length() {
    let spawner = Arc::new(FakeSpawner::default());
    let erased: Arc<dyn ParentSpawner> = spawner.clone();
    let pool = RealityH2PacketParentPool::with_spawner(erased, CancellationToken::new());
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .header(CONTENT_LENGTH, "99")
        .body(())
        .unwrap();

    let (_upload, _pending) = pool
        .open_streaming_upload_request(
            PacketParent::Existing,
            request,
            Duration::from_secs(1),
            CancellationToken::new(),
        )
        .unwrap();
    let mut receiver = spawner.receivers.lock().unwrap().pop().unwrap();
    let ParentCommand::StreamingUpload(command) = receiver.try_recv().unwrap() else {
        panic!("expected streaming upload command");
    };

    assert_eq!(command.request.version(), Version::HTTP_2);
    assert!(!command.request.headers().contains_key(CONTENT_LENGTH));
}

async fn control_pending_response(
    pending: &H2PendingStreamingResponse,
) -> Result<H2StreamingResponse, H2StreamingOpenError> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(response) = pending.try_wait()? {
                return Ok(response);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("response control exceeded its fixture deadline")
}

fn control_pair_pool(
    commands: &mpsc::Sender<ParentCommand>,
    healthy: &Arc<AtomicBool>,
    cancellation: &CancellationToken,
) -> RealityH2PacketParentPool {
    let spawner: Arc<dyn ParentSpawner> = Arc::new(FakeSpawner::default());
    let pool = RealityH2PacketParentPool::with_spawner(spawner, cancellation.clone());
    pool.selection.publish(ParentHandle {
        commands: commands.clone(),
        healthy: Arc::clone(healthy),
        cancellation: cancellation.clone(),
        tls_guard: Arc::new(std::sync::OnceLock::new()),
    });
    pool
}

fn control_pair_requests(key: &str) -> (Request<()>, Request<()>) {
    (
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://example.com/{key}"))
            .body(())
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://example.com/{key}"))
            .body(())
            .unwrap(),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn small_h2_limit_mechanism_submitted_gets_wait_behind_open_posts() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (accepted_tx, mut accepted_rx) = mpsc::channel(4);
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut held = Vec::new();
        while let Some(Ok((request, respond))) = connection.accept().await {
            accepted_tx
                .send((
                    request.method().clone(),
                    request.body().stream_id().as_u32(),
                ))
                .await
                .unwrap();
            // This fixture's POST cannot finish before its paired GET.
            held.push((request, respond));
        }
        held.len()
    });
    let (sender, mut connection) = h2::client::handshake(client).await.unwrap();
    let mut ping = connection.ping_pong().unwrap();
    let driver = tokio::spawn(connection);
    tokio::time::timeout(Duration::from_secs(1), ping.ping(h2::Ping::opaque()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender.current_max_send_streams(), 2);
    let mut responses = Vec::new();
    let mut streams = Vec::new();
    for (method, key) in [
        (Method::POST, "a"),
        (Method::POST, "b"),
        (Method::GET, "a"),
        (Method::GET, "b"),
    ] {
        let end = method == Method::GET;
        let request = Request::builder()
            .method(method)
            .uri(format!("https://example.com/{key}"))
            .body(())
            .unwrap();
        let mut current = sender.clone().ready().await.unwrap();
        let (response, stream) = current.send_request(request, end).unwrap();
        responses.push(Box::pin(response));
        streams.push(stream);
    }
    let first = tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), ping.ping(h2::Ping::opaque()))
        .await
        .unwrap()
        .unwrap();
    let accepted_only_posts = first.0 == Method::POST
        && second.0 == Method::POST
        && matches!(
            accepted_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        );
    let mut context = Context::from_waker(Waker::noop());
    let pending_gets = responses[2].as_mut().poll(&mut context).is_pending()
        && responses[3].as_mut().poll(&mut context).is_pending();
    let deadline_expired =
        tokio::time::timeout(Duration::from_millis(50), responses[2].as_mut())
            .await
            .is_err();
    let no_get_before_cleanup = matches!(
        accepted_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    drop(responses);
    drop(streams);
    drop(sender);
    drop(ping);
    let client_joined = tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap()
        .is_ok();
    let accepted = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    eprintln!(
        "H2_PAIR_MECHANISM max_streams=2 submitted=4 accepted_before_cleanup=2 accepted_total={accepted} accepted_only_posts={accepted_only_posts} pending_gets={pending_gets} deadline_expired={deadline_expired} client_joined={client_joined}"
    );
    assert!(
        accepted_only_posts
            && no_get_before_cleanup
            && pending_gets
            && deadline_expired
            && client_joined
    );
    // Cancelling the held POSTs during fixture cleanup can free queued GETs.
    assert!((2..=4).contains(&accepted));
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Actual GET saturation, POST release, sibling data and driver joins.
async fn small_h2_limit_packet_posts_wait_behind_open_get_bodies() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (accepted_tx, mut accepted_rx) = mpsc::channel(3);
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut held_gets = Vec::new();
        let mut accepted = 0;
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            accepted += 1;
            accepted_tx
                .send((
                    request.method().clone(),
                    request.body().stream_id().as_u32(),
                ))
                .await
                .unwrap();
            if request.method() == Method::GET {
                let response = http::Response::builder().status(200).body(()).unwrap();
                held_gets.push(respond.send_response(response, false).unwrap());
            } else {
                assert_eq!(request.method(), Method::POST);
                ack_response(&mut respond, 204, &["10"]);
                // A dropped GET may release the short POST without cancelling its sibling.
                held_gets[1]
                    .send_data(Bytes::from_static(b"healthy-sibling"), true)
                    .unwrap();
            }
        }
        accepted
    });
    let (sender, mut connection) = h2::client::handshake(client).await.unwrap();
    let mut ping = connection.ping_pong().unwrap();
    let driver = tokio::spawn(connection);
    let mut get_bodies = Vec::new();
    let mut send_streams = Vec::new();
    for key in ["a", "b"] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("https://example.com/{key}"))
            .body(())
            .unwrap();
        let mut current = sender.clone().ready().await.unwrap();
        let (response, send_stream) = current.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        // First response proves peer SETTINGS was consumed, unlike handshake alone.
        assert_eq!(sender.current_max_send_streams(), 2);
        get_bodies.push(response.into_body());
        send_streams.push(send_stream);
    }
    // Packet establishment submits the initial POST only after GET HEADERS.
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/a/0")
        .body(())
        .unwrap();
    let mut current = sender.clone().ready().await.unwrap();
    let (response, post_stream) = current.send_request(request, true).unwrap();
    drop(current);
    send_streams.push(post_stream);
    let mut response = Box::pin(response);
    let first = accepted_rx.recv().await.unwrap();
    let second = accepted_rx.recv().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), ping.ping(h2::Ping::opaque()))
        .await
        .unwrap()
        .unwrap();
    let only_gets = first == (Method::GET, 1)
        && second == (Method::GET, 3)
        && matches!(
            accepted_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        );
    let post_pending = response
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending();
    let observation_expired =
        tokio::time::timeout(Duration::from_millis(50), response.as_mut())
            .await
            .is_err();
    let no_post_before_release = matches!(
        accepted_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let mut sibling = get_bodies.pop().unwrap();
    drop(get_bodies);
    // Drop every local handle for the cancelled first GET, as the real owner does.
    drop(send_streams.remove(0));
    let post = tokio::time::timeout(Duration::from_secs(1), response.as_mut())
        .await
        .unwrap()
        .unwrap();
    let post_accepted = accepted_rx.recv().await.unwrap();
    let post_acked = post.status() == 204 && post.headers()[PACKET_ACK_HEADER_NAME] == "10";
    drop(post);
    let data = tokio::time::timeout(Duration::from_secs(1), sibling.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let sibling_correct = data.as_ref() == b"healthy-sibling";
    sibling.flow_control().release_capacity(data.len()).unwrap();
    let sibling_eof = tokio::time::timeout(Duration::from_secs(1), sibling.data())
        .await
        .unwrap()
        .is_none();
    drop(sibling);
    drop(response);
    drop(send_streams);
    drop(sender);
    drop(ping);
    let client_joined = tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap()
        .is_ok();
    let accepted_total = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    eprintln!(
        "H2_PACKET_STREAM_MECHANISM max_streams=2 submitted=3 accepted_before_release=2 only_gets={only_gets} post_pending={post_pending} observation_expired={observation_expired} no_post_before_release={no_post_before_release} post_acked={post_acked} sibling_correct={sibling_correct} sibling_eof={sibling_eof} accepted_total={accepted_total} client_joined={client_joined}"
    );
    assert!(only_gets && post_pending && observation_expired && no_post_before_release);
    assert_eq!(post_accepted, (Method::POST, 5));
    assert!(post_acked && sibling_correct && sibling_eof && client_joined);
    assert_eq!(accepted_total, 3);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Real small-limit parent, release barrier and all owner joins.
async fn packet_long_get_admission_reserves_post_and_releases_on_eof() {
    use weneed_transport_core::downlink::{
        RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
        RELIABLE_DOWNLINK_HEADER_VALUE,
    };

    let (commands, healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let (accepted_tx, mut accepted_rx) = mpsc::channel(6);
    let (release_tx, mut release_rx) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut first_get: Option<h2::SendStream<Bytes>> = None;
        let mut released = false;
        let mut count = 0;
        loop {
            tokio::select! {
                _ = &mut release_rx, if !released => {
                    released = true;
                    first_get.as_mut().unwrap().send_data(Bytes::from_static(b"first"), true).unwrap();
                }
                next = connection.accept() => {
                    let Some(Ok((request, mut respond))) = next else { break; };
                    count += 1;
                    let ack_only = request.headers().contains_key(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME);
                    let close = request.headers().contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME);
                    accepted_tx.send((request.method().clone(), ack_only, close)).await.unwrap();
                    if request.method() == Method::POST || request.method() == Method::HEAD || ack_only || close {
                        ack_response(&mut respond, 204, &["10"]);
                    } else {
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        if first_get.is_none() {
                            first_get = Some(stream);
                        } else {
                            stream.send_data(Bytes::from_static(b"second"), true).unwrap();
                        }
                    }
                }
            }
        }
        count
    });
    let first = submit_streaming_request(&commands, Duration::from_secs(2))
        .await
        .unwrap();
    let (reply, response) = std_mpsc::sync_channel(1);
    commands
        .send(ParentCommand::Streaming(StreamingCommand {
            request: Request::builder()
                .method(Method::GET)
                .uri("https://example.com/second")
                // A reconnect offset still requests a long response body.
                .header(
                    RELIABLE_DOWNLINK_HEADER_NAME,
                    RELIABLE_DOWNLINK_HEADER_VALUE,
                )
                .header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, "10")
                .body(())
                .unwrap(),
            header_deadline: Instant::now() + Duration::from_secs(2),
            request_cancellation: None,
            reply: reply.into(),
            preserve_packet_upload_slot: true,
        }))
        .await
        .unwrap();
    let second = tokio::task::spawn_blocking(move || response.recv().unwrap().unwrap());
    let post = submit_request(&commands, prepared_request()).await;
    let post_acked = post
        == PacketCommittedOutcome::Response {
            status: 204,
            ack: PacketHttpAck::Value(b"10".to_vec()),
        };
    let mut controls_acked = true;
    for (method, control_header) in [
        (Method::HEAD, None),
        (Method::GET, Some(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)),
        (Method::GET, Some(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri("https://example.com/control");
        if let Some(control_header) = control_header {
            request = request
                .header(
                    RELIABLE_DOWNLINK_HEADER_NAME,
                    RELIABLE_DOWNLINK_HEADER_VALUE,
                )
                .header(control_header, RELIABLE_DOWNLINK_HEADER_VALUE)
                .header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, "10");
        }
        let (reply, response) = std_mpsc::sync_channel(1);
        commands
            .send(ParentCommand::Streaming(StreamingCommand {
                request: request.body(()).unwrap(),
                header_deadline: Instant::now() + Duration::from_secs(1),
                request_cancellation: None,
                reply: reply.into(),
                preserve_packet_upload_slot: true,
            }))
            .await
            .unwrap();
        let response = tokio::task::spawn_blocking(move || response.recv().unwrap().unwrap())
            .await
            .unwrap();
        controls_acked &=
            response.status == 204 && response.headers[PACKET_ACK_HEADER_NAME] == "10";
        drop(response);
    }
    let first_method = accepted_rx.recv().await.unwrap();
    let next_method = accepted_rx.recv().await.unwrap();
    let head_method = accepted_rx.recv().await.unwrap();
    let ack_method = accepted_rx.recv().await.unwrap();
    let close_method = accepted_rx.recv().await.unwrap();
    let second_waiting = !second.is_finished();
    let no_second_get = matches!(
        accepted_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let parent_healthy = healthy.load(Ordering::Acquire);
    release_tx.send(()).unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), second)
        .await
        .unwrap()
        .unwrap();
    let last_method = accepted_rx.recv().await.unwrap();
    let bodies = tokio::task::spawn_blocking(move || {
        let mut first_bytes = Vec::new();
        let mut second_bytes = Vec::new();
        first.into_body().read_to_end(&mut first_bytes).unwrap();
        second.into_body().read_to_end(&mut second_bytes).unwrap();
        (first_bytes, second_bytes)
    })
    .await
    .unwrap();
    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(post_acked && controls_acked && second_waiting && no_second_get && parent_healthy);
    assert_eq!(
        [
            first_method,
            next_method,
            head_method,
            ack_method,
            close_method,
            last_method
        ],
        [
            (Method::GET, false, false),
            (Method::POST, false, false),
            (Method::HEAD, false, false),
            (Method::GET, true, false),
            (Method::GET, false, true),
            (Method::GET, false, false),
        ]
    );
    assert_eq!(bodies, (b"first".to_vec(), b"second".to_vec()));
    assert_eq!(accepted, 6);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Bootstrap, real waiting rejection matrix and exact permit accounting.
async fn packet_long_get_admission_bootstrap_and_rejections_return_all_permits() {
    let cancellation = CancellationToken::new();
    let admission = Arc::new(LongGetAdmission::default());
    let deadline = Instant::now() + Duration::from_secs(1);
    let first = admission
        .acquire(deadline, &cancellation, None)
        .await
        .unwrap();
    let second = admission.acquire(deadline, &cancellation, None);
    tokio::pin!(second);
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    admission.observe_peer(usize::MAX, false);
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(first);
    // Cancellation of a bootstrap owner must allow a replacement bootstrap.
    let replacement = second.await.unwrap();
    let third = admission.acquire(deadline, &cancellation, None);
    tokio::pin!(third);
    assert!(
        third
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    admission.observe_peer(usize::MAX, true);
    let third = third.await.unwrap();
    drop((replacement, third));
    assert_eq!(admission.state.lock().unwrap().active, 0);

    for cause in ["request", "parent", "deadline", "retire", "drop"] {
        let admission = Arc::new(LongGetAdmission::default());
        admission.observe_peer(2, false);
        let parent = CancellationToken::new();
        let request_token = CancellationToken::new();
        let request = H2RequestCancellation::single(request_token.clone());
        let held = admission
            .acquire(Instant::now() + Duration::from_secs(1), &parent, None)
            .await
            .unwrap();
        let deadline = Instant::now()
            + if cause == "deadline" {
                Duration::from_millis(40)
            } else {
                Duration::from_secs(1)
            };
        let mut waiting = Box::pin(admission.acquire(deadline, &parent, Some(&request)));
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let expected = match cause {
            "request" => {
                request_token.cancel();
                H2StreamingOpenError::Cancelled
            }
            "parent" => {
                parent.cancel();
                H2StreamingOpenError::Cancelled
            }
            "deadline" => H2StreamingOpenError::TimedOut,
            "retire" => {
                admission.close();
                H2StreamingOpenError::ConnectionLost
            }
            "drop" => {
                drop(waiting);
                drop(held);
                assert_eq!(admission.state.lock().unwrap().active, 0);
                let after = admission.acquire(deadline, &parent, None).await.unwrap();
                drop(after);
                assert_eq!(admission.state.lock().unwrap().active, 0);
                continue;
            }
            _ => unreachable!(),
        };
        let result = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap();
        assert!(matches!(result, Err(error) if error == expected), "{cause}");
        assert_eq!(admission.state.lock().unwrap().active, 1);
        drop(held);
        assert_eq!(admission.state.lock().unwrap().active, 0);
    }
    let expired = admission.acquire(Instant::now(), &cancellation, None).await;
    assert!(matches!(expired, Err(H2StreamingOpenError::TimedOut)));
    assert_eq!(admission.state.lock().unwrap().active, 0);
}

async fn send_control_peer_limit(
    peer: &mut tokio::io::DuplexStream,
    admission: &LongGetAdmission,
    maximum: u32,
) {
    let mut frame = vec![0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3];
    frame.extend_from_slice(&maximum.to_be_bytes());
    tokio::io::AsyncWriteExt::write_all(peer, &frame)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let changed = admission.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if admission.state.lock().unwrap().peer_max == Some(maximum as usize) {
                break;
            }
            changed.await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_long_get_admission_observes_dynamic_wire_settings_and_wakes_waiters() {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    let admission = Arc::new(LongGetAdmission::default());
    let driver = tokio::spawn(drive_h2_with_admission(
        connection,
        sender,
        Arc::clone(&admission),
    ));
    let cancellation = CancellationToken::new();
    send_control_peer_limit(&mut peer, &admission, 2).await;
    let deadline = Instant::now() + Duration::from_secs(1);
    let first = admission
        .acquire(deadline, &cancellation, None)
        .await
        .unwrap();
    let second = admission.acquire(deadline, &cancellation, None);
    tokio::pin!(second);
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    send_control_peer_limit(&mut peer, &admission, 1).await;
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    send_control_peer_limit(&mut peer, &admission, 3).await;
    let second = second.await.unwrap();
    send_control_peer_limit(&mut peer, &admission, 0).await;
    assert_eq!(admission.state.lock().unwrap().active, 2);
    drop((first, second));
    let zero = admission
        .acquire(
            Instant::now() + Duration::from_millis(40),
            &cancellation,
            None,
        )
        .await;
    assert!(matches!(zero, Err(H2StreamingOpenError::TimedOut)));
    send_control_peer_limit(&mut peer, &admission, 2).await;
    let after = admission
        .acquire(Instant::now() + Duration::from_secs(1), &cancellation, None)
        .await
        .unwrap();
    drop(after);
    assert_eq!(admission.state.lock().unwrap().active, 0);
    drop(peer);
    // No request streams were opened. The h2 driver treats clean codec
    // EOF as successful completion; still await the original owner.
    let closed = tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap();
    closed.expect("idle raw SETTINGS connection ends at clean EOF");
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_pair_small_h2_limit_preserves_post_get_order() {
    control_streaming_pair_small_h2_limit().await;
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_opening_owner_keeps_pair_adjacent_on_two_workers() {
    control_streaming_pair_small_h2_limit().await;
}

#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Actual small peer limit, both physical requests and all owner joins.
async fn control_streaming_pair_small_h2_limit() {
    let (commands, healthy, cancellation, server, worker) = in_memory_parent(16 * 1024);
    let pool = control_pair_pool(&commands, &healthy, &cancellation);
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut post = None;
        let mut order = Vec::new();
        let mut tasks = JoinSet::new();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let key = request.uri().path().to_owned();
            if key == "/warmup" {
                respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
                continue;
            }
            order.push((
                request.method().clone(),
                key.clone(),
                request.body().stream_id().as_u32(),
            ));
            if request.method() == Method::POST {
                assert!(post.is_none(), "an unrelated POST displaced the paired GET");
                post = Some((request, respond));
            } else {
                let (mut upload, mut upload_respond) =
                    post.take().expect("GET needs its consecutive POST");
                assert_eq!(upload.uri().path(), key);
                tasks.spawn(async move {
                    let head = http::Response::builder().status(200).body(()).unwrap();
                    let mut padding = upload_respond.send_response(head, false).unwrap();
                    padding
                        .send_data(Bytes::from_static(b"padding"), false)
                        .unwrap();
                    assert_eq!(collect_request_body(&mut upload).await, key.as_bytes());
                    let head = http::Response::builder().status(200).body(()).unwrap();
                    respond
                        .send_response(head, false)
                        .unwrap()
                        .send_data(Bytes::from(key), true)
                        .unwrap();
                    padding.send_data(Bytes::new(), true).unwrap();
                });
            }
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        assert!(post.is_none());
        order
    });
    // Observe one real response before the pair cohort so the peer's
    // SETTINGS=2 is effective, rather than testing pre-SETTINGS behavior.
    let warmup = pool
        .stage_streaming_request(
            PacketParent::Existing,
            Request::builder()
                .method(Method::GET)
                .uri("https://example.com/warmup")
                .body(())
                .unwrap(),
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(
        control_pending_response(&warmup).await.unwrap().status(),
        200
    );
    let mut sessions = Vec::new();
    for key in ["a", "b"] {
        let (post, get) = control_pair_requests(key);
        let request_cancellation = CancellationToken::new();
        let download_cancellation = H2RequestCancellation::from_tokens([
            request_cancellation.clone(),
            CancellationToken::new(),
        ]);
        let (mut upload, post, get) = pool
            .open_streaming_pair_with_deadline(
                PacketParent::Existing,
                H2SyncStreamingPairRequest {
                    upload_request: post,
                    download_request: get,
                    header_timeout: Duration::from_secs(2),
                    upload_cancellation: request_cancellation,
                    download_cancellation,
                    outer_deadline: None,
                },
            )
            .unwrap();
        upload.write_all(format!("/{key}").as_bytes()).unwrap();
        upload.close_write().unwrap();
        sessions.push((key, upload, post, get));
    }
    for (key, _upload, post, get) in sessions {
        let mut post = control_pending_response(&post).await.unwrap().into_body();
        post.discard_payload();
        let mut get = control_pending_response(&get).await.unwrap().into_body();
        let mut data = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(1), get.events.recv())
                .await
                .unwrap()
            {
                Some(StreamingBodyEvent::Data(bytes)) => data.extend_from_slice(&bytes),
                Some(StreamingBodyEvent::End) => break,
                _ => panic!("paired GET did not finish cleanly"),
            }
        }
        assert_eq!(data, format!("/{key}").as_bytes());
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(1), post.events.recv())
                    .await
                    .unwrap(),
                Some(StreamingBodyEvent::End)
            ) || post.finished
        );
    }
    drop(pool);
    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    let order = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.len(), 4);
    let (pairs, _) = order.as_chunks::<2>();
    for pair in pairs {
        assert_eq!(pair[0].0, Method::POST);
        assert_eq!(pair[1].0, Method::GET);
        assert_eq!(pair[0].1, pair[1].1);
        assert_eq!(pair[1].2, pair[0].2 + 2);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Atomic two-slot release and rejection share one fully joined fixture.
fn streaming_pair_uses_two_original_slots_without_partial_admission() {
    for cause in ["release", "cancel", "deadline", "closed"] {
        let (pending, outcome, kinds, joined) = {
            let spawner = Arc::new(FakeSpawner::default());
            let erased: Arc<dyn ParentSpawner> = spawner.clone();
            let cancellation = CancellationToken::new();
            let pool = RealityH2PacketParentPool::with_spawner(erased, cancellation.clone());
            let handle = pool
                .select_parent(PacketParent::Existing, None, None)
                .unwrap();
            let mut receiver = Some(spawner.receivers.lock().unwrap().pop().unwrap());
            let mut held = (0..63)
                .map(|_| handle.commands.clone().try_reserve_owned().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(handle.commands.capacity(), 1);
            let request = CancellationToken::new();
            let local = CancellationToken::new();
            let get_cancel =
                H2RequestCancellation::from_tokens([request.clone(), local.clone()]);
            let (start_tx, start_rx) = std_mpsc::sync_channel(1);
            let (done_tx, done_rx) = std_mpsc::sync_channel(1);
            thread::scope(|scope| {
                let worker = scope.spawn(move || {
                    let (post, get) = control_pair_requests("slots");
                    let _ = start_tx.send(());
                    let timeout = if cause == "deadline" {
                        Duration::from_millis(150)
                    } else {
                        Duration::from_secs(2)
                    };
                    let outcome = pool
                        .open_streaming_pair_with_deadline(
                            PacketParent::Existing,
                            H2SyncStreamingPairRequest {
                                upload_request: post,
                                download_request: get,
                                header_timeout: timeout,
                                upload_cancellation: request,
                                download_cancellation: get_cancel,
                                outer_deadline: None,
                            },
                        )
                        .map(|_| ());
                    let _ = done_tx.send(outcome);
                });
                let started = start_rx.recv_timeout(Duration::from_secs(1)).is_ok();
                let initial = done_rx.recv_timeout(Duration::from_millis(30));
                let pending =
                    started && matches!(&initial, Err(std_mpsc::RecvTimeoutError::Timeout));
                match cause {
                    "release" => drop(held.pop()),
                    "cancel" => {
                        local.cancel();
                        drop(held.pop());
                    }
                    "closed" => drop(receiver.take()),
                    "deadline" => {}
                    _ => unreachable!(),
                }
                let outcome = initial.or_else(|_| done_rx.recv_timeout(Duration::from_secs(3)));
                drop(held);
                let mut kinds = Vec::new();
                if let Some(receiver) = receiver.as_mut() {
                    while let Ok(command) = receiver.try_recv() {
                        kinds.push(match command {
                            ParentCommand::StreamingPair(_) => "pair",
                            ParentCommand::StreamingPairRequestSlot { .. } => {
                                "second-request-slot"
                            }
                            _ => "unexpected",
                        });
                    }
                }
                drop(receiver);
                drop(handle);
                cancellation.cancel();
                let joined = worker.join().is_ok();
                (pending, outcome, kinds, joined)
            })
        };
        eprintln!(
            "H2_PAIR_SLOT_CONTROL cause={cause} original_slots=64 initially_available=1 pending={pending} outcome={outcome:?} queued={kinds:?} joined={joined}"
        );
        assert!(pending && joined);
        if cause == "release" {
            assert_eq!(outcome, Ok(Ok(())));
            assert_eq!(kinds, ["pair", "second-request-slot"]);
        } else {
            let expected = if cause == "cancel" {
                PacketPreflightFailure::Cancelled
            } else {
                PacketPreflightFailure::Unavailable
            };
            assert_eq!(outcome, Ok(Err(expected)));
            assert_eq!(kinds, [] as [&str; 0]);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Observe actual actor closure while the same GET stream still transfers data.
async fn streaming_pair_early_retire_keeps_get_body_until_eof() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (commands, mut receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
    let healthy = Arc::new(AtomicBool::new(true));
    let cancellation = CancellationToken::new();
    let pool = control_pair_pool(&commands, &healthy, &cancellation);
    let request = CancellationToken::new();
    let get_cancel =
        H2RequestCancellation::from_tokens([request.clone(), CancellationToken::new()]);
    let (post, get) = control_pair_requests("retire");
    let (upload, post, get) = pool
        .open_streaming_pair_with_deadline(
            PacketParent::Existing,
            H2SyncStreamingPairRequest {
                upload_request: post,
                download_request: get,
                header_timeout: Duration::from_secs(2),
                upload_cancellation: request,
                download_cancellation: get_cancel,
                outer_deadline: None,
            },
        )
        .unwrap();
    let ParentCommand::StreamingPair(mut pair) = receiver.try_recv().unwrap() else {
        panic!("pair envelope required")
    };
    let slot = receiver.try_recv().unwrap();
    // Test distinct existing absolute header budgets without altering the
    // production policy. Only POST is left without response headers.
    pair.upload.header_deadline = Instant::now() + Duration::from_millis(400);
    pair.download.header_deadline = Instant::now() + Duration::from_secs(2);
    assert!(
        commands
            .try_send(ParentCommand::StreamingPair(pair))
            .is_ok()
    );
    assert!(commands.try_send(slot).is_ok());
    let worker = tokio::spawn(run_parent_worker(
        client,
        receiver,
        Arc::clone(&healthy),
        cancellation.clone(),
    ));
    let (tail_tx, tail_rx) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let (post, post_reply) = connection.accept().await.unwrap().unwrap();
        let (get, mut get_reply) = connection.accept().await.unwrap().unwrap();
        assert_eq!(post.method(), Method::POST);
        assert_eq!(get.method(), Method::GET);
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let mut body = get_reply
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        body.send_data(Bytes::from_static(b"before"), false)
            .unwrap();
        let _ = tail_rx.await;
        body.send_data(Bytes::from_static(b"after"), true).unwrap();
        drop(post_reply);
        drop(post);
        TestH2Driver(driver)
    });
    let mut get = control_pending_response(&get).await.unwrap().into_body();
    let first = tokio::time::timeout(Duration::from_secs(1), get.events.recv())
        .await
        .unwrap();
    let first_exact =
        matches!(first, Some(StreamingBodyEvent::Data(bytes)) if bytes == b"before"[..]);
    let post_timeout = matches!(
        control_pending_response(&post).await,
        Err(H2StreamingOpenError::TimedOut)
    );
    tokio::time::timeout(Duration::from_secs(1), commands.closed())
        .await
        .unwrap();
    let retired = !healthy.load(Ordering::Acquire);
    let closed = commands.clone().try_reserve_owned().is_err();
    let _ = tail_tx.send(());
    let mut tail = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(1), get.events.recv())
            .await
            .unwrap()
        {
            Some(StreamingBodyEvent::Data(bytes)) => tail.extend_from_slice(&bytes),
            Some(StreamingBodyEvent::End) => break,
            _ => panic!("early POST retirement damaged the retained GET"),
        }
    }
    drop(get);
    drop(upload);
    drop(pool);
    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    let peer_driver = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), peer_driver.join())
        .await
        .unwrap()
        .unwrap();
    eprintln!(
        "H2_PAIR_RETIRE_CONTROL post_timeout={post_timeout} old_parent_retired={retired} old_admission_closed={closed} get_prefix={first_exact} get_tail_bytes={} all_drivers_joined=true",
        tail.len()
    );
    assert!(post_timeout && retired && closed && first_exact);
    assert_eq!(tail, b"after");
}

#[test]
fn streaming_command_admission_waits_for_released_original_slot() {
    for upload in [false, true] {
        let (started, pending, outcome, queued, joined) = {
            let spawner = Arc::new(FakeSpawner::default());
            let erased: Arc<dyn ParentSpawner> = spawner.clone();
            let cancellation = CancellationToken::new();
            let pool = RealityH2PacketParentPool::with_spawner(erased, cancellation.clone());
            let handle = pool
                .select_parent(PacketParent::Existing, None, None)
                .unwrap();
            let mut receiver = spawner.receivers.lock().unwrap().pop().unwrap();
            let mut held = (0..DEFAULT_COMMAND_CAPACITY)
                .map(|_| handle.commands.clone().try_reserve_owned().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(held.len(), 64);
            assert_eq!(handle.commands.capacity(), 0);
            let (start_tx, start_rx) = std_mpsc::sync_channel(1);
            let (done_tx, done_rx) = std_mpsc::sync_channel(1);
            thread::scope(|scope| {
                let worker = scope.spawn(move || {
                    let request = Request::builder()
                        .method(if upload { Method::POST } else { Method::GET })
                        .uri("https://example.com/admission-control")
                        .body(())
                        .unwrap();
                    let _ = start_tx.send(());
                    let outcome = if upload {
                        pool.open_streaming_upload_request(
                            PacketParent::Existing,
                            request,
                            Duration::from_secs(2),
                            CancellationToken::new(),
                        )
                        .map(|_| ())
                    } else {
                        pool.stage_streaming_request(
                            PacketParent::Existing,
                            request,
                            Duration::from_secs(2),
                        )
                        .map(|_| ())
                    };
                    let _ = done_tx.send(outcome);
                });
                let started = start_rx.recv_timeout(Duration::from_secs(1)).is_ok();
                let initial = done_rx.recv_timeout(Duration::from_millis(100));
                let pending = matches!(&initial, Err(std_mpsc::RecvTimeoutError::Timeout));
                drop(held.pop());
                let outcome = initial.or_else(|_| done_rx.recv_timeout(Duration::from_secs(3)));
                let queued = usize::from(receiver.try_recv().is_ok());
                // Close every gate before joining even when the tested branch failed.
                drop(held);
                drop(receiver);
                drop(handle);
                cancellation.cancel();
                let joined = worker.join().is_ok();
                (started, pending, outcome, queued, joined)
            })
        };
        eprintln!(
            "H2_STREAMING_COMMAND_ADMISSION_CONTROL upload={upload} slots=64 started={started} initial_pending={pending} outcome={outcome:?} queued={queued} joined={joined}"
        );
        assert!(joined, "streaming command control thread did not join");
        assert!(
            started && pending && matches!(outcome, Ok(Ok(()))) && queued == 1,
            "STREAMING_COMMAND_SLOT_WAIT_OLD_UNAVAILABLE: original full queue must wait for its released slot; upload={upload} pending={pending} outcome={outcome:?} queued={queued}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Keep every full-slot cancellation/expiry gate joined before assertions.
fn streaming_command_admission_cancel_deadline_and_closed_never_enqueue() {
    for upload in [false, true] {
        for cause in ["parent-cancel", "request-cancel", "deadline", "closed"] {
            let (started, pending, outcome, queued, joined, expired) = {
                let spawner = Arc::new(FakeSpawner::default());
                let erased: Arc<dyn ParentSpawner> = spawner.clone();
                let cancellation = CancellationToken::new();
                let request_cancellation = CancellationToken::new();
                let worker_request_cancellation = request_cancellation.clone();
                let pool =
                    RealityH2PacketParentPool::with_spawner(erased, cancellation.clone());
                let handle = pool
                    .select_parent(PacketParent::Existing, None, None)
                    .unwrap();
                let mut receiver = Some(spawner.receivers.lock().unwrap().pop().unwrap());
                let mut held = (0..DEFAULT_COMMAND_CAPACITY)
                    .map(|_| handle.commands.clone().try_reserve_owned().unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(handle.commands.capacity(), 0);
                let outer = Instant::now()
                    + if cause == "deadline" {
                        Duration::from_millis(150)
                    } else {
                        Duration::from_secs(2)
                    };
                let (start_tx, start_rx) = std_mpsc::sync_channel(1);
                let (done_tx, done_rx) = std_mpsc::sync_channel(1);
                thread::scope(|scope| {
                    let worker = scope.spawn(move || {
                        let request = Request::builder()
                            .method(if upload { Method::POST } else { Method::GET })
                            .uri("https://example.com/admission-rejection-control")
                            .body(())
                            .unwrap();
                        let _ = start_tx.send(());
                        let result = if upload {
                            pool.open_streaming_upload_request_with_deadline(
                                PacketParent::Existing,
                                request,
                                Duration::from_secs(2),
                                worker_request_cancellation,
                                Some(outer),
                            )
                            .map(|_| ())
                        } else {
                            pool.stage_streaming_request_with_cancellations(
                                PacketParent::Existing,
                                request,
                                Duration::from_secs(2),
                                H2RequestCancellation::from_tokens([
                                    CancellationToken::new(),
                                    worker_request_cancellation,
                                ]),
                                Some(outer),
                            )
                            .map(|_| ())
                        };
                        let _ = done_tx.send(result);
                    });
                    let started = start_rx.recv_timeout(Duration::from_secs(1)).is_ok();
                    let initial = done_rx.recv_timeout(Duration::from_millis(30));
                    let pending = matches!(&initial, Err(std_mpsc::RecvTimeoutError::Timeout));
                    match cause {
                        "parent-cancel" => cancellation.cancel(),
                        "request-cancel" => request_cancellation.cancel(),
                        "closed" => drop(receiver.take()),
                        "deadline" => {}
                        _ => unreachable!(),
                    }
                    if cause.ends_with("cancel") {
                        // Cancellation and capacity are both ready; no send may win.
                        drop(held.pop());
                    }
                    let outcome =
                        initial.or_else(|_| done_rx.recv_timeout(Duration::from_secs(3)));
                    let expired = Instant::now() >= outer;
                    drop(held);
                    let queued = receiver
                        .as_mut()
                        .map_or(0, |receiver| usize::from(receiver.try_recv().is_ok()));
                    drop(receiver);
                    drop(handle);
                    cancellation.cancel();
                    let joined = worker.join().is_ok();
                    (started, pending, outcome, queued, joined, expired)
                })
            };
            let expected = if cause.ends_with("cancel") {
                PacketPreflightFailure::Cancelled
            } else {
                PacketPreflightFailure::Unavailable
            };
            eprintln!(
                "H2_STREAMING_COMMAND_ADMISSION_REJECT upload={upload} cause={cause} slots=64 initial_pending={pending} outcome={outcome:?} queued={queued} joined={joined}"
            );
            assert!(started && pending && joined);
            assert_eq!(outcome, Ok(Err(expected)));
            assert_eq!(queued, 0);
            if cause == "deadline" {
                assert!(expired);
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_body_full_queue_discard_and_cancel_finish_pending_send() {
    struct QueueWake(AtomicUsize);
    impl std::task::Wake for QueueWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }
    for action in ["discard", "body-abort", "parent-cancel"] {
        let (events, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
        let (cancel, mut cancelled) = oneshot::channel();
        let control = Arc::new(StreamingBodyControl::new(cancel));
        let cancellation = CancellationToken::new();
        let mut body = H2StreamingBody {
            events: receiver,
            current: Bytes::new(),
            control: Arc::clone(&control),
            finished: false,
            discard_error: None,
        };
        for _ in 0..STREAM_BODY_CAPACITY {
            assert!(
                events
                    .try_send(StreamingBodyEvent::Data(Bytes::from_static(
                        b"queued-padding"
                    )))
                    .is_ok()
            );
        }
        let mut pending = Box::pin(send_streaming_body_event(
            &events,
            StreamingBodyEvent::Data(Bytes::from_static(b"pending-padding")),
            &mut cancelled,
            &cancellation,
            &control,
        ));
        let wake_counter = Arc::new(QueueWake(AtomicUsize::new(0)));
        let task_waker = std::task::Waker::from(Arc::clone(&wake_counter));
        assert!(
            pending
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&task_waker))
                .is_pending()
        );
        assert_eq!(body.events.len(), STREAM_BODY_CAPACITY);
        match action {
            "discard" => body.discard_payload(),
            "body-abort" => body.abort_handle().abort(),
            "parent-cancel" => cancellation.cancel(),
            _ => unreachable!(),
        }
        assert!(wake_counter.0.load(Ordering::Acquire) > 0);
        let completed = tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .unwrap();
        assert_eq!(completed, action == "discard");
        if action == "discard" {
            assert!(body.events.is_empty());
        }
    }
}

#[test]
fn streaming_body_discard_preserves_an_already_queued_error() {
    let (mut body, events, _cancelled) = empty_streaming_body();
    assert!(
        events
            .try_send(StreamingBodyEvent::Error(h2::Reason::CANCEL.into()))
            .is_ok()
    );
    body.discard_payload();
    let mut output = [0_u8; 1];
    assert!(body.read(&mut output).is_err());
    assert_eq!(body.read(&mut output).unwrap(), 0);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end H2 parent test keeps sequential protocol assertions in one test"
)] // Keep the actual H2 window, queue, upload and driver joins in one control.
async fn streaming_post_padding_discard_returns_credit_without_resetting_upload() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (padding_sent, mut padding_finished) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut response_body = respond.send_response(response, false).unwrap();
        // More than the original receive window and bounded delivery queue.
        send_streaming_data(&mut response_body, Bytes::from(vec![b'p'; 1024 * 1024]))
            .await
            .unwrap();
        padding_sent.send(()).unwrap();
        assert_eq!(
            collect_request_body(&mut request).await,
            b"upload-after-discard"
        );
        response_body.send_data(Bytes::new(), true).unwrap();
        TestH2Driver(driver)
    });
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    let client_driver = tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/stream-up")
        .body(())
        .unwrap();
    let (response, upload) = sender.send_request(request, false).unwrap();
    let response = response.await.unwrap();
    let (events, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (cancel, cancelled) = oneshot::channel();
    let control = Arc::new(StreamingBodyControl::new(cancel));
    let cancellation = CancellationToken::new();
    let mut body = H2StreamingBody {
        events: receiver,
        current: Bytes::new(),
        control: Arc::clone(&control),
        finished: false,
        discard_error: None,
    };
    let forwarder = tokio::spawn(forward_streaming_body(
        response.into_body(),
        events,
        cancelled,
        cancellation,
        control,
        None,
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        while body.events.len() < STREAM_BODY_CAPACITY {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(body.events.len(), STREAM_BODY_CAPACITY);
    assert!(matches!(
        padding_finished.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    body.discard_payload();
    tokio::time::timeout(Duration::from_secs(1), padding_finished)
        .await
        .unwrap()
        .unwrap();
    send_body(upload, Arc::from(&b"upload-after-discard"[..]))
        .await
        .unwrap();
    assert!(
        !tokio::time::timeout(Duration::from_secs(1), forwarder)
            .await
            .unwrap()
            .unwrap()
    );
    let peer_driver = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        body.events.try_recv(),
        Ok(StreamingBodyEvent::End)
    ));
    drop(body);
    drop(sender);
    tokio::time::timeout(Duration::from_secs(1), client_driver)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), peer_driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_upload_end_preserves_response_until_peer_eof_reply() {
    let cancellation = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        cancellation.clone(),
    );
    let request_cancellation = CancellationToken::new();
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/stream")
        .body(())
        .unwrap();
    let (mut upload, pending) = pool
        .open_streaming_upload_request(
            PacketParent::Existing,
            request,
            Duration::from_secs(2),
            request_cancellation,
        )
        .unwrap();
    let server = server_receiver.recv().await.unwrap();

    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        assert_eq!(request.method(), Method::POST);
        let uploaded = collect_request_body(&mut request).await;
        assert_eq!(uploaded, b"vless-header-and-body");
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut response_body = respond.send_response(response, false).unwrap();
        response_body
            .send_data(Bytes::from_static(b"reply-after-upload-eof"), true)
            .unwrap();
        TestH2Driver(driver)
    });

    let client = tokio::task::spawn_blocking(move || {
        upload.write_all(b"vless-header-and-body").unwrap();
        upload.close_write().unwrap();
        let response = pending.wait().unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut output = Vec::new();
        body.read_to_end(&mut output).unwrap();
        output
    });

    assert_eq!(client.await.unwrap(), b"reply-after-upload-eof");
    let driver = peer.await.unwrap();
    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(1), driver.join())
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn existing_reuses_but_fresh_replaces_the_physical_parent() {
    let spawner = Arc::new(FakeSpawner::default());
    let erased: Arc<dyn ParentSpawner> = spawner.clone();
    let mut pool = RealityH2PacketParentPool::with_spawner(erased, CancellationToken::new());

    let first = pool.acquire(PacketParent::Existing).unwrap();
    let reused = pool.acquire(PacketParent::Existing).unwrap();
    let fresh = pool.acquire(PacketParent::Fresh).unwrap();

    assert!(first.handle.commands.same_channel(&reused.handle.commands));
    assert!(!first.handle.commands.same_channel(&fresh.handle.commands));
    assert_eq!(spawner.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn reserving_worker_capacity_is_not_request_handoff() {
    let (exchange, mut receiver) = staged_exchange(CancellationToken::new());
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(exchange);
}

#[test]
fn worker_loss_after_commit_is_never_reported_as_preflight() {
    let (exchange, receiver) = staged_exchange(CancellationToken::new());
    drop(receiver);

    assert_eq!(
        exchange.commit(),
        PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
    );
}

#[test]
fn cancellation_before_handoff_does_not_enqueue_the_request() {
    let cancellation = CancellationToken::new();
    let (exchange, mut receiver) = staged_exchange(cancellation.clone());
    cancellation.cancel();

    assert_eq!(
        exchange.commit(),
        PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
    );
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn observes_single_and_multiple_ack_headers_over_real_h2() {
    let (commands, _healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        for (status, values) in [(201, vec!["7"]), (202, vec!["8", "8"])] {
            let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(collect_request_body(&mut request).await, [] as [u8; 0]);
            ack_response(&mut respond, status, &values);
        }
        while connection.accept().await.is_some() {}
    });

    assert_eq!(
        submit_request(&commands, prepared_request()).await,
        PacketCommittedOutcome::Response {
            status: 201,
            ack: PacketHttpAck::Value(b"7".to_vec()),
        }
    );
    assert_eq!(
        submit_request(&commands, prepared_request()).await,
        PacketCommittedOutcome::Response {
            status: 202,
            ack: PacketHttpAck::Multiple,
        }
    );

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn streams_large_response_and_releases_h2_flow_control() {
    let (commands, _healthy, _cancellation, server, worker) = in_memory_parent(4 * 1024);
    let expected: Arc<[u8]> = (0..512 * 1024_usize)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<_>>()
        .into();
    let server_expected = Arc::clone(&expected);
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        let response = http::Response::builder()
            .status(206)
            .header("x-stream-test", "large")
            .body(())
            .unwrap();
        let body = respond.send_response(response, false).unwrap();
        let body_task = tokio::spawn(async move {
            send_body(body, server_expected).await.unwrap();
        });
        while connection.accept().await.is_some() {}
        body_task.await.unwrap();
    });

    let response = submit_streaming_request(&commands, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.headers()["x-stream-test"], "large");
    let received = tokio::task::spawn_blocking(move || {
        let mut body = response.into_body();
        let mut received = Vec::new();
        body.read_to_end(&mut received).unwrap();
        received
    })
    .await
    .unwrap();
    assert_eq!(received.as_slice(), expected.as_ref());

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn long_stream_does_not_block_packet_and_drop_keeps_parent_healthy() {
    let (commands, healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let (release_tx, release_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut stream = respond.send_response(response, false).unwrap();
        stream
            .send_data(Bytes::from_static(b"prefix"), false)
            .unwrap();

        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(collect_request_body(&mut request).await, [] as [u8; 0]);
        ack_response(&mut respond, 204, &["10"]);

        let body_task = tokio::spawn(async move {
            let _ = release_rx.await;
            let _ = stream.send_data(Bytes::new(), true);
        });
        while connection.accept().await.is_some() {}
        body_task.await.unwrap();
    });

    let response = submit_streaming_request(&commands, Duration::from_secs(1))
        .await
        .unwrap();
    let body = tokio::task::spawn_blocking(move || {
        let mut body = response.into_body();
        let mut prefix = [0_u8; 6];
        body.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"prefix");
        body
    })
    .await
    .unwrap();

    assert_eq!(
        submit_request(&commands, prepared_request()).await,
        PacketCommittedOutcome::Response {
            status: 204,
            ack: PacketHttpAck::Value(b"10".to_vec()),
        }
    );
    drop(body);
    assert!(healthy.load(Ordering::Acquire));
    let _ = release_tx.send(());

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn remote_stream_reset_keeps_parent_healthy_for_later_requests() {
    let (commands, healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let (delivered_tx, delivered_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        let response = http::Response::builder().status(200).body(()).unwrap();
        let mut stream = respond.send_response(response, false).unwrap();
        stream
            .send_data(Bytes::from_static(b"prefix"), false)
            .unwrap();
        tokio::select! {
            result = delivered_rx => result.unwrap(),
            request = connection.accept() => {
                panic!("request arrived before first payload delivery: {request:?}");
            }
        }
        stream.send_reset(h2::Reason::CANCEL);

        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(collect_request_body(&mut request).await, [] as [u8; 0]);
        ack_response(&mut respond, 204, &["10"]);
        while connection.accept().await.is_some() {}
    });

    let response = submit_streaming_request(&commands, Duration::from_secs(1))
        .await
        .unwrap();
    let body_error = tokio::task::spawn_blocking(move || {
        let mut body = response.into_body();
        let mut prefix = [0_u8; 6];
        body.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"prefix");
        delivered_tx.send(()).unwrap();
        body.read(&mut [0_u8; 1]).unwrap_err()
    })
    .await
    .unwrap();
    assert!(
        body_error
            .get_ref()
            .and_then(|error| error.downcast_ref::<h2::Error>())
            .is_some_and(h2::Error::is_reset)
    );
    assert!(healthy.load(Ordering::Acquire));

    assert_eq!(
        submit_request(&commands, prepared_request()).await,
        PacketCommittedOutcome::Response {
            status: 204,
            ack: PacketHttpAck::Value(b"10".to_vec()),
        }
    );
    assert!(healthy.load(Ordering::Acquire));

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_header_timeout_retires_the_parent() {
    let (commands, healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (_request, _respond) = connection.accept().await.unwrap().unwrap();
        sleep(Duration::from_millis(200)).await;
    });

    assert!(matches!(
        submit_streaming_request(&commands, Duration::from_millis(30)).await,
        Err(H2StreamingOpenError::TimedOut)
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        while healthy.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn response_timeout_starts_after_flow_controlled_body_write() {
    let (commands, _healthy, _cancellation, server, worker) = in_memory_parent(4 * 1024);
    let expected: Arc<[u8]> = (0..192 * 1024_usize)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<_>>()
        .into();
    let server_expected = Arc::clone(&expected);
    let (received_tx, received_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            sleep(Duration::from_millis(80)).await;
            let received = collect_request_body(&mut request).await;
            let exact = received.as_slice() == server_expected.as_ref();
            let _ = received_tx.send(exact);
            ack_response(&mut respond, 204, &["9"]);
        });
        while connection.accept().await.is_some() {}
    });

    let started = Instant::now();
    let outcome = submit_request(
        &commands,
        prepared_request_with(
            Some(expected),
            Duration::from_secs(2),
            Duration::from_millis(40),
        ),
    )
    .await;
    assert!(started.elapsed() >= Duration::from_millis(80));
    assert_eq!(received_rx.await, Ok(true));
    assert_eq!(
        outcome,
        PacketCommittedOutcome::Response {
            status: 204,
            ack: PacketHttpAck::Value(b"9".to_vec()),
        }
    );

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn response_timeout_retires_the_parent() {
    let (commands, healthy, _cancellation, server, worker) = in_memory_parent(16 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (mut request, _respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(collect_request_body(&mut request).await, [] as [u8; 0]);
        sleep(Duration::from_secs(1)).await;
    });

    assert_eq!(
        submit_request(
            &commands,
            prepared_request_with(None, Duration::from_secs(1), Duration::from_millis(30),),
        )
        .await,
        PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::WriteOrResponseTimeout)
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while healthy.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    drop(commands);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    server_task.abort();
}
