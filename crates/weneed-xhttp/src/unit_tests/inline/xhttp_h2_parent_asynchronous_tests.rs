// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_transport_core::downlink::{
    RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE,
};

fn request(method: Method, path: &str) -> Request<()> {
    Request::builder()
        .method(method)
        .uri(format!("https://example.com/{path}"))
        .body(())
        .unwrap()
}
fn prepared() -> PreparedRequest {
    PreparedRequest {
        request: request(Method::POST, "packet"),
        body: None,
        write_timeout: Duration::from_secs(2),
        response_timeout: Duration::from_secs(2),
        inspect_exact_ack: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end async H2 parent test keeps sequential protocol assertions in one test"
)]
async fn native_pool_small_limit_controls_receipts_and_creator_cancel_keep_sibling() {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let (servers, mut incoming) = mpsc::unbounded_channel();
    let pool = NativeH2ParentPool::with_connector(
        NativeConnector::Duplex(servers),
        CancellationToken::new(),
        registry.clone(),
        None,
    );
    let accepted = Arc::new(AtomicU64::new(0));
    let peer_accepted = Arc::clone(&accepted);
    let peer = tokio::spawn(async move {
        let server = incoming.recv().await.unwrap();
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut held = Vec::new();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            peer_accepted.fetch_add(1, Ordering::Relaxed);
            let control = request.method() != Method::GET
                || request
                    .headers()
                    .contains_key(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)
                || request
                    .headers()
                    .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME);
            if control {
                let response = http::Response::builder()
                    .status(204)
                    .header(PACKET_ACK_HEADER_NAME, "10")
                    .body(())
                    .unwrap();
                respond.send_response(response, true).unwrap();
            } else {
                let mut stream = respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                if held.is_empty() {
                    held.push(stream);
                } else {
                    stream
                        .send_data(Bytes::from_static(b"sibling"), true)
                        .unwrap();
                }
            }
        }
    });
    let creator = CancellationToken::new();
    let first = pool
        .stage_streaming_request(
            PacketParent::Existing,
            request(Method::GET, "first"),
            Duration::from_secs(2),
            H2RequestCancellation::single(creator.clone()),
            None,
        )
        .await
        .unwrap();
    let first_receipt = first.request_receipt();
    let first = first.wait().await.unwrap();
    assert!(first_receipt.same_request(&first.body.request_receipt()));
    let sibling_cancellation = H2RequestCancellation::single(CancellationToken::new());
    let mut reconnect = request(Method::GET, "second");
    reconnect.headers_mut().insert(
        HeaderName::from_bytes(RELIABLE_DOWNLINK_ACK_HEADER_NAME.as_bytes()).unwrap(),
        HeaderValue::from_static("10"),
    );
    let second = pool
        .stage_streaming_request(
            PacketParent::Existing,
            reconnect,
            Duration::from_secs(2),
            sibling_cancellation.clone(),
            None,
        )
        .await
        .unwrap();
    let second_receipt = second.request_receipt();
    let parent = pool
        .select(PacketParent::Existing, &sibling_cancellation, None)
        .await
        .unwrap();
    let packet_receipt = H2RequestJoinReceipt::new(Arc::clone(&parent.ownership.completion));
    let packet = NativeH2PacketExchange {
        test_packet: None,
        permit: parent.handle.commands.clone().try_reserve_owned().unwrap(),
        prepared: prepared(),
        cancellation: pool.authorities(sibling_cancellation.clone(), &parent),
        deadline: None,
        receipt: packet_receipt.clone(),
    };
    assert_eq!(
        packet.commit().await,
        PacketCommittedOutcome::Response {
            status: 204,
            ack: PacketHttpAck::Value(b"10".to_vec())
        }
    );
    assert_eq!(
        packet_receipt.join_outcome(),
        Some(H2RequestJoinOutcome::Joined)
    );
    for (method, header) in [
        (Method::HEAD, None),
        (Method::GET, Some(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)),
        (Method::GET, Some(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)),
    ] {
        let mut control = request(method, "control");
        if let Some(header) = header {
            control.headers_mut().insert(
                HeaderName::from_bytes(RELIABLE_DOWNLINK_HEADER_NAME.as_bytes()).unwrap(),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
            control.headers_mut().insert(
                HeaderName::from_bytes(header.as_bytes()).unwrap(),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
            control.headers_mut().insert(
                HeaderName::from_bytes(RELIABLE_DOWNLINK_ACK_HEADER_NAME.as_bytes()).unwrap(),
                HeaderValue::from_static("10"),
            );
        }
        let pending = pool
            .stage_streaming_request(
                PacketParent::Existing,
                control,
                Duration::from_secs(1),
                sibling_cancellation.clone(),
                None,
            )
            .await
            .unwrap();
        let receipt = pending.request_receipt();
        let response = pending.wait().await.unwrap();
        assert_eq!(response.status, 204);
        assert_eq!(response.headers[PACKET_ACK_HEADER_NAME], "10");
        drop(response);
        assert_eq!(receipt.wait_joined().await, H2RequestJoinOutcome::Joined);
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 5);
    assert_eq!(second_receipt.join_outcome(), None);
    creator.cancel();
    drop(first);
    assert_eq!(
        first_receipt.wait_joined().await,
        H2RequestJoinOutcome::Joined
    );
    let mut second = tokio::time::timeout(Duration::from_secs(1), second.wait())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = [0_u8; 7];
    assert_eq!(second.body.read(&mut bytes).await.unwrap(), 7);
    assert_eq!(&bytes, b"sibling");
    assert_eq!(second.body.read(&mut bytes).await.unwrap(), 0);
    drop(second);
    assert_eq!(
        second_receipt.wait_joined().await,
        H2RequestJoinOutcome::Joined
    );
    assert!(parent.handle.is_healthy());
    drop(parent);
    drop(pool);
    let report = registry.shutdown().await;
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(report.is_quiescent(), "{report:?}");
    assert_eq!(report.parent_tasks_started, 1);
    assert_eq!(report.h2_connections, 1);
    assert_eq!(report.reality_authenticated_connections, 0); // Duplex, not Reality evidence.
    assert_eq!(report.streams_opened, 6);
    assert_eq!(report.request_tasks_started, 6);
    assert_eq!(report.parent_panics + report.request_panics, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn native_packet_known_ack_survives_late_cancel_until_actual_join() {
    let token = CancellationToken::new();
    let context = ParentCancellation::native(token.clone());
    let ownership = ParentTaskOwnership::new(Arc::clone(&context.counters));
    let receipt = H2RequestJoinReceipt::new(Arc::clone(&ownership.completion));
    let (commands, mut receiver) = mpsc::channel(1);
    let exchange = NativeH2PacketExchange {
        test_packet: None,
        permit: commands.reserve_owned().await.unwrap(),
        prepared: prepared(),
        cancellation: H2RequestCancellation::single(token.clone()),
        deadline: None,
        receipt: receipt.clone(),
    };
    let mut commit = Box::pin(exchange.commit());
    assert!(
        commit
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let ParentCommand::Packet(command) = receiver.try_recv().unwrap() else {
        panic!("packet command");
    };
    let expected = PacketCommittedOutcome::Response {
        status: 204,
        ack: PacketHttpAck::Value(b"10".to_vec()),
    };
    let sent = expected.clone();
    let (acked, ack) = oneshot::channel();
    let (finish, finished) = oneshot::channel();
    ownership.spawn(
        async move {
            let _ = command.reply.send(sent);
            acked.send(()).unwrap();
            finished.await.unwrap();
            false
        },
        1,
        Some(receipt.clone()),
    );
    ack.await.unwrap();
    token.cancel();
    assert!(
        commit
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(receipt.join_outcome(), None);
    finish.send(()).unwrap();
    assert_eq!(ownership.join_next().await, Some(false));
    assert_eq!(commit.await, expected);
    assert_eq!(receipt.join_outcome(), Some(H2RequestJoinOutcome::Joined));
    assert_eq!(
        context
            .counters
            .request_owners_created
            .load(Ordering::Relaxed),
        context
            .counters
            .request_owners_dropped
            .load(Ordering::Relaxed)
    );
}

async fn run_pair_peer(
    incoming: &mut mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) -> Vec<(Method, u32)> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(2);
    let mut connection = builder
        .handshake::<_, Bytes>(incoming.recv().await.unwrap())
        .await
        .unwrap();
    let (payload, bytes) = oneshot::channel();
    let mut payload = Some(payload);
    let mut bytes = Some(bytes);
    let mut tasks = JoinSet::new();
    let mut ids = Vec::new();
    while let Some(Ok((mut request, mut respond))) = connection.accept().await {
        ids.push((
            request.method().clone(),
            request.body().stream_id().as_u32(),
        ));
        let mut response = respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        if request.method() == Method::POST {
            let payload = payload.take().unwrap();
            tasks.spawn(async move {
                let mut collected = Vec::new();
                while let Some(data) = request.body_mut().data().await {
                    let data = data.unwrap();
                    collected.extend_from_slice(&data);
                    request
                        .body_mut()
                        .flow_control()
                        .release_capacity(data.len())
                        .unwrap();
                }
                payload.send(collected).unwrap();
                response
                    .send_data(Bytes::from_static(b"padding"), true)
                    .unwrap();
            });
        } else {
            let bytes = bytes.take().unwrap();
            tasks.spawn(async move {
                response
                    .send_data(Bytes::from(bytes.await.unwrap()), true)
                    .unwrap();
            });
        }
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    ids
}

fn assert_pair_terminal(ids: &[(Method, u32)], report: &NativeH2RegistryReport) {
    assert_eq!(ids, &[(Method::POST, 1), (Method::GET, 3)]);
    assert!(report.is_quiescent(), "{report:?}");
    assert_eq!(
        (
            report.request_tasks_started,
            report.request_slots_started,
            report.streams_opened
        ),
        (1, 2, 2)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_pair_shares_one_join_receipt_for_two_real_streams() {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let (servers, mut incoming) = mpsc::unbounded_channel();
    let pool = NativeH2ParentPool::with_connector(
        NativeConnector::Duplex(servers),
        CancellationToken::new(),
        registry.clone(),
        None,
    );
    let peer = tokio::spawn(async move { run_pair_peer(&mut incoming).await });
    let token = CancellationToken::new();
    let cancellation = H2RequestCancellation::single(token);
    let (mut upload, post, get) = pool
        .open_streaming_pair(
            PacketParent::Existing,
            H2AsyncStreamingPairRequest {
                upload_request: request(Method::POST, "pair"),
                download_request: request(Method::GET, "pair"),
                header_timeout: Duration::from_secs(2),
                upload_cancellation: cancellation.clone(),
                download_cancellation: cancellation,
                outer_deadline: None,
            },
        )
        .await
        .unwrap();
    let receipt = upload.request_receipt();
    assert!(
        receipt.same_request(&post.request_receipt())
            && receipt.same_request(&get.request_receipt())
    );
    assert_eq!(
        upload.write_with_deadline(b"paired", None).await.unwrap(),
        6
    );
    upload.close_write_with_deadline(None).await.unwrap();
    let mut post = post.wait().await.unwrap();
    post.body.discard_payload();
    let mut get = get.wait().await.unwrap();
    let mut received = [0_u8; 6];
    assert_eq!(get.body.read(&mut received).await.unwrap(), 6);
    assert_eq!(&received, b"paired");
    assert_eq!(get.body.read(&mut received).await.unwrap(), 0);
    drop(get);
    drop(post);
    drop(upload);
    assert_eq!(receipt.wait_joined().await, H2RequestJoinOutcome::Joined);
    drop(pool);
    let report = registry.shutdown().await;
    let ids = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert_pair_terminal(&ids, &report);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end async H2 parent test keeps sequential protocol assertions in one test"
)]
async fn native_actual_send_window_cancel_resets_only_upload_and_joins() {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let peer = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.initial_window_size(0);
        let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
        let mut tasks = JoinSet::new();
        let mut gets = 0;
        while let Some(Ok((mut request, mut respond))) = connection.accept().await {
            if request.method() == Method::POST {
                let response = respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                tasks.spawn(async move {
                    let _response = response;
                    let result = request.body_mut().data().await;
                    matches!(result, Some(Err(error)) if error.reason() == Some(h2::Reason::CANCEL))
                });
            } else {
                gets += 1;
                let mut response = respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                response.send_data(Bytes::from_static(b"ok"), true).unwrap();
            }
        }
        let mut cancelled = false;
        while let Some(result) = tasks.join_next().await {
            cancelled |= result.unwrap();
        }
        (gets, cancelled)
    });
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    let context = ParentCancellation::native(CancellationToken::new());
    let ownership = ParentTaskOwnership::new(Arc::clone(&context.counters));
    ownership.start_connection(drive_h2_with_opening(
        connection,
        sender.clone(),
        Arc::new(LongGetAdmission::default()),
        Arc::new(Mutex::new(())),
        Arc::new(Notify::new()),
        |_| {},
    ));
    let mut sender = sender.ready().await.unwrap();
    let (response, stream) = sender
        .send_request(request(Method::POST, "upload"), false)
        .unwrap();
    let response = response.await.unwrap();
    let (body, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    body.send(StreamingUploadEvent::Data(Bytes::from_static(
        b"not-delivered",
    )))
    .await
    .unwrap();
    let (_abort, aborted) = oneshot::channel();
    let token = CancellationToken::new();
    let request_cancellation = H2RequestCancellation::single(token.clone());
    let mut upload = Box::pin(forward_streaming_upload(
        stream,
        receiver,
        aborted,
        context.clone(),
        request_cancellation,
        None,
        None,
    ));
    assert!(
        upload
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(
        context.counters.send_capacity_waits.load(Ordering::Relaxed),
        1
    );
    let receipt = H2RequestJoinReceipt::new(Arc::clone(&ownership.completion));
    ownership.spawn(upload, 1, Some(receipt.clone()));
    token.cancel();
    assert_eq!(ownership.join_next().await, Some(false));
    assert_eq!(receipt.wait_joined().await, H2RequestJoinOutcome::Joined);
    drop(response);
    drop(body);
    let (sibling, sibling_send) = sender
        .send_request(request(Method::GET, "sibling"), true)
        .unwrap();
    let mut sibling = sibling.await.unwrap().into_body();
    let bytes = sibling.data().await.unwrap().unwrap();
    assert_eq!(bytes.as_ref(), b"ok");
    sibling
        .flow_control()
        .release_capacity(bytes.len())
        .unwrap();
    assert!(sibling.data().await.is_none());
    drop(sibling);
    drop(sibling_send);
    drop(sender);
    ownership.cleanup().await;
    let observed = tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed, (1, true));
    assert_eq!(
        context
            .counters
            .connection_tasks_started
            .load(Ordering::Relaxed),
        context
            .counters
            .connection_tasks_joined
            .load(Ordering::Relaxed)
    );
    assert_eq!(
        context
            .counters
            .request_owners_created
            .load(Ordering::Relaxed),
        context
            .counters
            .request_owners_dropped
            .load(Ordering::Relaxed)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_unstarted_command_receipt_is_explicit_and_allocates_no_task() {
    let ownership = ParentTaskOwnership::new(Arc::default());
    let receipt = H2RequestJoinReceipt::new(Arc::clone(&ownership.completion));
    let (reply, pending) = response_channel(
        receipt.clone(),
        H2RequestCancellation::single(CancellationToken::new()),
        None,
    );
    ParentCommand::Streaming(StreamingCommand {
        request: request(Method::GET, "queued"),
        header_deadline: Instant::now() + Duration::from_secs(1),
        request_cancellation: None,
        reply,
        preserve_packet_upload_slot: true,
    })
    .reject_unstarted();
    assert!(matches!(
        pending.wait().await,
        Err(H2StreamingOpenError::ConnectionLost)
    ));
    assert_eq!(
        receipt.wait_joined().await,
        H2RequestJoinOutcome::NotStarted
    );
    assert_eq!(
        ownership
            .counters
            .request_tasks_started
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_parent_panic_rescue_survives_dropped_waiter_and_joins_children() {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let context = ParentCancellation::native(CancellationToken::new());
    let ownership = Arc::new(ParentTaskOwnership::with_progress(
        Arc::clone(&context.counters),
        Arc::clone(&registry.inner.changed),
    ));
    let child = H2RequestJoinReceipt::new(Arc::clone(&ownership.completion));
    let queued = H2RequestJoinReceipt::new(Arc::clone(&ownership.completion));
    let task_ownership = Arc::clone(&ownership);
    let task_child = child.clone();
    registry
        .start(
            async move {
                task_ownership.start_connection(std::future::pending());
                task_ownership.spawn(std::future::pending(), 1, Some(task_child));
                panic!("intentional native parent ownership control panic");
            },
            context.token.clone(),
            Arc::clone(&ownership),
        )
        .unwrap();
    loop {
        let changed = ownership.completion.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if ownership.completion.finished.load(Ordering::Acquire) {
            break;
        }
        changed.await;
    }
    let mut waiting = Box::pin(queued.wait_joined());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(waiting); // Handles and the in-progress cleanup stay in RegistryState.
    assert!(!registry.snapshot().is_quiescent());
    assert_eq!(child.wait_joined().await, H2RequestJoinOutcome::Cancelled);
    assert_eq!(
        queued.wait_joined().await,
        H2RequestJoinOutcome::ParentPanicked
    );
    let report = registry.shutdown().await;
    assert!(report.is_quiescent(), "{report:?}");
    assert_eq!(report.parent_panics, 1);
    assert_eq!(report.request_tasks_cancelled_joined, 1);
    assert_eq!(
        report.connection_tasks_started,
        report.connection_tasks_joined
    );
    assert_eq!(report, registry.shutdown().await);
}
