// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Copy, Debug)]
enum RetirementOrder {
    AfterPeerEof,
    BeforeUploadPump,
    ExplicitCancelBeforeUploadPump,
    ExplicitAbortBeforeUploadPump,
    UnclosedDropBeforeUploadPump,
}

#[derive(Debug)]
struct PeerEnd {
    stream: u32,
    eof: bool,
    reason: Option<h2::Reason>,
    remote: bool,
    reset: bool,
}

fn finish_writer(
    writer: &mut VlessXhttpClientWriteHalf,
    order: RetirementOrder,
) {
    if !matches!(order, RetirementOrder::UnclosedDropBeforeUploadPump) {
        writer.close_write().unwrap();
    }
}

fn cancel_when_requested(order: RetirementOrder, token: &CancellationToken) {
    if matches!(order, RetirementOrder::ExplicitCancelBeforeUploadPump) {
        token.cancel();
    }
}

fn read_echo(reader: &mut VlessXhttpClientReadHalf, expected: &[u8]) {
    let mut reply = Vec::new();
    reader.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, expected);
}

async fn observe_end(order: RetirementOrder) -> PeerEnd {
    const PAYLOAD: &[u8] = b"bounded-upload-finish-control";
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-one", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    ).unwrap();
    let endpoint_cancel = CancellationToken::new();
    let request_cancel = CancellationToken::new();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(), servers, endpoint_cancel.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(plan, pool, endpoint_cancel));
    let establish_endpoint = Arc::clone(&endpoint);
    let establish_cancel = request_cancel.clone();
    let establish = tokio::task::spawn_blocking(move || {
        establish_endpoint.establish(
            &RoutingDestination::new(Network::Tcp, Host::Domain(DomainName::new("target.example").unwrap()), 443),
            Instant::now() + Duration::from_secs(3), &establish_cancel,
        ).unwrap()
    });
    let transport = server_receiver.recv().await.unwrap();
    let (peer_end_tx, peer_end_rx) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(transport).await.unwrap();
        let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
        let driver = TestH2Driver(tokio::spawn(async move { while connection.accept().await.is_some() {} }));
        let stream = request.body().stream_id().as_u32();
        let first = request.body_mut().data().await.unwrap().unwrap();
        request.body_mut().flow_control().release_capacity(first.len()).unwrap();
        let mut cursor = Cursor::new(first.as_ref());
        decode_request(&mut cursor).unwrap();
        let offset = usize::try_from(cursor.position()).unwrap();
        let mut uploaded = first[offset..].to_vec();
        let mut response = respond.send_response(http::Response::builder().status(200).body(()).unwrap(), false).unwrap();
        response.send_data(Bytes::from_static(&[0, 0]), false).unwrap();
        while uploaded.len() < PAYLOAD.len() {
            let data = request.body_mut().data().await.unwrap().unwrap();
            request.body_mut().flow_control().release_capacity(data.len()).unwrap();
            uploaded.extend_from_slice(&data);
        }
        assert_eq!(uploaded, PAYLOAD);
        // A peer may finish its response while the request half is still open.
        response.send_data(Bytes::from_static(PAYLOAD), true).unwrap();
        let outcome = loop { break match request.body_mut().data().await {
            None => PeerEnd { stream, eof: true, reason: None, remote: false, reset: false },
            Some(Err(error)) => PeerEnd { stream, eof: false, reason: error.reason(), remote: error.is_remote(), reset: error.is_reset() },
            Some(Ok(bytes)) if bytes.is_empty() => continue,
            Some(Ok(bytes)) => panic!("Unexpected extra upload bytes: {}", bytes.len()),
        }};
        peer_end_tx.send(outcome).unwrap();
        driver
    });
    let session = establish.await.unwrap();
    let explicit_abort = matches!(order, RetirementOrder::ExplicitAbortBeforeUploadPump)
        .then(|| session.abort_handle());
    let (read_tx, read_rx) = tokio::sync::oneshot::channel();
    let (close_tx, close_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (drop_tx, drop_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (dropped_tx, dropped_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let application = tokio::task::spawn_blocking(move || {
        let (mut reader, mut writer) = session.into_parts();
        writer.write_all(PAYLOAD).unwrap();
        read_echo(&mut reader, PAYLOAD);
        read_tx.send(()).unwrap();
        close_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        finish_writer(&mut writer, order);
        closed_tx.send(()).unwrap();
        if matches!(order, RetirementOrder::AfterPeerEof) {
            drop_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        cancel_when_requested(order, &request_cancel);
        if let Some(abort) = explicit_abort {
            abort.abort();
        }
        drop(writer);
        drop(reader);
        dropped_tx.send(()).unwrap();
    });
    tokio::time::timeout(Duration::from_secs(3), read_rx).await.unwrap().unwrap();
    // This current-thread runtime is deliberately held while the independent
    // sync caller queues End. No parent pump can poll between this command and
    // the acknowledgement. This is a bounded scheduling control, not a delay
    // or modification of the product's cancellation/close implementation.
    close_tx.send(()).unwrap();
    closed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    if !matches!(order, RetirementOrder::AfterPeerEof) {
        dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    let outcome = tokio::time::timeout(Duration::from_secs(3), peer_end_rx).await.unwrap().unwrap();
    if matches!(order, RetirementOrder::AfterPeerEof) {
        drop_tx.send(()).unwrap();
        dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    application.await.unwrap();
    let driver = peer.await.unwrap();
    let report = endpoint.shutdown();
    assert_eq!(report.parent_workers_remaining(), 0);
    tokio::time::timeout(Duration::from_secs(1), driver.join()).await.unwrap().unwrap();
    println!("UPLOAD_FINISH_CONTROL|order={order:?}|stream={}|eof={}|reason={:?}|remote={}|reset={}|payload_verified=true|response_eof_observed=true|close_write_ok={}|workers_remaining=0", outcome.stream, outcome.eof, outcome.reason, outcome.remote, outcome.reset, !matches!(order, RetirementOrder::UnclosedDropBeforeUploadPump));
    outcome
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded real H2 stream scheduling control"]
async fn processed_upload_end_survives_normal_session_drop() {
    assert!(observe_end(RetirementOrder::AfterPeerEof).await.eof);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "bounded queued-End regression; old product must retain its failure"]
async fn queued_upload_end_must_survive_normal_session_drop() {
    let result = observe_end(RetirementOrder::BeforeUploadPump).await;
    assert!(result.eof, "QUEUED_UPLOAD_END_CANCELLED_BY_NORMAL_DROP: {result:?}");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit caller cancellation remains cancellation"]
async fn explicit_cancel_still_resets_queued_upload_end() {
    let result = observe_end(RetirementOrder::ExplicitCancelBeforeUploadPump).await;
    assert!(!result.eof);
    assert_eq!(result.reason, Some(h2::Reason::CANCEL));
    assert!(result.remote && result.reset);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit abort remains effective after close_write returned"]
async fn explicit_abort_still_resets_queued_upload_end() {
    let result = observe_end(RetirementOrder::ExplicitAbortBeforeUploadPump).await;
    assert!(!result.eof && result.remote && result.reset);
    assert_eq!(result.reason, Some(h2::Reason::CANCEL));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "dropping an unclosed writer must not fabricate upload EOF"]
async fn unclosed_writer_drop_still_resets_upload() {
    let result = observe_end(RetirementOrder::UnclosedDropBeforeUploadPump).await;
    assert!(!result.eof && result.remote && result.reset);
    assert_eq!(result.reason, Some(h2::Reason::CANCEL));
}
