// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real h2 producer controls; not Core or P01 workload qualification.
use super::*;
use crate::xhttp_h2_parent::{
    ControlObserver, ObservedIo, StreamingBodyControl, StreamingBodyEvent, forward_streaming_body,
};

#[allow(
    clippy::too_many_lines,
    reason = "Keep original peer/client/forwarder ownership and all typed outcomes together"
)]
async fn actual_response(end: bool, reason: h2::Reason, late_binding: bool) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (headers_seen, seen) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .handshake::<_, Bytes>(server)
            .await
            .unwrap();
        let mut seen = Some(seen);
        let mut tasks = JoinSet::new();
        let mut accepted = 0;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) = request.unwrap();
            accepted += 1;
            let seen = seen.take().unwrap();
            tasks.spawn(async move {
                let mut response = respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                seen.await.unwrap();
                if end && reason == h2::Reason::NO_ERROR {
                    response
                        .send_data(Bytes::from_static(b"complete"), false)
                        .unwrap();
                    response.send_data(Bytes::new(), true).unwrap();
                    // Dropping original server receive interest with response
                    // already complete schedules the real library NO_ERROR.
                    drop(response);
                    drop(request);
                    drop(respond);
                } else {
                    if end {
                        response.send_data(Bytes::new(), true).unwrap();
                    }
                    response.send_reset(reason);
                    drop(response);
                    drop(request);
                    drop(respond);
                }
            });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
        }
        accepted
    });
    let observer = ControlObserver::default();
    let owner = 7;
    let observed_io = ObservedIo::new(client, observer.clone(), owner);
    let connection_id = observed_io.connection_id();
    let (sender, connection) = h2::client::handshake(observed_io).await.unwrap();
    let driver = tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let open = observer.begin_response_open(owner, connection_id, 0);
    let (response, mut upload) = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("https://example.com/response60")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let stream = response.stream_id().as_u32();
    let mut open = Some(open);
    let mut witness = if late_binding {
        None
    } else {
        open.take().unwrap().bind(stream)
    };
    let response = response.await.unwrap();
    headers_seen.send(()).unwrap();
    // This waits on the original h2 state, not a sleep or raw-frame guess.
    // The server reset has been processed before the response DATA is polled.
    let received_reason = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| upload.poll_reset(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    if late_binding {
        witness = open.take().unwrap().bind(stream);
    }
    let witness = witness.unwrap();
    witness.headers_accepted(stream);
    let counters = Arc::new(ParentDriverCounters::with_control_observer(
        observer.clone(),
        owner,
        Arc::default(),
    ));
    let cancellation = ParentCancellation {
        token: CancellationToken::new(),
        policy: ParentWaitPolicy::NativeEvent,
        counters,
    };
    let (events, mut receiver) = mpsc::channel(8);
    let (cancel, cancelled) = oneshot::channel();
    let control = Arc::new(StreamingBodyControl::new(cancel));
    let forward = tokio::spawn(forward_streaming_body(
        response.into_body(),
        events,
        cancelled,
        cancellation,
        control,
        Some(witness),
    ));
    let mut body = Vec::new();
    let mut ended = false;
    let mut failure = None;
    while let Some(event) = receiver.recv().await {
        match event {
            StreamingBodyEvent::Data(bytes) => body.extend_from_slice(&bytes),
            StreamingBodyEvent::End => {
                ended = true;
                break;
            }
            StreamingBodyEvent::Error(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    let retired = forward.await.unwrap();
    // The old zero-byte upload End send may see the existing stream reset.
    // No claim is made that an END_STREAM reached the already-ended peer.
    let end_send = upload.send_data(Bytes::new(), true);
    drop(upload);
    drop(sender);
    let driver_result = tokio::time::timeout(Duration::from_secs(2), driver)
        .await
        .unwrap()
        .unwrap();
    let peer_count = tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
    let report = observer.snapshot();
    eprintln!(
        "H2_RESPONSE_COMPLETE_REAL|end={end}|reason={reason:?}|late_binding={late_binding}|received={received_reason:?}|body={body:?}|ended={ended}|failure={failure:?}|original_end_send={end_send:?}|driver={driver_result:?}|peer_requests={peer_count}|report={report:?}"
    );
    assert_eq!(received_reason, reason);
    assert!(!retired);
    assert!(driver_result.is_ok());
    assert_eq!(peer_count, 1);
    assert_eq!(report.response_completion.active_open_guards, 0);
    assert_eq!(report.response_completion.active_witnesses, 0);
    assert_eq!(
        report.response_completion.witnesses_bound,
        report.response_completion.witnesses_dropped
    );
    assert!(report.received.complete_rst_frames >= 1);
    if end && reason == h2::Reason::NO_ERROR {
        assert_eq!(body, b"complete");
        assert!(ended);
        assert!(failure.is_none());
        assert_eq!(report.response_completion.preserved_complete_no_error, 1);
        let proof = report.response_completion.last_complete.unwrap();
        assert_eq!(proof.stream_id, stream);
        assert_eq!(proof.data_frames, 2);
        assert_eq!(proof.data_bytes, 8);
        assert_eq!(proof.eos_payload_bytes, 0);
        assert!(proof.reset_order > proof.eos_order);
    } else {
        assert!(!ended);
        let error = failure.unwrap();
        assert!(error.is_remote() && error.is_reset());
        assert_eq!(error.reason(), Some(reason));
        assert_eq!(report.response_completion.preserved_complete_no_error, 0);
    }
}
#[tokio::test(flavor = "current_thread")]
async fn actual_h2_data_eos_then_implicit_no_error_keeps_completed_response() {
    actual_response(true, h2::Reason::NO_ERROR, false).await;
}
#[tokio::test(flavor = "current_thread")]
async fn actual_h2_early_response_before_stream_binding_keeps_accepted_eos_proof() {
    actual_response(true, h2::Reason::NO_ERROR, true).await;
}
#[tokio::test(flavor = "current_thread")]
async fn actual_h2_no_error_without_data_eos_remains_error() {
    actual_response(false, h2::Reason::NO_ERROR, false).await;
}
#[tokio::test(flavor = "current_thread")]
async fn actual_h2_other_reset_reason_remains_error() {
    actual_response(true, h2::Reason::CANCEL, false).await;
}
