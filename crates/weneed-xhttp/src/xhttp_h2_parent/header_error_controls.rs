// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const REASONS: [h2::Reason; 3] = [
    h2::Reason::REFUSED_STREAM,
    h2::Reason::CANCEL,
    h2::Reason::NO_ERROR,
];

async fn submit_header_reset(commands: &mpsc::Sender<ParentCommand>) -> H2StreamingOpenError {
    let (body, body_receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (abort, aborted) = oneshot::channel();
    let (reply, response) = std_mpsc::sync_channel(1);
    commands.send(ParentCommand::StreamingUpload(StreamingUploadCommand {
        request: Request::builder().method(Method::POST).uri("https://example.com/header-reset225").body(()).unwrap(),
        header_deadline: Instant::now() + Duration::from_secs(3),
        body: body_receiver,
        aborted,
        request_cancellation: H2RequestCancellation::single(CancellationToken::new()),
        reply: StreamingUploadReply::Response(reply.into()),
    })).await.unwrap();
    let result = tokio::task::spawn_blocking(move || response.recv_timeout(Duration::from_secs(3)).unwrap()).await.unwrap();
    drop(body);
    drop(abort);
    match result {
        Ok(_) => panic!("Header reset must not become a successful response"),
        Err(error) => error,
    }
}

async fn reset_peer(server: tokio::io::DuplexStream) -> Vec<u32> {
    let mut connection = h2::server::handshake(server).await.unwrap();
    let mut streams = Vec::new();
    for reason in REASONS {
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        streams.push(request.body().stream_id().as_u32());
        // Actual peer RST before any response headers or body, not a synthetic
        // h2::Error and not a local caller cancellation.
        respond.send_reset(reason);
        drop(request);
    }
    let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(collect_request_body(&mut request).await, [] as [u8; 0]);
    let response = http::Response::builder().status(204).body(()).unwrap();
    respond.send_response(response, true).unwrap();
    while connection.accept().await.is_some() {}
    streams
}

fn verify_event(report: &[String], fact: H2ControlFrameFact, registration: u64, reason: h2::Reason) {
    let prefix = format!("stream_open:original_h2_error%7Cstage=upload_response_headers;owner={};connection={};stream={};registration={registration};reason=Some({reason:?});remote=true;reset=true;goaway=false;io=false;io_kind=None;raw=None", fact.owner_id, fact.connection_id, fact.stream_id);
    assert_eq!(report.iter().map(|s| s.matches(&prefix).count()).sum::<usize>(), 1);
}

async fn actual_header_resets(observe: bool) {
    assert_eq!(crate::h2_diag_observe::enabled(), observe, "fresh process with explicit observation environment required");
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (commands, receiver) = mpsc::channel(4);
    let healthy = Arc::new(AtomicBool::new(true));
    let cancellation: ParentCancellation = CancellationToken::new().into();
    let counters = Arc::clone(&cancellation.counters);
    let observer = counters.control_frames.clone();
    let worker = tokio::spawn(run_parent_driver(client, receiver, Arc::clone(&healthy), cancellation));
    let peer = tokio::spawn(reset_peer(server));
    let mut observed_streams = Vec::new();
    for reason in REASONS {
        assert_eq!(submit_header_reset(&commands).await, H2StreamingOpenError::Transport);
        assert!(healthy.load(Ordering::Acquire));
        let frame = observer.snapshot();
        let rst = frame.received.last_rst.unwrap();
        assert_eq!(rst.error_code, u32::from(reason));
        assert_eq!(rst.connection_id, counters.control_connection_id.load(Ordering::Relaxed));
        assert_eq!(rst.owner_id, counters.control_owner_id.load(Ordering::Relaxed));
        observed_streams.push(rst.stream_id);
        if observe {
            verify_event(&crate::h2_diag_observe::report_lines(), rst, frame.response_completion.open_guards_started, reason);
        } else {
            assert_eq!(crate::h2_diag_observe::report_lines(), [] as [std::string::String; 0]);
        }
        println!("HEADER_ERROR_CONTROL|reason={reason:?}|owner={}|connection={}|stream={}|outcome=Transport|healthy=true|observed={observe}", rst.owner_id, rst.connection_id, rst.stream_id);
    }
    assert_eq!(submit_request(&commands, prepared_request()).await, PacketCommittedOutcome::Response { status: 204 });
    assert!(healthy.load(Ordering::Acquire));
    drop(commands);
    let driver = tokio::time::timeout(Duration::from_secs(3), worker).await.unwrap().unwrap();
    let peer_streams = tokio::time::timeout(Duration::from_secs(3), peer).await.unwrap().unwrap();
    assert_eq!(observed_streams, peer_streams);
    // SyncPoll intentionally cancels and joins its connection task at final
    // parent cleanup. Preserve that existing contract; do not call it a
    // graceful connection exit or change production cleanup for this probe.
    assert!(driver.connection_aborted && driver.request_join_errors.is_empty());
    assert_eq!(driver.requests_joined, 4);
    assert!(driver.connection_join_error.as_ref().is_some_and(tokio::task::JoinError::is_cancelled));
    assert!(driver.connection_result.is_none());
    let report = observer.snapshot();
    assert_eq!(report.response_completion.active_witnesses, 0);
    assert_eq!(report.response_completion.active_open_guards, 0);
    assert_eq!(report.response_completion.invalid_observations, 0);
    println!("HEADER_ERROR_CLOSED|requests=4|peer_streams={peer_streams:?}|parent_joined=true|peer_joined=true|sync_connection_task=cancelled_and_joined|active_witnesses=0|active_open_guards=0");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "fresh WENEED_H2_DIAG_OBSERVE=1 real h2 header-reset observation"]
async fn real_peer_header_resets_keep_reason_and_bound_identity() {
    actual_header_resets(true).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "fresh WENEED_H2_DIAG_OBSERVE=0 proves unchanged outcome without output"]
async fn disabled_observation_keeps_header_reset_outcomes() {
    actual_header_resets(false).await;
}

#[test]
#[ignore = "fresh WENEED_H2_DIAG_OBSERVE=1 missing identity must remain missing"]
fn synthetic_error_does_not_invent_remote_reset_or_identity() {
    assert!(crate::h2_diag_observe::enabled());
    observe_streaming_header_error(&AwaitFailure::Cancelled, None);
    observe_streaming_header_error(&AwaitFailure::TimedOut, None);
    let failure = AwaitFailure::Inner(h2::Error::from(h2::Reason::PROTOCOL_ERROR));
    observe_streaming_header_error(&failure, None);
    assert_eq!(streaming_open_failure(&failure), (H2StreamingOpenError::Transport, false));
    let lines = crate::h2_diag_observe::report_lines().join("\n");
    assert_eq!(lines.matches("stream_open:original_h2_error%7C").count(), 1);
    assert!(lines.contains("identity=unavailable;reason=Some(PROTOCOL_ERROR);remote=false;reset=false;goaway=false;io=false;io_kind=None;raw=None"));
}
