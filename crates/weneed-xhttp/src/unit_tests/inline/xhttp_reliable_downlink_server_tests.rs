// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use http::Request;
use tokio::io::duplex;
use tokio::time::sleep;
use weneed_transport_core::downlink::{decode_frame, validate_preface};

fn reliable_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    headers
}

fn test_active_sink(
    generation: DownlinkSinkGeneration,
    frames: mpsc::Sender<SinkMessage>,
) -> ActiveSink {
    let abort = CancellationToken::new();
    let worker_abort = abort.clone();
    let worker = tokio::spawn(async move {
        wait_cancelled(worker_abort).await;
    });
    ActiveSink {
        generation,
        confirm_staging: false,
        frames,
        abort,
        worker,
    }
}

#[test]
fn classifier_keeps_legacy_and_packet_up_outside_reliable_state() {
    let empty = HeaderMap::new();
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &empty, true, false, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
    let headers = reliable_headers();
    assert_eq!(
        classify_reliable_downlink_request(&Method::POST, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, true, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, false).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, false, false, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
    let mut sessionless_resume = headers.clone();
    sessionless_resume.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("0"),
    );
    assert_eq!(
        classify_reliable_downlink_request(
            &Method::GET,
            &sessionless_resume,
            false,
            false,
            true,
        )
        .unwrap(),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None
        }
    );
    let mut sessionless_close = headers;
    sessionless_close.insert(
        protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(
            &Method::GET,
            &sessionless_close,
            false,
            false,
            true,
        )
        .unwrap(),
        ReliableDownlinkRequest::Close
    );
    sessionless_close.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("not-an-offset"),
    );
    assert_eq!(
        classify_reliable_downlink_request(
            &Method::GET,
            &sessionless_close,
            false,
            false,
            true,
        )
        .unwrap(),
        ReliableDownlinkRequest::Close
    );
}

#[test]
fn classifier_is_exact_and_rejects_ambiguous_controls() {
    let mut headers = reliable_headers();
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false
        }
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("0"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None
        }
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("17"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 17,
            fencing_attempt: None
        }
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::AckOnly { offset: 17 }
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::ConflictingControls
    );
}

#[test]
fn classifier_accepts_fencing_offer_only_on_initial_attach() {
    let mut headers = reliable_headers();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true
        }
    );

    // An unknown fencing value with no attempt is an ignorable future offer.
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static("2"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false
        }
    );

    // A bare fencing offer is never lawful on a resume.
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("41"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::FencingOfferOnResume
    );
}

#[test]
fn classifier_accepts_canonical_fencing_attempt_only_on_resume() {
    let mut headers = reliable_headers();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("41"),
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 41,
            fencing_attempt: Some(3)
        }
    );

    // An attempt without a resume ACK is rejected, both on an initial
    // request and on a close control.
    headers.remove(protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME));
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::FencingAttemptNotResume
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::FencingAttemptNotResume
    );
}

#[test]
fn classifier_rejects_invalid_fencing_attempt_combinations_and_values() {
    fn fencing_headers(
        attempt: Option<&'static str>,
        fencing: Option<&'static str>,
    ) -> HeaderMap {
        let mut headers = reliable_headers();
        headers.insert(
            protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
            HeaderValue::from_static("41"),
        );
        if let Some(fencing) = fencing {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                HeaderValue::from_static(fencing),
            );
        }
        if let Some(attempt) = attempt {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
                HeaderValue::from_static(attempt),
            );
        }
        headers
    }

    // An attempt requires exactly one exact fencing/1 header.
    let headers = fencing_headers(Some("3"), None);
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::InvalidFencingAttemptCombination
    );
    let mut headers = fencing_headers(Some("3"), Some("1"));
    headers.append(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::InvalidFencingAttemptCombination
    );
    let mut headers = fencing_headers(Some("3"), Some("1"));
    headers.append(
        protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::InvalidFencingAttemptCombination
    );

    // The attempt is one canonical, non-zero decimal uint64.
    for bad in ["0", "01", "abc", "+1", "1.5", "", "18446744073709551616"] {
        let headers = fencing_headers(Some(bad), Some("1"));
        assert_eq!(
            classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
                .unwrap_err(),
            ReliableDownlinkRequestError::InvalidFencingAttemptValue,
            "attempt {bad:?} must be rejected"
        );
    }
    let headers = fencing_headers(Some("18446744073709551615"), Some("1"));
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 41,
            fencing_attempt: Some(u64::MAX)
        }
    );

    // An attempt is rejected on an ACK-only control as well.
    let mut headers = fencing_headers(Some("3"), Some("1"));
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true)
            .unwrap_err(),
        ReliableDownlinkRequestError::FencingAttemptNotResume
    );

    // Without the exact reliable capability the headers are ignored.
    let mut headers = HeaderMap::new();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("not-a-number"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::GET, &headers, true, false, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );
}

#[test]
fn fencing_echo_maps_from_classification() {
    assert_eq!(
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true
        }
        .fencing_echo(),
        FencingEcho::Offer
    );
    assert_eq!(
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false
        }
        .fencing_echo(),
        FencingEcho::None
    );
    assert_eq!(
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 41,
            fencing_attempt: Some(3)
        }
        .fencing_echo(),
        FencingEcho::Attempt(3)
    );
    assert_eq!(
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 41,
            fencing_attempt: None
        }
        .fencing_echo(),
        FencingEcho::None
    );
    assert_eq!(
        ReliableDownlinkRequest::Close.fencing_echo(),
        FencingEcho::None
    );
}

#[test]
fn fencing_evidence_echoes_offer_and_attempt_like_the_go_hub() {
    // Initial attach that carried a fencing offer: fencing header alone.
    let headers = streaming_response_headers_with_applied(
        ReliableDownlinkH2Policy::default(),
        &HeaderMap::new(),
        None,
        FencingEcho::Offer,
    )
    .unwrap();
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert!(!headers.contains_key(protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)));

    // Fenced resume: fencing header plus the identical decimal attempt.
    let headers = streaming_response_headers_with_applied(
        ReliableDownlinkH2Policy::default(),
        &HeaderMap::new(),
        Some(41),
        FencingEcho::Attempt(7),
    )
    .unwrap();
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
        "7"
    );
    // The ACK header family composes unchanged with the fencing echo.
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
        "41"
    );

    // Legacy attempt-less attach: neither fencing header.
    let headers = streaming_response_headers_with_applied(
        ReliableDownlinkH2Policy::default(),
        &HeaderMap::new(),
        None,
        FencingEcho::None,
    )
    .unwrap();
    assert!(!headers.contains_key(protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)));
    assert!(!headers.contains_key(protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)));
}

#[test]
fn fencing_evidence_replaces_configured_values() {
    let mut configured = HeaderMap::new();
    configured.insert(
        protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static("configured-conflict"),
    );
    configured.insert(
        protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("999"),
    );

    let headers = streaming_response_headers_with_applied(
        ReliableDownlinkH2Policy::default(),
        &configured,
        Some(11),
        FencingEcho::Attempt(3),
    )
    .unwrap();
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
        "3"
    );
    assert_eq!(
        headers[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
        "11"
    );

    // The none echo strips configured fencing evidence entirely.
    let headers = streaming_response_headers_with_applied(
        ReliableDownlinkH2Policy::default(),
        &configured,
        None,
        FencingEcho::None,
    )
    .unwrap();
    assert!(!headers.contains_key(protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)));
    assert!(!headers.contains_key(protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)));
}

#[test]
fn no_sse_policy_only_removes_the_optional_content_type() {
    let response = streaming_response(ReliableDownlinkH2Policy::new(false)).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()["x-accel-buffering"], "no");
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert!(
        !response
            .headers()
            .contains_key(protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME))
    );
    assert!(!response.headers().contains_key(CONTENT_TYPE));
}

#[test]
fn authoritative_ack_headers_replace_configured_spoof_values() {
    let mut configured = HeaderMap::new();
    configured.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME),
        HeaderValue::from_static("configured-conflict"),
    );
    configured.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME),
        HeaderValue::from_static("999"),
    );

    let response = streaming_response_with_applied(
        ReliableDownlinkH2Policy::default(),
        &configured,
        Some(7),
        FencingEcho::None,
    )
    .unwrap();
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
        "7"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn write_budgets_enforce_exact_session_and_gateway_limits() {
    let cancellation = CancellationToken::new();
    let gateway = ReliableDownlinkWriteBudget::gateway();
    let session = RealityH2ReliableDownlinkServer::spawn_on_runtime(
        &Handle::current(),
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        gateway.clone(),
    );

    let mut admitted = Vec::new();
    for _ in 0..SESSION_PENDING_WRITE_CALLS {
        admitted.push(session.acquire_write_permits(1).await.unwrap());
    }
    assert_eq!(session.session_write_budget.calls.available_permits(), 0);
    assert!(
        timeout(Duration::from_millis(10), session.acquire_write_permits(1))
            .await
            .is_err()
    );
    admitted.pop();
    admitted.push(session.acquire_write_permits(1).await.unwrap());
    drop(admitted);

    let gateway_calls = Arc::clone(&gateway.calls)
        .acquire_many_owned(u32::try_from(GATEWAY_PENDING_WRITE_CALLS).unwrap())
        .await
        .unwrap();
    assert!(Arc::clone(&gateway.calls).try_acquire_owned().is_err());
    drop(gateway_calls);

    let gateway_bytes = Arc::clone(&gateway.bytes)
        .acquire_many_owned(u32::try_from(GATEWAY_PENDING_WRITE_BYTES).unwrap())
        .await
        .unwrap();
    assert!(Arc::clone(&gateway.bytes).try_acquire_owned().is_err());
    drop(gateway_bytes);

    let session_bytes = Arc::clone(&session.session_write_budget.bytes)
        .acquire_many_owned(u32::try_from(RELIABLE_DOWNLINK_REPLAY_BYTES).unwrap())
        .await
        .unwrap();
    assert!(
        Arc::clone(&session.session_write_budget.bytes)
            .try_acquire_owned()
            .is_err()
    );
    drop(session_bytes);
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn write_larger_than_replay_window_is_rejected_before_admission() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    let oversized = Bytes::from(vec![0; RELIABLE_DOWNLINK_REPLAY_BYTES + 1]);

    assert!(matches!(
        session.write(oversized).await,
        Err(RealityH2ReliableDownlinkServerError::State(
            DownlinkServerError::ReplayWindowFull
        ))
    ));
    assert_eq!(
        session.session_write_budget.calls.available_permits(),
        SESSION_PENDING_WRITE_CALLS
    );
    assert_eq!(
        session.gateway_write_budget.calls.available_permits(),
        GATEWAY_PENDING_WRITE_CALLS
    );
    cancellation.cancel();
}

#[test]
fn failed_initial_attach_schedules_the_non_refreshing_recovery_window() {
    let mut state = DownlinkServer::v9d();
    let plan = state.begin_attach(0, Duration::from_secs(2)).unwrap();
    let mut recovery = None;
    complete_failed_attach(
        &mut state,
        &mut recovery,
        plan.operation(),
        Duration::from_secs(2),
    )
    .unwrap();
    let (_, deadline) = recovery.expect("failed initial attach starts recovery");
    assert_eq!(deadline, Duration::from_secs(32));
    assert!(state.active_sink().is_none());
}

#[test]
fn resume_offset_atomically_acknowledges_before_replay_snapshot() {
    let mut state = DownlinkServer::v9d();
    state.push_data(b"abc").unwrap();

    let (plan, applied) =
        begin_attach_with_ack(&mut state, 3, DownlinkAttachFencing::Legacy, Duration::ZERO)
            .unwrap();

    assert_eq!(applied, 3);
    assert_eq!(state.acknowledged_offset(), 3);
    assert_eq!(state.retained_bytes(), 0);
    assert_eq!(plan.replay(), []);
    assert_eq!(plan.hello_offset(), 3);
}

#[tokio::test(flavor = "current_thread")]
async fn stalled_attach_staging_is_bounded_and_rolls_back_cleanly() {
    let mut state = DownlinkServer::v9d();
    let plan = state.begin_attach(0, Duration::ZERO).unwrap();
    let (frames, _receiver) = mpsc::channel(1);
    let cancellation = CancellationToken::new();
    let shutdown = CancellationToken::new();
    let candidate = test_active_sink(plan.sink(), frames);

    assert!(matches!(
        stage_attach_with_timeout(
            &candidate,
            &plan,
            Duration::from_millis(10),
            &cancellation,
            &shutdown,
        )
        .await,
        Err(ActorError::AttachTimeout)
    ));
    stop_sink(candidate).await.unwrap();

    let mut recovery = None;
    complete_failed_attach(
        &mut state,
        &mut recovery,
        plan.operation(),
        Duration::from_millis(10),
    )
    .unwrap();
    assert!(state.active_sink().is_none());
    assert!(recovery.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn forced_close_preempts_an_in_flight_attach_and_terminates_the_actor() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation).unwrap();
    let (reply, response) = oneshot::channel();
    session
        .send_command(ServerCommand::PrepareAttach {
            resume_offset: 0,
            fencing: DownlinkAttachFencing::Legacy,
            reply,
        })
        .await
        .unwrap();
    let prepared = response.await.unwrap().unwrap();

    session
        .close_with_timeout(Duration::from_millis(10))
        .await
        .unwrap();

    assert_eq!(
        session.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    assert!(prepared.completion.await.unwrap().is_ok());
    drop(prepared.sink);
}

#[tokio::test(flavor = "current_thread")]
async fn session_shutdown_preempts_a_saturated_sink_queue() {
    let mut state = DownlinkServer::v9d();
    let generation = state.begin_attach(0, Duration::ZERO).unwrap().sink();
    let (frames, _receiver) = mpsc::channel(1);
    frames
        .send(SinkMessage::Data(Bytes::from_static(b"occupied")))
        .await
        .unwrap();
    let sink = test_active_sink(generation, frames);
    let cancellation = CancellationToken::new();
    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();

    let (result, ()) = tokio::join!(
        send_sink_data(
            &sink,
            Bytes::from_static(b"blocked"),
            &cancellation,
            &shutdown,
        ),
        async move {
            sleep(Duration::from_millis(10)).await;
            trigger.cancel();
        }
    );

    assert!(matches!(result, Err(ActorError::SinkUnavailable)));
    stop_sink(sink).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn expired_recovery_preempts_an_already_queued_command() {
    let mut state = DownlinkServer::v9d();
    let plan = state.begin_attach(0, Duration::ZERO).unwrap();
    let mut recovery = None;
    complete_failed_attach(&mut state, &mut recovery, plan.operation(), Duration::ZERO)
        .unwrap();
    let recovery = recovery.expect("failed attach starts recovery");

    let (commands, mut command_receiver) = mpsc::channel(1);
    let (reply, _response) = oneshot::channel();
    commands
        .send(ServerCommand::Acknowledge { offset: 0, reply })
        .await
        .unwrap();
    let (_events, mut event_receiver) = watch::channel(None);
    let origin = Instant::now()
        .checked_sub(RELIABLE_DOWNLINK_RECOVERY_TIMEOUT + Duration::from_secs(1))
        .unwrap();

    let turn = timeout(
        Duration::from_millis(100),
        next_actor_turn(
            &mut command_receiver,
            &mut event_receiver,
            CancellationToken::new(),
            CancellationToken::new(),
            origin,
            Some(recovery),
            None,
        ),
    )
    .await
    .expect("an expired recovery deadline must be immediately observable")
    .unwrap();

    assert!(matches!(turn, ActorTurn::Recovery));
}

#[tokio::test(flavor = "current_thread")]
async fn sink_loss_events_coalesce_to_the_latest_generation() {
    let mut state = DownlinkServer::v9d();
    let first = state.begin_attach(0, Duration::ZERO).unwrap();
    let first_generation = first.sink();
    assert!(matches!(
        state
            .complete_attach(first.operation(), AttachOutcome::Ready, Duration::ZERO)
            .unwrap(),
        AttachCompletion::Committed { .. }
    ));
    let second = state.begin_attach(0, Duration::from_secs(1)).unwrap();
    let second_generation = second.sink();

    let (events, mut event_receiver) = watch::channel(None);
    for _ in 0..1_024 {
        publish_sink_lost(&events, first_generation);
    }
    publish_sink_lost(&events, second_generation);
    publish_sink_lost(&events, first_generation);
    let (_commands, mut command_receiver) = mpsc::channel(1);

    let turn = timeout(
        Duration::from_millis(100),
        next_actor_turn(
            &mut command_receiver,
            &mut event_receiver,
            CancellationToken::new(),
            CancellationToken::new(),
            Instant::now(),
            None,
            None,
        ),
    )
    .await
    .expect("the coalesced sink-loss event must be immediately observable")
    .unwrap();

    assert!(matches!(
        turn,
        ActorTurn::Event(Some(ActorEvent::SinkLost(generation)))
            if generation == second_generation
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn admitted_write_detaches_a_failed_sink_without_losing_replay() {
    let origin = Instant::now();
    let mut state = DownlinkServer::v9d();
    let plan = state.begin_attach(0, Duration::ZERO).unwrap();
    let sink_generation = plan.sink();
    assert!(matches!(
        state
            .complete_attach(plan.operation(), AttachOutcome::Ready, Duration::ZERO)
            .unwrap(),
        AttachCompletion::Committed { .. }
    ));
    let (frames, receiver) = mpsc::channel(1);
    drop(receiver);
    let mut active = Some(test_active_sink(sink_generation, frames));
    let mut recovery = None;
    let cancellation = CancellationToken::new();
    let shutdown = CancellationToken::new();
    let (events, _event_receiver) = watch::channel(None);
    let context = ActorContext {
        origin,
        events: &events,
        cancellation: &cancellation,
        shutdown: &shutdown,
        close_failures: &AtomicU8::new(0),
    };

    process_write(
        &mut state,
        &mut active,
        &mut recovery,
        Bytes::from_static(b"abc"),
        &context,
    )
    .await
    .unwrap();

    assert!(active.is_none());
    assert!(state.active_sink().is_none());
    assert_eq!(state.retained_bytes(), 3);
    assert_eq!(state.next_offset(), 3);
    assert!(recovery.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn close_does_not_fail_after_the_logical_session_outlives_its_sink() {
    let mut state = DownlinkServer::v9d();
    let plan = state.begin_attach(0, Duration::ZERO).unwrap();
    let generation = plan.sink();
    state
        .complete_attach(plan.operation(), AttachOutcome::Ready, Duration::ZERO)
        .unwrap();
    let (frames, receiver) = mpsc::channel(1);
    drop(receiver);
    let mut active = Some(test_active_sink(generation, frames));

    process_close(&mut state, &mut active, &AtomicU8::new(0))
        .await
        .unwrap();

    assert!(state.is_closed());
    assert!(active.is_none());
}

async fn attached_h1_sink_for_close(
    session: &RealityH2ReliableDownlinkServer,
) -> mpsc::Receiver<H1ServerStreamEvent> {
    session.attach_h1_sink_for_test().await
}

async fn observe_idle_h1_receiver_drop(abort_first: bool) -> (bool, Option<ActorEvent>) {
    let mut state = DownlinkServer::v9d();
    let generation = state.begin_attach(0, Duration::ZERO).unwrap().sink();
    let (body, receiver) = mpsc::channel(1);
    let (_producer, frames) = mpsc::channel(1);
    let (events, mut observed) = watch::channel(None);
    let abort = CancellationToken::new();
    if abort_first {
        abort.cancel();
    }
    let worker = tokio::spawn(forward_h1_sink(
        generation,
        body,
        frames,
        events,
        abort.clone(),
        CancellationToken::new(),
        CancellationToken::new(),
    ));
    drop(receiver);
    let notified = timeout(Duration::from_millis(200), observed.changed()).await;
    let event = *observed.borrow();
    abort.cancel();
    timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    (matches!(notified, Ok(Ok(()))), event)
}

#[tokio::test(flavor = "current_thread")]
async fn idle_h1_receiver_drop_notifies_sink_loss_without_new_payload() {
    let (notified, event) = observe_idle_h1_receiver_drop(false).await;
    assert!(notified, "idle receiver loss did not wake its forwarder");
    assert!(matches!(event, Some(ActorEvent::SinkLost(generation)) if generation.get() == 1));
}

#[tokio::test(flavor = "current_thread")]
async fn idle_h1_receiver_drop_preserves_old_generation_abort_priority() {
    let (notified, event) = observe_idle_h1_receiver_drop(true).await;
    assert!(!notified);
    assert!(
        event.is_none(),
        "retired generation must not publish a new loss event"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn failed_candidate_cannot_mask_later_idle_old_sink_loss() {
    let session = RealityH2ReliableDownlinkServer::spawn_with_policy(
        CancellationToken::new(),
        ReliableDownlinkH2Policy::default()
            .with_recovery_timeout_for_test(Duration::from_millis(25)),
    )
    .unwrap();
    let mut old = session.attach_h1_sink_for_test().await;
    session
        .write(Bytes::from_static(b"retained"))
        .await
        .unwrap();
    assert!(matches!(
        old.recv().await,
        Some(H1ServerStreamEvent::Data(_))
    ));

    let (reply, response) = oneshot::channel();
    session
        .send_command(ServerCommand::PrepareAttach {
            resume_offset: 0,
            fencing: DownlinkAttachFencing::Legacy,
            reply,
        })
        .await
        .unwrap();
    let candidate = response.await.unwrap().unwrap();
    let (body, receiver) = mpsc::channel(1);
    drop(receiver);
    assert!(
        candidate
            .sink
            .send(ReliableDownlinkPhysicalSink::H1(body))
            .is_ok()
    );
    let failed = timeout(Duration::from_secs(1), candidate.completion)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(failed, Err(ActorError::SinkUnavailable)));
    assert!(
        !old.is_closed(),
        "failed candidate replaced the old physical sink"
    );

    session
        .write(Bytes::from_static(b"still-old"))
        .await
        .unwrap();
    let Some(H1ServerStreamEvent::Data(live)) = old.recv().await else {
        panic!("old sink did not remain usable after the failed candidate");
    };
    let (frame, _) = decode_frame(&live).unwrap();
    assert_eq!(frame.value(), 8);
    assert_eq!(frame.payload(), b"still-old");
    // The failed candidate has a higher generation in the watch mailbox.
    // No payload or Close is sent after this old receiver disappears.
    drop(old);
    let terminal = timeout(Duration::from_millis(200), session.wait_terminated()).await;
    session.abort();
    let _ = timeout(Duration::from_secs(1), session.wait_terminated())
        .await
        .unwrap();
    assert!(
        matches!(
            terminal,
            Ok(ReliableDownlinkServerTermination::RecoveryExpired)
        ),
        "{terminal:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_expired_cleanup_preserves_unavailable_failure_and_cancellation() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn_with_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default()
            .with_recovery_timeout_for_test(Duration::from_millis(25)),
    )
    .unwrap();
    drop(session.attach_h1_sink_for_test().await);
    let terminal = timeout(Duration::from_millis(200), session.wait_terminated()).await;
    let ordinary = session.close().await;
    // Exercise the branch used when expiry races the command/reply path.
    let reconciled = session.reconcile_unavailable_close().await;
    let late_write = session
        .write(Bytes::from_static(b"must-not-be-admitted"))
        .await;
    let late_ack = session.acknowledge_applied(0).await;

    // Losing terminal evidence is still an unknown actor failure. A known
    // invariant failure is also not a normal expiry. The real actor above
    // is already joined before these observer-failure views are constructed.
    let mut unknown = session.clone();
    let (missing, observed) = watch::channel(None);
    unknown.termination = observed;
    drop(missing);
    let unavailable = unknown.close().await;
    let mut failed = session.clone();
    let (_failure, observed) =
        watch::channel(Some(ReliableDownlinkServerTermination::InvariantViolation));
    failed.termination = observed;
    let invariant = failed.close().await;
    cancellation.cancel();
    let cancelled = session.close().await;

    assert!(
        matches!(
            terminal,
            Ok(ReliableDownlinkServerTermination::RecoveryExpired)
        ),
        "{terminal:?}"
    );
    assert!(ordinary.is_ok(), "ordinary expired cleanup: {ordinary:?}");
    assert!(reconciled.is_ok(), "racing expired cleanup: {reconciled:?}");
    assert!(matches!(
        late_write,
        Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
    ));
    assert!(matches!(
        late_ack,
        Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
    ));
    assert!(matches!(
        unavailable,
        Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
    ));
    assert!(matches!(
        invariant,
        Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
    ));
    assert!(matches!(
        cancelled,
        Err(RealityH2ReliableDownlinkServerError::Cancelled)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_close_reports_operation_timeout_even_after_compatible_close() {
    for strict_first in [false, true] {
        let session = RealityH2ReliableDownlinkServer::spawn(CancellationToken::new()).unwrap();
        let (reply, response) = oneshot::channel();
        session
            .send_command(ServerCommand::PrepareAttach {
                resume_offset: 0,
                fencing: DownlinkAttachFencing::Legacy,
                reply,
            })
            .await
            .unwrap();
        let prepared = response.await.unwrap().unwrap();
        if strict_first {
            assert!(matches!(
                session.close_gracefully().await,
                Err(RealityH2ReliableDownlinkServerError::CloseTimeout)
            ));
        } else {
            session.close().await.unwrap();
        }
        assert_eq!(
            session.wait_terminated().await,
            ReliableDownlinkServerTermination::Closed
        );
        assert!(matches!(
            session.close_gracefully().await,
            Err(RealityH2ReliableDownlinkServerError::CloseTimeout)
        ));
        assert!(prepared.completion.await.unwrap().is_ok());
        drop(prepared.sink);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_close_reports_flush_timeout_after_reclaiming_stalled_sink() {
    let session = RealityH2ReliableDownlinkServer::spawn(CancellationToken::new()).unwrap();
    let receiver = attached_h1_sink_for_close(&session).await;
    for payload in [
        b"first".as_slice(),
        b"second".as_slice(),
        b"third".as_slice(),
    ] {
        session
            .write(Bytes::copy_from_slice(payload))
            .await
            .unwrap();
    }
    assert!(matches!(
        session.close_gracefully().await,
        Err(RealityH2ReliableDownlinkServerError::CloseTimeout)
    ));
    assert_eq!(
        session.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    assert_eq!(
        session.close_failures.load(Ordering::Acquire) & CLOSE_FAILED_TIMEOUT,
        CLOSE_FAILED_TIMEOUT
    );
    drop(receiver);
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_close_accepts_peer_cancelled_sink_but_rejects_local_abort() {
    let session = RealityH2ReliableDownlinkServer::spawn(CancellationToken::new()).unwrap();
    drop(attached_h1_sink_for_close(&session).await);
    session.close_gracefully().await.unwrap();
    assert_eq!(
        session.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    let aborted = RealityH2ReliableDownlinkServer::spawn(CancellationToken::new()).unwrap();
    aborted.abort();
    assert!(matches!(
        aborted.close_gracefully().await,
        Err(RealityH2ReliableDownlinkServerError::Cancelled)
    ));
    assert_eq!(
        aborted.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
}

fn request(kind: ReliableDownlinkRequest) -> Request<()> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/session")
        .body(())
        .unwrap();
    let headers = request.headers_mut();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    match kind {
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset,
            fencing_attempt,
        } => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
                HeaderValue::from_str(&resume_offset.to_string()).unwrap(),
            );
            if let Some(attempt) = fencing_attempt {
                headers.insert(
                    protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                    HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
                );
                headers.insert(
                    protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
                    HeaderValue::from_str(&attempt.to_string()).unwrap(),
                );
            }
        }
        ReliableDownlinkRequest::AckOnly { offset } => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
                HeaderValue::from_str(&offset.to_string()).unwrap(),
            );
        }
        ReliableDownlinkRequest::Close => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
        }
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        } => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
        }
        ReliableDownlinkRequest::Legacy
        | ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        } => {}
    }
    request
}

async fn h2_pair(
    session: RealityH2ReliableDownlinkServer,
) -> (h2::client::SendRequest<Bytes>, CancellationToken) {
    let (client_io, server_io) = duplex(256 * 1024);
    let (sender, client_connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = client_connection.await;
    });
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        loop {
            let accepted = tokio::select! {
                () = wait_cancelled(server_stop.clone()) => break,
                accepted = connection.accept() => accepted,
            };
            let Some(Ok((incoming, respond))) = accepted else {
                break;
            };
            let classification = classify_reliable_downlink_request(
                incoming.method(),
                incoming.headers(),
                true,
                false,
                true,
            )
            .unwrap();
            let session = session.clone();
            tokio::spawn(async move {
                let _ = session.serve_h2(classification, respond).await;
            });
        }
    });
    (sender, stop)
}

async fn send_request(
    sender: &mut h2::client::SendRequest<Bytes>,
    kind: ReliableDownlinkRequest,
) -> http::Response<h2::RecvStream> {
    let mut ready = sender.clone().ready().await.unwrap();
    let (response, _) = ready.send_request(request(kind), true).unwrap();
    response.await.unwrap()
}

async fn read_at_least(body: &mut h2::RecvStream, minimum: usize) -> Vec<u8> {
    let mut output = Vec::new();
    while output.len() < minimum {
        let bytes = body.data().await.unwrap().unwrap();
        let length = bytes.len();
        output.extend_from_slice(&bytes);
        body.flow_control().release_capacity(length).unwrap();
    }
    output
}

fn assert_stream(bytes: &[u8], hello: u64, data_offset: u64, payload: &[u8]) {
    validate_preface(bytes).unwrap();
    let mut offset = RELIABLE_DOWNLINK_PREFACE.len();
    let (hello_frame, used) = decode_frame(&bytes[offset..]).unwrap();
    assert_eq!(hello_frame.kind(), DownlinkFrameType::Hello);
    assert_eq!(hello_frame.value(), hello);
    offset += used;
    let (data, used) = decode_frame(&bytes[offset..]).unwrap();
    assert_eq!(data.kind(), DownlinkFrameType::Data);
    assert_eq!(data.value(), data_offset);
    assert_eq!(data.payload(), payload);
    assert_eq!(offset + used, bytes.len());
}

#[tokio::test(flavor = "current_thread")]
async fn real_h2_initial_attach_emits_exact_headers_hello_and_replay() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.write(Bytes::from_static(b"abc")).await.unwrap();
    let (mut sender, stop) = h2_pair(session.clone()).await;

    let response = send_request(
        &mut sender,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()["x-accel-buffering"], "no");
    assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert!(
        !response
            .headers()
            .contains_key(protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME))
    );
    let mut body = response.into_body();
    let bytes = read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3).await;
    assert_stream(&bytes, 3, 0, b"abc");

    session.close().await.unwrap();
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_piggyback_ack_uses_the_session_without_reclassifying_post() {
    let mut headers = reliable_headers();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    assert_eq!(
        classify_reliable_downlink_request(&Method::POST, &headers, true, true, true).unwrap(),
        ReliableDownlinkRequest::Legacy
    );

    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.write(Bytes::from_static(b"abc")).await.unwrap();
    session.acknowledge(3).await.unwrap();
    let (mut sender, stop) = h2_pair(session.clone()).await;

    let response = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 3,
            fencing_attempt: None,
        },
    )
    .await;
    let mut body = response.into_body();
    let bytes = read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16).await;
    validate_preface(&bytes).unwrap();
    let (hello, used) = decode_frame(&bytes[RELIABLE_DOWNLINK_PREFACE.len()..]).unwrap();
    assert_eq!(hello.kind(), DownlinkFrameType::Hello);
    assert_eq!(hello.value(), 3);
    assert_eq!(RELIABLE_DOWNLINK_PREFACE.len() + used, bytes.len());

    session.close().await.unwrap();
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn real_h2_ack_resume_and_close_share_one_parent_without_replay_gap() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.write(Bytes::from_static(b"one")).await.unwrap();
    let (mut sender, stop) = h2_pair(session.clone()).await;

    let first = send_request(
        &mut sender,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
    )
    .await;
    let mut first_body = first.into_body();
    let first_bytes = read_at_least(
        &mut first_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3,
    )
    .await;
    assert_stream(&first_bytes, 3, 0, b"one");

    let ack = send_request(&mut sender, ReliableDownlinkRequest::AckOnly { offset: 3 }).await;
    assert_eq!(ack.status(), StatusCode::OK);
    assert_eq!(ack.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        ack.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        ack.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
        "3"
    );
    session.write(Bytes::from_static(b"two")).await.unwrap();

    let resumed = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 3,
            fencing_attempt: None,
        },
    )
    .await;
    assert_eq!(
        resumed.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        resumed.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
        "3"
    );
    let mut resumed_body = resumed.into_body();
    let resumed_bytes = read_at_least(
        &mut resumed_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3,
    )
    .await;
    assert_stream(&resumed_bytes, 6, 3, b"two");

    let close = send_request(&mut sender, ReliableDownlinkRequest::Close).await;
    assert_eq!(close.status(), StatusCode::OK);
    let close_bytes = read_at_least(&mut resumed_body, 16).await;
    let (frame, used) = decode_frame(&close_bytes).unwrap();
    assert_eq!(frame.kind(), DownlinkFrameType::Close);
    assert_eq!(frame.value(), 6);
    assert_eq!(used, close_bytes.len());

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_h2_downlink_resumes_on_the_same_parent_without_a_gap() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.write(Bytes::from_static(b"one")).await.unwrap();
    let (mut sender, stop) = h2_pair(session.clone()).await;

    let first = send_request(
        &mut sender,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
    )
    .await;
    let mut first_body = first.into_body();
    let first_bytes = read_at_least(
        &mut first_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3,
    )
    .await;
    assert_stream(&first_bytes, 3, 0, b"one");
    drop(first_body);

    sleep(Duration::from_millis(50)).await;
    session.write(Bytes::from_static(b"two")).await.unwrap();
    let resumed = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 3,
            fencing_attempt: None,
        },
    )
    .await;
    let mut resumed_body = resumed.into_body();
    let resumed_bytes = read_at_least(
        &mut resumed_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3,
    )
    .await;
    assert_stream(&resumed_bytes, 6, 3, b"two");

    session.close().await.unwrap();
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn bad_resume_without_a_sink_preserves_the_logical_session_for_valid_recovery() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.write(Bytes::from_static(b"abc")).await.unwrap();
    let (mut sender, stop) = h2_pair(session.clone()).await;

    let resume = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 4,
            fencing_attempt: None,
        },
    )
    .await;
    assert_eq!(resume.status(), StatusCode::CONFLICT);
    assert!(session.termination().is_none());
    let valid = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
    )
    .await;
    assert_eq!(valid.status(), StatusCode::OK);
    let mut body = valid.into_body();
    let bytes = read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 3).await;
    assert_stream(&bytes, 3, 0, b"abc");
    session.close().await.unwrap();
    sender.ready().await.unwrap();

    stop.cancel();
    cancellation.cancel();
}

fn assert_fencing_rejection(response: &http::Response<h2::RecvStream>, attempt: Option<u64>) {
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        "1"
    );
    assert!(
        !response
            .headers()
            .contains_key(protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME))
    );
    if let Some(attempt) = attempt {
        assert_eq!(
            response.headers()[protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
            "1"
        );
        assert_eq!(
            response.headers()[protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
            attempt.to_string()
        );
    } else {
        assert!(
            !response
                .headers()
                .contains_key(protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME))
        );
        assert!(
            !response
                .headers()
                .contains_key(protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME))
        );
    }
}

async fn offer_and_require_h2_fencing(
    sender: &mut h2::client::SendRequest<Bytes>,
) -> h2::RecvStream {
    let offered = send_request(
        sender,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        },
    )
    .await;
    assert_eq!(
        offered.headers()[protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
        "1"
    );
    let mut offered_body = offered.into_body();
    let _ = read_at_least(
        &mut offered_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 32 + 7,
    )
    .await;
    let legacy = send_request(
        sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
    )
    .await;
    assert_eq!(legacy.status(), StatusCode::OK);
    assert!(
        !legacy
            .headers()
            .contains_key(protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME))
    );
    let mut legacy_body = legacy.into_body();
    let _ = read_at_least(
        &mut legacy_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 32 + 7,
    )
    .await;
    let fenced = send_request(
        sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: Some(4),
        },
    )
    .await;
    assert_eq!(fenced.status(), StatusCode::OK);
    let mut fenced_body = fenced.into_body();
    let _ = read_at_least(
        &mut fenced_body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 32 + 7,
    )
    .await;

    fenced_body
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_h2_state_table_preserves_old_sink_and_unacknowledged_replay() {
    timeout(Duration::from_secs(5), async {
        let cancellation = CancellationToken::new();
        let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
        session.write(Bytes::from_static(b"abcdef")).await.unwrap();
        let (mut sender, stop) = h2_pair(session.clone()).await;
        let base = send_request(
            &mut sender,
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        )
        .await;
        let mut base_body = base.into_body();
        let bytes =
            read_at_least(&mut base_body, RELIABLE_DOWNLINK_PREFACE.len() + 32 + 6).await;
        assert_stream(&bytes, 6, 0, b"abcdef");
        let unoffered = send_request(
            &mut sender,
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 5,
                fencing_attempt: Some(1),
            },
        )
        .await;
        assert_fencing_rejection(&unoffered, None);
        session.write(Bytes::from_static(b"g")).await.unwrap();
        let live = read_at_least(&mut base_body, 17).await;
        let (frame, _) = decode_frame(&live).unwrap();
        assert_eq!(frame.value(), 6);
        assert_eq!(frame.payload(), b"g");

        let mut fenced_body = offer_and_require_h2_fencing(&mut sender).await;

        for (attempt, expected) in [(None, None), (Some(4), Some(4)), (Some(3), Some(3))] {
            let rejected = send_request(
                &mut sender,
                ReliableDownlinkRequest::ResumeAttach {
                    resume_offset: 5,
                    fencing_attempt: attempt,
                },
            )
            .await;
            assert_fencing_rejection(&rejected, expected);
            assert!(session.termination().is_none());
        }
        session.write(Bytes::from_static(b"h")).await.unwrap();
        let live = read_at_least(&mut fenced_body, 17).await;
        let (frame, _) = decode_frame(&live).unwrap();
        assert_eq!(frame.value(), 7);
        assert_eq!(frame.payload(), b"h");
        let newer = send_request(
            &mut sender,
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 0,
                fencing_attempt: Some(5),
            },
        )
        .await;
        assert_eq!(newer.status(), StatusCode::OK);
        assert_eq!(
            newer.headers()[protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
            "5"
        );
        let mut body = newer.into_body();
        let bytes =
            read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16 + 48 + 8).await;
        let mut decoder = weneed_transport_core::downlink::DownlinkFrameDecoder::new();
        let mut offset = 0;
        let mut replay = Vec::new();
        while offset < bytes.len() {
            let progress = decoder.push(&bytes[offset..]).unwrap();
            offset += progress.consumed();
            if let Some(frame) = progress.into_frame()
                && frame.kind() == DownlinkFrameType::Data
            {
                replay.extend_from_slice(frame.payload());
            }
        }
        assert_eq!(replay, b"abcdefgh");
        session.close().await.unwrap();
        stop.cancel();
        cancellation.cancel();
    })
    .await
    .expect("fencing H2 state table must remain bounded");
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_failed_candidate_write_keeps_attempt_ack_and_old_h2_sink() {
    timeout(Duration::from_secs(5), async {
        let cancellation = CancellationToken::new();
        let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
        session.write(Bytes::from_static(b"abcdef")).await.unwrap();
        let (mut sender, stop) = h2_pair(session.clone()).await;
        let initial = send_request(
            &mut sender,
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: true,
            },
        )
        .await;
        let mut old_body = initial.into_body();
        let _ = read_at_least(&mut old_body, RELIABLE_DOWNLINK_PREFACE.len() + 32 + 6).await;
        let (reply, response) = oneshot::channel();
        session
            .send_command(ServerCommand::PrepareAttach {
                resume_offset: 3,
                fencing: DownlinkAttachFencing::Attempt(7),
                reply,
            })
            .await
            .unwrap();
        let prepared = response.await.unwrap().unwrap();
        assert_eq!(prepared.acknowledged_offset, 3);
        let (sink, receiver) = mpsc::channel(1);
        drop(receiver);
        assert!(
            prepared
                .sink
                .send(ReliableDownlinkPhysicalSink::H1(sink))
                .is_ok()
        );
        assert!(matches!(
            prepared.completion.await.unwrap(),
            Err(ActorError::SinkUnavailable)
        ));
        assert!(session.termination().is_none());
        for (attempt, echo) in [(None, None), (Some(7), Some(7))] {
            let rejected = send_request(
                &mut sender,
                ReliableDownlinkRequest::ResumeAttach {
                    resume_offset: 6,
                    fencing_attempt: attempt,
                },
            )
            .await;
            assert_fencing_rejection(&rejected, echo);
        }
        session.write(Bytes::from_static(b"ghi")).await.unwrap();
        let live = read_at_least(&mut old_body, 19).await;
        let (frame, _) = decode_frame(&live).unwrap();
        assert_eq!(frame.value(), 6);
        assert_eq!(frame.payload(), b"ghi");
        let resumed = send_request(
            &mut sender,
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 3,
                fencing_attempt: Some(8),
            },
        )
        .await;
        assert_eq!(resumed.status(), StatusCode::OK);
        assert_eq!(
            resumed.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
            "3"
        );
        let mut body = resumed.into_body();
        let bytes =
            read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16 + 32 + 6).await;
        let first_offset = RELIABLE_DOWNLINK_PREFACE.len() + 16;
        let (first, used) = decode_frame(&bytes[first_offset..]).unwrap();
        let (second, _) = decode_frame(&bytes[first_offset + used..]).unwrap();
        assert_eq!(first.value(), 3);
        assert_eq!(first.payload(), b"def");
        assert_eq!(second.value(), 6);
        assert_eq!(second.payload(), b"ghi");
        session.close().await.unwrap();
        stop.cancel();
        cancellation.cancel();
    })
    .await
    .expect("failed prepare regression must remain bounded");
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_concurrent_equal_h2_attempts_have_one_winner() {
    timeout(Duration::from_secs(5), async {
        let cancellation = CancellationToken::new();
        let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
        let (mut sender, stop) = h2_pair(session.clone()).await;
        let initial = send_request(
            &mut sender,
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: true,
            },
        )
        .await;
        let mut initial_body = initial.into_body();
        let _ = read_at_least(&mut initial_body, RELIABLE_DOWNLINK_PREFACE.len() + 16).await;
        let mut other = sender.clone();
        let resume = ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: Some(1),
        };
        let (first, second) = tokio::join!(
            send_request(&mut sender, resume),
            send_request(&mut other, resume)
        );
        let (winner, loser) = if first.status() == StatusCode::OK {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(winner.status(), StatusCode::OK);
        assert_fencing_rejection(&loser, Some(1));
        let mut body = winner.into_body();
        let _ = read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16).await;
        session.write(Bytes::from_static(b"winner")).await.unwrap();
        let live = read_at_least(&mut body, 22).await;
        assert_eq!(decode_frame(&live).unwrap().0.payload(), b"winner");
        session.close().await.unwrap();
        stop.cancel();
        cancellation.cancel();
    })
    .await
    .expect("concurrent fencing admission must remain bounded");
}

#[tokio::test(flavor = "current_thread")]
async fn controls_reject_a_terminated_actor_without_resetting_the_h2_parent() {
    let cancellation = CancellationToken::new();
    let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
    session.close().await.unwrap();
    assert_eq!(
        session.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    let (mut sender, stop) = h2_pair(session).await;

    let resume = send_request(
        &mut sender,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
    )
    .await;
    assert_eq!(resume.status(), StatusCode::CONFLICT);
    assert_eq!(resume.headers()[CACHE_CONTROL], "no-store");

    let ack = send_request(&mut sender, ReliableDownlinkRequest::AckOnly { offset: 0 }).await;
    assert_eq!(ack.status(), StatusCode::CONFLICT);
    assert_eq!(ack.headers()[CACHE_CONTROL], "no-store");
    sender.ready().await.unwrap();

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_close_calls_are_idempotent() {
    for iteration in 0..64 {
        let cancellation = CancellationToken::new();
        let session = RealityH2ReliableDownlinkServer::spawn(cancellation.clone()).unwrap();
        let first = session.clone();
        let second = session.clone();

        let (first_result, second_result) = tokio::join!(first.close(), second.close());
        assert!(
            first_result.is_ok(),
            "iteration {iteration}: first close failed: {first_result:?}"
        );
        assert!(
            second_result.is_ok(),
            "iteration {iteration}: second close failed: {second_result:?}"
        );
        assert_eq!(
            session.wait_terminated().await,
            ReliableDownlinkServerTermination::Closed
        );
        cancellation.cancel();
    }
}
