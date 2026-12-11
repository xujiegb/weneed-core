// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AmbiguousPacketFailure, Arc, Buf, Bytes, CANCELLATION_POLL_INTERVAL, CancellationToken, Future,
    H2RequestCancellation, H2StreamUpPost, H2StreamingBody, H2StreamingOpenError,
    H2StreamingResponse, Instant, Mutex, Ordering, PacketCommittedOutcome,
    PacketTerminalFailure, STREAM_BODY_CAPACITY, SendRequest, TokioInstant, mpsc, oneshot,
    response_complete, sleep, stream_up_post, timeout_at,
};
#[cfg(feature = "experimental-h2-async")]
use super::io;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{response_observation, window_probe};
use super::commands_streaming::{
    ParentRetirement, StreamingBodyControl, StreamingBodyEvent, StreamingPairCommand,
    StreamingResponseCompletion, StreamingUploadCommand, StreamingUploadCompletion,
    StreamingUploadEvent, StreamingUploadReply,
};
use super::driver_loop::{
    finish_streaming_body_eof, finish_streaming_duplex, make_streaming_response,
    release_observed_receive_credit,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::driver_loop::{
    bind_streaming_upload_window, observe_streaming_trailers, record_streaming_headers,
    streaming_upload_probe,
};
use super::receipts_registry::{ParentCancellation, ParentDriverCounters, ParentWaitPolicy};
use super::request_prep::context_is_cancelled;

pub(super) async fn execute_opened_streaming_response<F>(
    response: F,
    completion: StreamingResponseCompletion,
    cancellation: ParentCancellation,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] observed_stream_id: u32,
) -> bool
where
    F: Future<Output = Result<http::Response<h2::RecvStream>, h2::Error>>,
{
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let test_probe = completion.reply.receipt().map(|receipt| {
        response_observation::TestResponseProbe::new(
            receipt,
            "streaming_request",
            observed_stream_id,
            cancellation
                .counters
                .control_owner_id
                .load(Ordering::Relaxed),
        )
    });
    let response = match completion.request_cancellation.as_ref() {
        Some(request_cancellation) => {
            await_request_context(
                completion.header_deadline,
                &cancellation,
                request_cancellation,
                response,
            )
            .await
        }
        None => await_until(completion.header_deadline, &cancellation, response).await,
    };
    let response = match response {
        Ok(response) => response,
        Err(failure) => {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let (Some(probe), AwaitFailure::Inner(error)) = (&test_probe, &failure) {
                probe.failure("headers", error, false);
            }
            let (error, retire) = streaming_open_failure(&failure);
            let _ = completion.reply.send(Err(error));
            return retire;
        }
    };

    let (parts, body) = response.into_parts();
    let (events, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (cancel, cancelled) = oneshot::channel();
    let control = Arc::new(StreamingBodyControl::new(cancel));
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    {
        *control.test_response_probe.lock().unwrap() = test_probe;
    }
    let response = H2StreamingResponse {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: H2StreamingBody {
            events: receiver,
            current: Bytes::new(),
            control: Arc::clone(&control),
            finished: false,
            discard_error: None,
        },
    };
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let observed_headers = (
        completion.reply.receipt(),
        response.status,
        body.stream_id().as_u32(),
    );
    if completion.reply.send(Ok(response)).is_err() {
        return false;
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let (Some(receipt), status, stream_id) = observed_headers {
        receipt.test_response_headers_received(
            status,
            "streaming_request",
            stream_id,
            cancellation
                .counters
                .control_owner_id
                .load(Ordering::Acquire),
            *cancellation.counters.soak62_tcp.lock().unwrap(),
        );
    }
    forward_streaming_body(body, events, cancelled, cancellation, control, None).await
}

pub(super) async fn execute_streaming_upload_request(
    sender: SendRequest<Bytes>,
    command: StreamingUploadCommand,
    parent_cancellation: ParentCancellation,
    opening: Arc<Mutex<()>>,
) -> bool {
    let (request, mut completion) = command.into_parts();
    let ready = await_request_context(
        completion.header_deadline,
        &parent_cancellation,
        &completion.request_cancellation,
        sender.ready(),
    )
    .await;
    let mut sender = match ready {
        Ok(value) => value,
        Err(failure) => return completion.reply.reject(failure),
    };
    let (response, send_stream) = {
        let _opening = opening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(failure) = check_streaming_open_context(
            completion.header_deadline,
            &parent_cancellation,
            Some(&completion.request_cancellation),
        ) {
            return completion.reply.reject(failure);
        }
        let witness_open = parent_cancellation.counters.begin_response_witness();
        match sender.send_request(request, false) {
            Ok(sent) => {
                completion.response_witness = witness_open.bind(sent.0.stream_id().as_u32());
                parent_cancellation
                    .counters
                    .note_assigned_stream(sent.0.stream_id().as_u32());
                parent_cancellation
                    .counters
                    .streams_opened
                    .fetch_add(1, Ordering::Relaxed);
                sent
            }
            Err(error) => {
                return completion.reply.reject(AwaitFailure::Inner(error));
            }
        }
    };
    execute_opened_streaming_upload(response, send_stream, completion, parent_cancellation).await
}

pub(super) async fn execute_opened_streaming_upload(
    response: h2::client::ResponseFuture,
    send_stream: h2::SendStream<Bytes>,
    completion: StreamingUploadCompletion,
    parent_cancellation: ParentCancellation,
) -> bool {
    if let Some(post) = completion.reply.stream_up_post().cloned() {
        stream_up_post::run_opened(post, response, send_stream, completion, parent_cancellation).await
    } else {
        execute_opened_upload_with_response(response, send_stream, completion, parent_cancellation).await
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep opened upload stream-write loop, peer response race, and retirement cleanup together"
)]
pub(super) async fn execute_opened_upload_with_response(
    response: h2::client::ResponseFuture,
    send_stream: h2::SendStream<Bytes>,
    completion: StreamingUploadCompletion,
    parent_cancellation: ParentCancellation,
) -> bool {
    let StreamingUploadCompletion {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        window_probe,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        complete_probe,
        response_witness,
        header_deadline,
        body,
        aborted,
        request_cancellation,
        reply: StreamingUploadReply::Response(reply),
    } = completion else {
        unreachable!("timed upload has a response owner");
    };

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let test_probe = streaming_upload_probe(&reply, &response, &parent_cancellation);
    let upload = forward_streaming_upload(
        send_stream,
        body,
        aborted,
        parent_cancellation.clone(),
        request_cancellation.clone(),
        None,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        complete_probe.clone(),
    );
    tokio::pin!(upload);
    let mut upload_result = None;
    let response = await_request_context(
        header_deadline,
        &parent_cancellation,
        &request_cancellation,
        response,
    );
    tokio::pin!(response);
    let response = tokio::select! {
        biased;
        result = &mut response => result,
        result = &mut upload => {
            upload_result = Some(result);
            (&mut response).await
        }
    };
    let response = match response {
        Ok(response) => response,
        Err(failure) => {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let (Some(probe), AwaitFailure::Inner(error)) = (&test_probe, &failure) {
                probe.failure("headers", error, false);
            }
            #[cfg(feature = "experimental-h2-async")]
            observe_streaming_header_error(&failure, response_witness.as_ref());
            let (error, retire) = streaming_open_failure(&failure);
            let _ = reply.send(Err(error));
            return retire || upload_result.is_some_and(|result| result);
        }
    };

    if let Some(witness) = &response_witness {
        witness.headers_accepted(response.body().stream_id().as_u32());
    }
    let (parts, body) = response.into_parts();
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let mut body = body;
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    bind_streaming_upload_window(window_probe.as_deref(), &parent_cancellation, &mut body);
    let (events, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (cancel, cancelled) = oneshot::channel();
    let control = Arc::new(StreamingBodyControl::new(cancel));
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    {
        *control.test_response_probe.lock().unwrap() = test_probe;
    }
    let response =
        make_streaming_response(parts.status.as_u16(), parts.headers, receiver, &control);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let observed_headers = (reply.receipt(), response.status, body.stream_id().as_u32());
    if reply.send(Ok(response)).is_err() {
        return upload_result.unwrap_or(false);
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    record_streaming_headers(observed_headers, "streaming_upload", &parent_cancellation);

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let complete_probe_stream = body.stream_id().as_u32();
    let downlink = forward_streaming_body(
        body,
        events,
        cancelled,
        parent_cancellation.clone(),
        control,
        response_witness,
    );
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let downlink = async move {
        if let Some(probe) = complete_probe {
            probe.wait_before_body(complete_probe_stream).await;
        }
        downlink.await
    };
    finish_streaming_duplex(upload, upload_result, downlink).await
}

pub(super) fn fail_streaming_pair(
    upload: StreamingUploadCompletion,
    download: StreamingResponseCompletion,
    failure: AwaitFailure<h2::Error>,
) -> bool {
    // The original H2 classification is shared, not replaced with an invented
    // cancellation for the second request when physical opening failed.
    let (error, retire) = streaming_open_failure(&failure);
    upload.reply.reject_with_kind(failure, error);
    let _ = download.reply.send(Err(error));
    retire
}

pub(super) fn check_streaming_open_context(
    deadline: Instant,
    cancellation: &CancellationToken,
    request_cancellation: Option<&H2RequestCancellation>,
) -> Result<(), AwaitFailure<h2::Error>> {
    if context_is_cancelled(cancellation, request_cancellation) {
        Err(AwaitFailure::Cancelled)
    } else if Instant::now() >= deadline {
        Err(AwaitFailure::TimedOut)
    } else {
        Ok(())
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep consecutive upload/download opening, partial cleanup, and independent completion linear"
)]
pub(super) async fn execute_streaming_pair(
    sender: SendRequest<Bytes>,
    command: StreamingPairCommand,
    cancellation: ParentCancellation,
    retirement: ParentRetirement,
) -> bool {
    let (upload_request, mut upload) = command.upload.into_parts();
    let (download_request, download) = command.download.into_parts();
    let upload_sender = await_request_context(
        upload.header_deadline,
        &cancellation,
        &upload.request_cancellation,
        sender.clone().ready(),
    )
    .await;
    let mut upload_sender = match upload_sender {
        Ok(sender) => sender,
        Err(failure) => return fail_streaming_pair(upload, download, failure),
    };
    let download_sender = match download.request_cancellation.as_ref() {
        Some(request_cancellation) => {
            await_request_context(
                download.header_deadline,
                &cancellation,
                request_cancellation,
                sender.ready(),
            )
            .await
        }
        None => await_until(download.header_deadline, &cancellation, sender.ready()).await,
    };
    let mut download_sender = match download_sender {
        Ok(sender) => sender,
        Err(failure) => return fail_streaming_pair(upload, download, failure),
    };
    let (upload_response, upload_stream, download_response) = {
        let _opening = retirement
            .opening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(failure) = check_streaming_open_context(
            upload.header_deadline,
            &cancellation,
            Some(&upload.request_cancellation),
        )
        .and_then(|()| {
            check_streaming_open_context(
                download.header_deadline,
                &cancellation,
                download.request_cancellation.as_ref(),
            )
        }) {
            return fail_streaming_pair(upload, download, failure);
        }
        // Both readiness waits precede allocation. The same opening guard also
        // serializes other requests and connection SETTINGS polls on two workers.
        let witness_open = cancellation.counters.begin_response_witness();
        let (upload_response, mut upload_stream) = match upload_sender
            .send_request(upload_request, false)
        {
            Ok(sent) => sent,
            Err(error) => return fail_streaming_pair(upload, download, AwaitFailure::Inner(error)),
        };
        upload.response_witness = witness_open.bind(upload_response.stream_id().as_u32());
        cancellation
            .counters
            .note_assigned_stream(upload_response.stream_id().as_u32());
        cancellation
            .counters
            .streams_opened
            .fetch_add(1, Ordering::Relaxed);
        if let Err(failure) = check_streaming_open_context(
            download.header_deadline,
            &cancellation,
            download.request_cancellation.as_ref(),
        ) {
            upload_stream.send_reset(h2::Reason::CANCEL);
            return fail_streaming_pair(upload, download, failure);
        }
        let (download_response, _) = match download_sender.send_request(download_request, true) {
            Ok(sent) => sent,
            Err(error) => {
                upload_stream.send_reset(h2::Reason::CANCEL);
                return fail_streaming_pair(upload, download, AwaitFailure::Inner(error));
            }
        };
        cancellation
            .counters
            .note_assigned_stream(download_response.stream_id().as_u32());
        cancellation
            .counters
            .streams_opened
            .fetch_add(1, Ordering::Relaxed);
        (upload_response, upload_stream, download_response)
    };
    // Each opened direction keeps its own deadline, cancellation and body
    // owner. POST response completion never substitutes for GET termination.
    let post = upload.reply.stream_up_post().cloned();
    let upload = execute_opened_streaming_upload(
        upload_response,
        upload_stream,
        upload,
        cancellation.clone(),
    );
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let download_stream_id = download_response.stream_id().as_u32();
    let download = execute_opened_streaming_response(
        download_response,
        download,
        cancellation,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        download_stream_id,
    );
    let download = async {
        if let Some(post) = post {
            tokio::select! {
                biased;
                () = post.failure_signal().cancelled() => false,
                retire = download => retire,
            }
        } else {
            download.await
        }
    };
    tokio::pin!(upload, download);
    let (upload_retire, download_retire) = tokio::select! {
        upload_retire = &mut upload => {
            if upload_retire { retirement.retire(); }
            (upload_retire, download.await)
        }
        download_retire = &mut download => {
            if download_retire { retirement.retire(); }
            (upload.await, download_retire)
        }
    };
    if upload_retire || download_retire {
        retirement.retire();
    }
    upload_retire || download_retire
}

pub(super) async fn forward_streaming_upload(
    mut stream: h2::SendStream<Bytes>,
    mut body: mpsc::Receiver<StreamingUploadEvent>,
    aborted: oneshot::Receiver<()>,
    parent_cancellation: ParentCancellation,
    request_cancellation: H2RequestCancellation,
    post: Option<Arc<H2StreamUpPost>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] complete_probe: Option<
        Arc<crate::core_h2_complete_probe::Probe>,
    >,
) -> bool {
    // Explicit abort sends (). Losing the last sender after a closed writer
    // retires is not an abort: the body queue still owns its accepted End.
    // Unclosed writer Drop sends (), and caller/parent cancellation retain
    // their original priority over queued data and End.
    let aborted = async move {
        if aborted.await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(aborted);
    let post_stopped = async {
        if let Some(post) = &post {
            post.upload_stopped().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(post_stopped);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let mut complete_probe_observed = false;
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let complete_probe_stream = stream.stream_id().as_u32();
    loop {
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        let event = tokio::select! {
            biased;
            () = &mut aborted => return false,
            () = &mut post_stopped => return false,
            () = wait_cancelled(parent_cancellation.clone()) => return false,
            () = wait_request_cancelled(request_cancellation.clone(), parent_cancellation.policy) => return false,
            event = body.recv() => event,
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let event = {
            let watch_reset = complete_probe.is_some() && !complete_probe_observed;
            tokio::select! {
                biased;
                () = &mut aborted => return false,
                () = &mut post_stopped => return false,
                () = wait_cancelled(parent_cancellation.clone()) => return false,
                () = wait_request_cancelled(request_cancellation.clone(), parent_cancellation.policy) => return false,
                event = body.recv() => event,
                result = async {
                    if watch_reset {std::future::poll_fn(|cx|stream.poll_reset(cx)).await}
                    else {std::future::pending::<Result<h2::Reason,h2::Error>>().await}
                } => {
                    complete_probe.as_ref().expect("registered test probe").observed_reset(complete_probe_stream,&result);
                    complete_probe_observed=true;
                    continue;
                },
            }
        };
        match event {
            Some(StreamingUploadEvent::Data(bytes)) => {
                let counters = Some(parent_cancellation.counters.as_ref());
                let result = if parent_cancellation.policy.is_native() || post.is_some() {
                    let result = tokio::select! {
                        biased;
                        () = &mut aborted => None,
                        () = &mut post_stopped => None,
                        () = parent_cancellation.token.cancelled() => None,
                        () = wait_request_cancelled(request_cancellation.clone(), parent_cancellation.policy) => None,
                        result = send_streaming_data_observed(&mut stream, bytes, counters) => Some(result),
                    };
                    let Some(result) = result else {
                        if !post.as_deref().is_some_and(H2StreamUpPost::peer_finished) {
                            stream.send_reset(h2::Reason::CANCEL);
                        }
                        return false;
                    };
                    result
                } else {
                    send_streaming_data_observed(&mut stream, bytes, counters).await
                };
                if let Err(error) = result {
                    return handle_upload_wire_failure(post.as_deref(), error);
                }
            }
            Some(StreamingUploadEvent::End) => {
                return stream
                    .send_data(Bytes::new(), true)
                    .err()
                    .is_some_and(|error| handle_upload_wire_failure(post.as_deref(), error));
            }
            None => return false,
        }
    }
}

pub(super) fn handle_upload_wire_failure(post: Option<&H2StreamUpPost>, error: h2::Error) -> bool {
    if let Some(post) = post {
        post.wire_failed("request body", error)
    } else {
        error.is_io() || error.is_go_away()
    }
}

#[cfg(test)]
pub(super) async fn send_streaming_data(
    stream: &mut h2::SendStream<Bytes>,
    bytes: Bytes,
) -> Result<(), h2::Error> {
    send_streaming_data_observed(stream, bytes, None).await
}

pub(super) async fn send_streaming_data_observed(
    stream: &mut h2::SendStream<Bytes>,
    mut bytes: Bytes,
    waits: Option<&ParentDriverCounters>,
) -> Result<(), h2::Error> {
    while bytes.has_remaining() {
        stream.reserve_capacity(bytes.remaining());
        let capacity = poll_send_capacity(stream, waits)
            .await
            .ok_or_else(|| h2::Error::from(h2::Reason::STREAM_CLOSED))?;
        let capacity = capacity?;
        if capacity == 0 {
            return Err(h2::Reason::STREAM_CLOSED.into());
        }
        let chunk = bytes.split_to(capacity.min(bytes.remaining()));
        stream.send_data(chunk, false)?;
    }
    Ok(())
}

pub(super) async fn await_request_context<F, T, E>(
    deadline: Instant,
    parent_cancellation: &ParentCancellation,
    request_cancellation: &H2RequestCancellation,
    future: F,
) -> Result<T, AwaitFailure<E>>
where
    F: Future<Output = Result<T, E>>,
{
    tokio::select! {
        biased;
        () = wait_cancelled(parent_cancellation.clone()) => Err(AwaitFailure::Cancelled),
        () = wait_request_cancelled(request_cancellation.clone(), parent_cancellation.policy) => Err(AwaitFailure::Cancelled),
        result = timeout_at(TokioInstant::from_std(deadline), future) => match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(AwaitFailure::Inner(error)),
            Err(_) => Err(AwaitFailure::TimedOut),
        },
    }
}

#[cfg(feature = "experimental-h2-async")]
pub(super) fn observe_streaming_header_error(
    failure: &AwaitFailure<h2::Error>,
    witness: Option<&response_complete::Witness>,
) {
    let AwaitFailure::Inner(error) = failure else {
        return;
    };
    crate::h2_diag_observe::note_lifecycle_event("stream_open:original_h2_error", || {
        let identity = witness.map_or_else(|| "identity=unavailable".to_owned(), |witness| {
            let (owner, connection, stream, registration) = witness.diagnostic_identity();
            format!("owner={owner};connection={connection};stream={stream};registration={registration}")
        });
        format!(
            "stage=upload_response_headers;{identity};reason={:?};remote={};reset={};goaway={};io={};io_kind={:?};raw={:?}",
            error.reason(),
            error.is_remote(),
            error.is_reset(),
            error.is_go_away(),
            error.is_io(),
            error.get_io().map(io::Error::kind),
            error.get_io().and_then(io::Error::raw_os_error)
        )
    });
}

pub(super) fn streaming_open_failure(failure: &AwaitFailure<h2::Error>) -> (H2StreamingOpenError, bool) {
    let kind = match failure {
        AwaitFailure::Cancelled => "stream_open:cancelled",
        AwaitFailure::TimedOut => "stream_open:timeout",
        AwaitFailure::Inner(error) if error.is_io() => "stream_open:h2_io",
        AwaitFailure::Inner(error) if error.is_go_away() => "stream_open:h2_goaway",
        AwaitFailure::Inner(error) if error.is_reset() => "stream_open:h2_rst",
        AwaitFailure::Inner(_) => "stream_open:h2_other",
    };
    let outcome = match failure {
        AwaitFailure::Cancelled => (H2StreamingOpenError::Cancelled, false),
        AwaitFailure::TimedOut => (H2StreamingOpenError::TimedOut, true),
        AwaitFailure::Inner(error) => {
            if error.is_io() || error.is_go_away() {
                (H2StreamingOpenError::ConnectionLost, true)
            } else {
                (H2StreamingOpenError::Transport, false)
            }
        }
    };
    crate::h2_diag_observe::note_failure(kind, outcome.1);
    outcome
}

pub(super) async fn forward_streaming_body(
    mut body: h2::RecvStream,
    events: mpsc::Sender<StreamingBodyEvent>,
    mut cancelled: oneshot::Receiver<()>,
    cancellation: impl Into<ParentCancellation>,
    control: Arc<StreamingBodyControl>,
    response_witness: Option<response_complete::Witness>,
) -> bool {
    let cancellation = cancellation.into();
    loop {
        let next = tokio::select! {
            biased;
            _ = &mut cancelled => return false,
            () = wait_cancelled(cancellation.clone()) => return false,
            next = body.data() => next,
        };
        match next {
            Some(Ok(bytes)) => {
                let length = bytes.len();
                if let Some(witness) = &response_witness {
                    witness.accepted_data(length);
                }
                if !crate::h2_numeric::observe_pending(
                    send_streaming_body_event(
                        &events,
                        StreamingBodyEvent::Data(bytes),
                        &mut cancelled,
                        &cancellation,
                        &control,
                    ),
                    Some(&cancellation.counters.numeric.receive_credit_queue_pending),
                )
                .await
                {
                    return false;
                }
                let credit_result = release_observed_receive_credit(
                    &mut body,
                    length,
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    &cancellation,
                );
                if let Err(error) = credit_result {
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    control.test_failure("receive_credit", &error);
                    if let Some(witness) = &response_witness {
                        witness.hard_failure();
                    }
                    let retire = error.is_io() || error.is_go_away();
                    let _ = send_streaming_body_event(
                        &events,
                        StreamingBodyEvent::Error(error),
                        &mut cancelled,
                        &cancellation,
                        &control,
                    )
                    .await;
                    return retire;
                }
            }
            Some(Err(error)) => {
                // Only a prior accepted DATA EOS plus exact original remote
                // NO_ERROR proof preserves already-complete response EOF.
                // The actual RST and witness/cost observations remain recorded.
                if response_witness
                    .as_ref()
                    .is_some_and(|witness| witness.preserve_completed_response(&error))
                {
                    return finish_streaming_body_eof(
                        &events,
                        &mut cancelled,
                        &cancellation,
                        &control,
                    )
                    .await;
                }

                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                control.test_failure("body", &error);
                let retire = error.is_io() || error.is_go_away();
                let _ = send_streaming_body_event(
                    &events,
                    StreamingBodyEvent::Error(error),
                    &mut cancelled,
                    &cancellation,
                    &control,
                )
                .await;
                return retire;
            }
            None => {
                // Explicit API observation for the REGISTERED finite fixture.
                // Normal production and unarmed requests keep original EOF.
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if control.test_trailer_observation_enabled()
                    && let Some(retire) = observe_streaming_trailers(
                        &mut body,
                        &events,
                        &mut cancelled,
                        &cancellation,
                        &control,
                        response_witness.as_ref(),
                    )
                    .await
                {
                    return retire;
                }
                return finish_streaming_body_eof(&events, &mut cancelled, &cancellation, &control)
                    .await;
            }
        }
    }
}

pub(super) async fn send_streaming_body_event(
    events: &mpsc::Sender<StreamingBodyEvent>,
    event: StreamingBodyEvent,
    cancelled: &mut oneshot::Receiver<()>,
    cancellation: &CancellationToken,
    control: &StreamingBodyControl,
) -> bool {
    let payload = matches!(&event, StreamingBodyEvent::Data(_));
    loop {
        let discarded = control.discard_changed.notified();
        tokio::pin!(discarded);
        // notify_waiters has no stored permit: register before checking the
        // monotonic flag, including while the original event queue is full.
        if payload {
            discarded.as_mut().enable();
            if control.discard_payload.load(Ordering::Acquire) {
                return true;
            }
        }
        let permit = tokio::select! {
            biased;
            _ = &mut *cancelled => return false,
            () = cancellation.cancelled() => return false,
            () = &mut discarded, if payload => continue,
            permit = events.reserve() => match permit {
                Ok(permit) => permit,
                Err(_) => return false,
            },
        };
        if payload && control.discard_payload.load(Ordering::Acquire) {
            return true;
        }
        permit.send(event);
        return true;
    }
}

#[cfg(test)]
pub(super) async fn send_body(stream: h2::SendStream<Bytes>, owner: Arc<[u8]>) -> Result<(), RequestFailure> {
    send_body_observed(stream, owner, None).await
}

pub(super) async fn send_body_observed(
    mut stream: h2::SendStream<Bytes>,
    owner: Arc<[u8]>,
    waits: Option<&ParentDriverCounters>,
) -> Result<(), RequestFailure> {
    let mut body = Bytes::from_owner(owner);
    while body.has_remaining() {
        stream.reserve_capacity(body.remaining());
        let capacity = poll_send_capacity(&mut stream, waits)
            .await
            .ok_or(RequestFailure::StreamClosed)?
            .map_err(RequestFailure::H2)?;
        if capacity == 0 {
            return Err(RequestFailure::StreamClosed);
        }
        let chunk = body.split_to(capacity.min(body.remaining()));
        let end_stream = !body.has_remaining();
        stream
            .send_data(chunk, end_stream)
            .map_err(RequestFailure::H2)?;
    }
    Ok(())
}

pub(super) async fn poll_send_capacity(
    stream: &mut h2::SendStream<Bytes>,
    waits: Option<&ParentDriverCounters>,
) -> Option<Result<usize, h2::Error>> {
    let mut observed_pending = false;
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let mut window_wait = window_probe::Probe::for_counters(waits)
        .map(|probe| probe.wait("client_send", stream.stream_id().as_u32()));
    crate::h2_numeric::observe_pending(
        std::future::poll_fn(|context| {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            let window_capacity_before = stream.capacity();
            let result = stream.poll_capacity(context);
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            let window_capacity_after = stream.capacity();
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(wait) = &mut window_wait {
                wait.poll(&result, window_capacity_before, window_capacity_after);
            }
            if result.is_pending() && !observed_pending {
                observed_pending = true;
                if let Some(waits) = waits {
                    waits.send_capacity_waits.fetch_add(1, Ordering::Relaxed);
                }
            }
            result
        }),
        waits.map(|c| &c.numeric.send_capacity_pending),
    )
    .await
}

pub(super) async fn await_until<F, T, E>(
    deadline: Instant,
    cancellation: &ParentCancellation,
    future: F,
) -> Result<T, AwaitFailure<E>>
where
    F: Future<Output = Result<T, E>>,
{
    tokio::select! {
        biased;
        () = wait_cancelled(cancellation.clone()) => Err(AwaitFailure::Cancelled),
        result = timeout_at(TokioInstant::from_std(deadline), future) => match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(AwaitFailure::Inner(error)),
            Err(_) => Err(AwaitFailure::TimedOut),
        },
    }
}

pub(super) async fn wait_cancelled(cancellation: ParentCancellation) {
    #[cfg(feature = "experimental-h2-async")]
    if matches!(cancellation.policy, ParentWaitPolicy::NativeEvent) {
        cancellation.token.cancelled().await;
        return;
    }
    while !cancellation.is_cancelled() {
        sleep(CANCELLATION_POLL_INTERVAL).await;
    }
}

pub(super) async fn wait_request_cancelled(cancellation: H2RequestCancellation, policy: ParentWaitPolicy) {
    #[cfg(not(feature = "experimental-h2-async"))]
    let _ = policy;
    #[cfg(feature = "experimental-h2-async")]
    if matches!(policy, ParentWaitPolicy::NativeEvent) {
        cancellation.cancelled().await;
        return;
    }
    while !cancellation.is_cancelled() {
        sleep(CANCELLATION_POLL_INTERVAL).await;
    }
}

#[derive(Debug)]
pub(super) enum RequestFailure {
    Cancelled,
    TimedOut,
    H2(h2::Error),
    StreamClosed,
}

/// E3 observation-only classifier: maps the original failure value to a fixed
/// label. Pure read; never changes the failure, the outcome, or any decision.
pub(super) fn diag_kind_of_h2_handshake_failure(failure: &AwaitFailure<h2::Error>) -> &'static str {
    match failure {
        AwaitFailure::Cancelled => "h2_handshake:cancelled",
        AwaitFailure::TimedOut => "h2_handshake:timeout",
        AwaitFailure::Inner(error) => {
            if error.is_io() {
                "h2_handshake:h2_io"
            } else if error.is_go_away() {
                "h2_handshake:h2_goaway"
            } else if error.is_reset() {
                "h2_handshake:h2_rst"
            } else {
                "h2_handshake:h2_other"
            }
        }
    }
}

/// E3 observation-only classifier: maps the original failure value to a fixed
/// label. Pure read; never changes the failure, the outcome, or any decision.
pub(super) fn diag_kind_of_packet_failure(failure: &AwaitFailure<RequestFailure>) -> &'static str {
    match failure {
        AwaitFailure::Cancelled | AwaitFailure::Inner(RequestFailure::Cancelled) => {
            "packet:cancelled"
        }
        AwaitFailure::TimedOut | AwaitFailure::Inner(RequestFailure::TimedOut) => "packet:timeout",
        AwaitFailure::Inner(RequestFailure::StreamClosed) => "packet:stream_closed",
        AwaitFailure::Inner(RequestFailure::H2(error)) => {
            if error.is_io() {
                "packet:h2_io"
            } else if error.is_go_away() {
                "packet:h2_goaway"
            } else if error.is_reset() {
                "packet:h2_rst"
            } else {
                "packet:h2_other"
            }
        }
    }
}

#[derive(Debug)]
pub(super) enum AwaitFailure<E> {
    Cancelled,
    TimedOut,
    Inner(E),
}

impl AwaitFailure<RequestFailure> {
    pub(super) fn into_outcome(self) -> PacketCommittedOutcome {
        match self {
            Self::Cancelled | Self::Inner(RequestFailure::Cancelled) => {
                PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
            }
            Self::TimedOut | Self::Inner(RequestFailure::TimedOut) => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::WriteOrResponseTimeout)
            }
            Self::Inner(RequestFailure::H2(error)) => {
                let failure = if error.is_io() || error.is_go_away() {
                    AmbiguousPacketFailure::ConnectionLost
                } else {
                    AmbiguousPacketFailure::Transport
                };
                PacketCommittedOutcome::Ambiguous(failure)
            }
            Self::Inner(RequestFailure::StreamClosed) => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
            }
        }
    }
}

impl AwaitFailure<h2::Error> {
    pub(super) fn into_outcome(self) -> PacketCommittedOutcome {
        match self {
            Self::Cancelled => PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled),
            Self::TimedOut => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::WriteOrResponseTimeout)
            }
            Self::Inner(error) => {
                let failure = if error.is_io() || error.is_go_away() {
                    AmbiguousPacketFailure::ConnectionLost
                } else {
                    AmbiguousPacketFailure::Transport
                };
                PacketCommittedOutcome::Ambiguous(failure)
            }
        }
    }
}

