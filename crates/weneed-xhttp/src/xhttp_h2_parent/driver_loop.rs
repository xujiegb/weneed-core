// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncRead, AsyncWrite, AtomicBool, Bytes, Future, H2RequestCancellation,
    H2RequestJoinOutcome, H2StreamingBody, H2StreamingOpenError, H2StreamingResponse, Instant,
    Method, Mutex, Notify, ObservedIo, Ordering, PACKET_ACK_HEADER_NAME, PARENT_CLOSE_GRACE,
    PacketCommittedOutcome, PacketHttpAck, PacketTerminalFailure, PreparedRequest,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, Request,
    SendRequest, mpsc, oneshot,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{
    H2RequestJoinReceipt, admission_observation86, response_complete60, response_observation55,
    window69,
};
use super::commands_streaming::{
    LongGetAdmission, LongGetAdmissionState, LongGetPermit, PacketCommand, ParentCommand,
    ParentRetirement, StreamingBodyControl, StreamingBodyEvent, StreamingCommand,
    StreamingResponseCompletion,
};
use super::receipts_registry::{ParentCancellation, ParentReply};
use super::request_prep::{
    HandshakeOutcome, ParentTaskOwnership, context_is_cancelled, drive_parent_commands,
    observe_parent_exit, reject_queued,
};
use super::streaming_execution::{
    AwaitFailure, RequestFailure, await_request_context, await_until,
    check_streaming_open_context, diag_kind_of_h2_handshake_failure,
    diag_kind_of_packet_failure, execute_opened_streaming_response, execute_streaming_pair,
    execute_streaming_upload_request, send_body_observed, send_streaming_body_event,
    streaming_open_failure, wait_cancelled,
};

pub(super) async fn handshake_parent_connection<IO>(
    stream: IO,
    deadline: Instant,
    cancellation: &ParentCancellation,
    request_cancellation: Option<&H2RequestCancellation>,
) -> Result<(SendRequest<Bytes>, h2::client::Connection<IO, Bytes>), AwaitFailure<h2::Error>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match request_cancellation {
        Some(request_cancellation) => {
            await_request_context(
                deadline,
                cancellation,
                request_cancellation,
                h2::client::handshake(stream),
            )
            .await
        }
        None => await_until(deadline, cancellation, h2::client::handshake(stream)).await,
    }
}

pub(super) fn record_handshake_failure(
    healthy: &AtomicBool,
    cancellation: &ParentCancellation,
    ownership: &ParentTaskOwnership,
    failure: &AwaitFailure<h2::Error>,
) {
    crate::h2_diag_observe::note_failure(diag_kind_of_h2_handshake_failure(failure), true);
    healthy.store(false, Ordering::Release);
    {
        let mut state = ownership
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.report.handshake = HandshakeOutcome::Failed;
        state.report.parent_cancelled = cancellation.is_cancelled();
    }
}

pub(super) async fn await_optional_request_context<F, T, E>(
    deadline: Instant,
    cancellation: &ParentCancellation,
    request_cancellation: Option<&H2RequestCancellation>,
    future: F,
) -> Result<T, AwaitFailure<E>>
where
    F: Future<Output = Result<T, E>>,
{
    match request_cancellation {
        Some(request_cancellation) => {
            await_request_context(deadline, cancellation, request_cancellation, future).await
        }
        None => await_until(deadline, cancellation, future).await,
    }
}

pub(super) fn note_opened_response(cancellation: &ParentCancellation, response: &h2::client::ResponseFuture) {
    cancellation
        .counters
        .note_assigned_stream(response.stream_id().as_u32());
    cancellation
        .counters
        .streams_opened
        .fetch_add(1, Ordering::Relaxed);
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn observe_packet_stream(
    test: Option<&crate::h2_packet_submission_test_probe::Attempt>,
    response: &h2::client::ResponseFuture,
    context: &ParentCancellation,
) {
    if let Some(test) = test {
        test.stream(crate::h2_packet_submission_test_probe::StreamFact {
            owner: context.counters.control_owner_id.load(Ordering::Relaxed),
            connection: context
                .counters
                .control_connection_id
                .load(Ordering::Relaxed),
            stream: response.stream_id().as_u32(),
            tcp: *context.counters.soak62_tcp.lock().unwrap(),
        });
    }
}

pub(super) fn packet_write_retires_parent(
    cancellation: &ParentCancellation,
    failure: &AwaitFailure<RequestFailure>,
) -> bool {
    if cancellation.policy.is_native() {
        match failure {
            AwaitFailure::Cancelled
            | AwaitFailure::Inner(RequestFailure::Cancelled | RequestFailure::StreamClosed) => {
                false
            }
            AwaitFailure::TimedOut | AwaitFailure::Inner(RequestFailure::TimedOut) => true,
            AwaitFailure::Inner(RequestFailure::H2(error)) => error.is_io() || error.is_go_away(),
        }
    } else {
        !matches!(
            failure,
            AwaitFailure::Cancelled | AwaitFailure::Inner(RequestFailure::Cancelled)
        )
    }
}

pub(super) fn packet_response_ack(response: &http::Response<h2::RecvStream>) -> PacketHttpAck {
    let mut values = response.headers().get_all(PACKET_ACK_HEADER_NAME).iter();
    match (values.next(), values.next()) {
        (None, _) => PacketHttpAck::Missing,
        (Some(value), None) => PacketHttpAck::Value(value.as_bytes().to_vec()),
        (Some(_), Some(_)) => PacketHttpAck::Multiple,
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn observe_packet_write_failure(
    test: Option<&crate::h2_packet_submission_test_probe::Attempt>,
    failure: &AwaitFailure<RequestFailure>,
) {
    if let (Some(test), AwaitFailure::Inner(RequestFailure::H2(error))) = (test, failure) {
        test.error("write", error);
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn observe_packet_response_failure(
    test: Option<&crate::h2_packet_submission_test_probe::Attempt>,
    failure: &AwaitFailure<h2::Error>,
) {
    if let (Some(test), AwaitFailure::Inner(error)) = (test, failure) {
        test.error("response", error);
    }
}

pub(super) fn is_long_streaming_get(request: &Request<()>) -> bool {
    request.method() == Method::GET
        && !request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)
        && !request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
}

pub(super) fn streaming_get_acquisition<'a>(
    admission: &'a Arc<LongGetAdmission>,
    completion: &'a StreamingResponseCompletion,
    cancellation: &'a ParentCancellation,
) -> impl Future<Output = Result<LongGetPermit, H2StreamingOpenError>> + 'a {
    let acquisition = admission.acquire_with_context(
        completion.header_deadline,
        cancellation,
        completion.request_cancellation.as_ref(),
    );
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let acquisition = admission_observation86::observe(
        acquisition,
        completion.reply.receipt(),
        admission,
        completion.header_deadline,
        cancellation
            .counters
            .control_owner_id
            .load(Ordering::Relaxed),
    );
    acquisition
}

pub(super) fn long_get_permitted(long_get: bool, state: &LongGetAdmissionState) -> bool {
    !long_get
        || state.active
            <= state
                .peer_max
                .map_or(1, |maximum| maximum.saturating_sub(1))
}

pub(super) async fn observed_streaming_response(
    response: h2::client::ResponseFuture,
    retirement: &ParentRetirement,
    admission: &Arc<LongGetAdmission>,
    observed_sender: &SendRequest<Bytes>,
) -> Result<http::Response<h2::RecvStream>, h2::Error> {
    let response = response.await?;
    let _opening = retirement
        .opening
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    admission.observe_peer(observed_sender.current_max_send_streams(), true);
    Ok(response)
}

pub(super) fn make_streaming_response(
    status: u16,
    headers: http::HeaderMap,
    receiver: mpsc::Receiver<StreamingBodyEvent>,
    control: &Arc<StreamingBodyControl>,
) -> H2StreamingResponse {
    H2StreamingResponse {
        status,
        headers,
        body: H2StreamingBody {
            events: receiver,
            current: Bytes::new(),
            control: Arc::clone(control),
            finished: false,
            discard_error: None,
        },
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn streaming_upload_probe(
    reply: &ParentReply<Result<H2StreamingResponse, H2StreamingOpenError>>,
    response: &h2::client::ResponseFuture,
    cancellation: &ParentCancellation,
) -> Option<response_observation55::TestResponseProbe> {
    reply.receipt().map(|receipt| {
        response_observation55::TestResponseProbe::new(
            receipt,
            "streaming_upload",
            response.stream_id().as_u32(),
            cancellation
                .counters
                .control_owner_id
                .load(Ordering::Relaxed),
        )
    })
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn record_streaming_headers(
    observed: (Option<H2RequestJoinReceipt>, u16, u32),
    path: &'static str,
    cancellation: &ParentCancellation,
) {
    if let (Some(receipt), status, stream_id) = observed {
        receipt.test_response_headers_received(
            status,
            path,
            stream_id,
            cancellation
                .counters
                .control_owner_id
                .load(Ordering::Acquire),
            *cancellation.counters.soak62_tcp.lock().unwrap(),
        );
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn bind_streaming_upload_window(
    probe: Option<&window69::Probe>,
    cancellation: &ParentCancellation,
    body: &mut h2::RecvStream,
) {
    if let Some(probe) = probe {
        probe.bind_client(&cancellation.counters, body.flow_control());
    }
}

pub(super) async fn finish_streaming_duplex<U, D>(upload: U, upload_result: Option<bool>, downlink: D) -> bool
where
    U: Future<Output = bool>,
    D: Future<Output = bool>,
{
    let (upload_retire, downlink_retire) = if let Some(upload_retire) = upload_result {
        (upload_retire, downlink.await)
    } else {
        tokio::join!(upload, downlink)
    };
    upload_retire || downlink_retire
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) async fn observe_streaming_trailers(
    body: &mut h2::RecvStream,
    events: &mpsc::Sender<StreamingBodyEvent>,
    cancelled: &mut oneshot::Receiver<()>,
    cancellation: &ParentCancellation,
    control: &StreamingBodyControl,
    response_witness: Option<&response_complete60::Witness>,
) -> Option<bool> {
    let trailers = tokio::select! { biased;
        _ = &mut *cancelled => return Some(false),
        () = wait_cancelled(ParentCancellation::clone(cancellation)) => return Some(false),
        trailers = body.trailers() => trailers,
    };
    match trailers {
        Ok(trailers) => {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            control.test_trailers(trailers.as_ref());
            drop(trailers);
        }
        Err(error) => {
            // No headers-only/trailers-only inference: this uses
            // the unchanged exact accepted DATA-EOS witness.
            if response_witness.is_some_and(|witness| witness.preserve_completed_response(&error)) {
                control.test_note_trailer_preserved();
            } else {
                if let Some(witness) = response_witness {
                    witness.hard_failure();
                }
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                control.test_failure("trailers", &error);
                let retire = error.is_io() || error.is_go_away();
                let _ = send_streaming_body_event(
                    events,
                    StreamingBodyEvent::Error(error),
                    &mut *cancelled,
                    cancellation,
                    control,
                )
                .await;
                return Some(retire);
            }
        }
    }
    None
}

pub(super) fn release_observed_receive_credit(
    body: &mut h2::RecvStream,
    length: usize,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] cancellation: &ParentCancellation,
) -> Result<(), h2::Error> {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let window_credit =
        window69::Probe::for_counters(Some(cancellation.counters.as_ref())).map(|probe| {
            let start = window69::Probe::credit_begin(body.flow_control(), length);
            (probe, start)
        });
    let credit_result = body.flow_control().release_capacity(length);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let Some((probe, start)) = window_credit {
        probe.credit_end(start, body.flow_control(), &credit_result);
    }
    credit_result
}

pub(super) async fn finish_streaming_body_eof(
    events: &mpsc::Sender<StreamingBodyEvent>,
    cancelled: &mut oneshot::Receiver<()>,
    cancellation: &ParentCancellation,
    control: &StreamingBodyControl,
) -> bool {
    let _ = send_streaming_body_event(
        events,
        StreamingBodyEvent::End,
        cancelled,
        cancellation,
        control,
    )
    .await;
    false
}

pub(super) async fn run_parent_driver_owned<IO>(
    stream: IO,
    mut receiver: mpsc::Receiver<ParentCommand>,
    healthy: Arc<AtomicBool>,
    cancellation: ParentCancellation,
    ownership: Arc<ParentTaskOwnership>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Both real paths arrive here only with their authenticated Reality stream.
    // The same wrapper also supports existing direct IO fixtures. It observes
    // plaintext at this boundary, never h2 acceptance or peer/app consumption.
    let stream = ObservedIo::new(
        stream,
        cancellation.counters.control_frames.clone(),
        cancellation
            .counters
            .control_owner_id
            .load(Ordering::Relaxed),
    );
    cancellation
        .counters
        .control_connection_id
        .store(stream.connection_id(), Ordering::Relaxed);
    let Some(first) = receive_first(&mut receiver, &cancellation).await else {
        healthy.store(false, Ordering::Release);
        ownership
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report
            .parent_cancelled = cancellation.is_cancelled();
        reject_queued(&mut receiver);
        return;
    };

    let request_cancellation = first.request_cancellation().cloned();
    let handshake = handshake_parent_connection(
        stream,
        first.handshake_deadline(),
        &cancellation,
        request_cancellation.as_ref(),
    )
    .await;
    let (sender, connection) = match handshake {
        Ok(value) => value,
        Err(failure) => {
            record_handshake_failure(&healthy, &cancellation, &ownership, &failure);
            let receipt = first.receipt();
            first.reply_handshake_failure(failure);
            if let Some(receipt) = receipt {
                receipt.publish(H2RequestJoinOutcome::NotStarted);
            }
            reject_queued(&mut receiver);
            return;
        }
    };
    ownership
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .report
        .handshake = HandshakeOutcome::Completed;
    cancellation
        .counters
        .h2_connections
        .fetch_add(1, Ordering::Relaxed);

    let retirement = ParentRetirement {
        healthy: Arc::clone(&healthy),
        changed: Arc::new(Notify::new()),
        progress: Arc::clone(&ownership.progress),
        close_changed: Arc::new(Notify::new()),
        long_gets: Arc::new(LongGetAdmission::default()),
        opening: Arc::new(Mutex::new(())),
    };
    ownership.start_connection(drive_h2_with_opening(
        connection,
        sender.clone(),
        Arc::clone(&retirement.long_gets),
        Arc::clone(&retirement.opening),
        Arc::clone(&retirement.close_changed),
        |connection| connection.get_mut().enable_peer_close_wait(),
    ));
    spawn_request(
        &ownership,
        sender.clone(),
        first,
        cancellation.clone(),
        retirement.clone(),
    );
    let mut accepting = true;

    let drained = drive_parent_commands(
        &mut receiver,
        (&cancellation, &retirement),
        &ownership,
        &sender,
        &mut accepting,
    )
    .await;
    healthy.store(false, Ordering::Release);
    // Wake the connection task only now, at the tail with in-flight requests
    // already drained — never at retire() time, where an early sender drop
    // would send a client GOAWAY that cuts admitted siblings. Native path only;
    // the sync path never gets this signal and keeps its abortive close.
    if cancellation.policy.is_native() && drained {
        retirement.close_changed.notify_waiters();
    }
    observe_parent_exit(&retirement, &ownership);
    reject_queued(&mut receiver);
    // B2-c-lite: release the last non-task SendRequest first so the h2
    // connection can complete on its own, then close gracefully (bounded).
    // Only the native path opts in; the sync path keeps its delivered
    // abortive close behavior byte-identical.
    drop(sender);
    if cancellation.policy.is_native() {
        ownership.cleanup_graceful(PARENT_CLOSE_GRACE).await;
    } else {
        ownership.cleanup().await;
    }
}

#[cfg(test)]
pub(super) async fn drive_h2_with_admission<F: Future>(
    connection: F,
    sender: SendRequest<Bytes>,
    admission: Arc<LongGetAdmission>,
) -> F::Output {
    drive_h2_with_opening(
        connection,
        sender,
        admission,
        Arc::new(Mutex::new(())),
        Arc::new(Notify::new()),
        |_| {},
    )
    .await
}

/// Drives the original h2 connection and samples the negotiated peer limit.
/// When the parent retires (`retired` notifies), this task drops its own
/// sender clone so the connection can complete and close gracefully instead
/// of being aborted (B2-c-lite).
pub(super) async fn drive_h2_with_opening<F: Future>(
    connection: F,
    sender: SendRequest<Bytes>,
    admission: Arc<LongGetAdmission>,
    opening: Arc<Mutex<()>>,
    retired: Arc<Notify>,
    on_retired: impl FnOnce(std::pin::Pin<&mut F>),
) -> F::Output {
    // Observe SETTINGS in the original connection driver, without another
    // task, timer, payload queue or modification to the negotiated limit.
    let mut connection = std::pin::pin!(connection);
    let sender = Some(sender);
    tokio::select! {
        biased;
        () = retired.notified() => {}
        output = std::future::poll_fn(|cx| {
            // Includes this original TLS/H2 poll's CPU work. Never retain this
            // guard across a Pending return or any await.
            let _opening = opening
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let result = connection.as_mut().poll(cx);
            if let Some(current) = sender.as_ref() {
                admission.observe_peer(current.current_max_send_streams(), false);
            }
            result
        }) => return output,
    }
    // This notification is emitted only by the Native drained tail. Keep the
    // original connection task/parser alive through the peer's close.
    on_retired(connection.as_mut());
    // Retired: release this task's sender so the h2 connection can finish.
    drop(sender);
    std::future::poll_fn(move |cx| connection.as_mut().poll(cx)).await
}

pub(super) async fn receive_first(
    receiver: &mut mpsc::Receiver<ParentCommand>,
    cancellation: &ParentCancellation,
) -> Option<ParentCommand> {
    loop {
        let command = tokio::select! {
            command = receiver.recv() => command?,
            () = wait_cancelled(cancellation.clone()) => return None,
        };
        if !matches!(command, ParentCommand::StreamingPairRequestSlot { .. }) {
            return Some(command);
        }
    }
}

pub(super) fn spawn_request(
    ownership: &ParentTaskOwnership,
    sender: SendRequest<Bytes>,
    command: ParentCommand,
    cancellation: ParentCancellation,
    retirement: ParentRetirement,
) {
    if matches!(command, ParentCommand::StreamingPairRequestSlot { .. }) {
        return;
    }
    let receipt = command.receipt();
    let slots = command.slots();
    ownership.spawn(
        async move {
            match command {
                ParentCommand::Packet(command) => {
                    let result =
                        execute_packet_request(sender, command, cancellation, retirement.opening)
                            .await;
                    let retire = result.retire;
                    let _ = result.reply.send(result.outcome);
                    retire
                }
                ParentCommand::Streaming(command) => {
                    execute_streaming_request(sender, command, cancellation, retirement).await
                }
                ParentCommand::StreamingUpload(command) => {
                    execute_streaming_upload_request(
                        sender,
                        command,
                        cancellation,
                        retirement.opening,
                    )
                    .await
                }
                ParentCommand::StreamingPair(command) => {
                    execute_streaming_pair(sender, *command, cancellation, retirement).await
                }
                ParentCommand::StreamingPairRequestSlot { .. } => false,
            }
        },
        slots,
        receipt,
    );
}

pub(super) struct RequestResult {
    pub(super) reply: ParentReply<PacketCommittedOutcome>,
    pub(super) outcome: PacketCommittedOutcome,
    pub(super) retire: bool,
}

impl RequestResult {
    pub(super) fn new(
        reply: ParentReply<PacketCommittedOutcome>,
        outcome: PacketCommittedOutcome,
        retire: bool,
    ) -> Self {
        Self {
            reply,
            outcome,
            retire,
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One packet owner keeps request admission, absolute deadlines and classified parent retirement in a single scope"
)]
pub(super) async fn execute_packet_request(
    sender: SendRequest<Bytes>,
    command: PacketCommand,
    cancellation: ParentCancellation,
    opening: Arc<Mutex<()>>,
) -> RequestResult {
    let PacketCommand {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        test_packet,
        prepared,
        write_deadline,
        outer_deadline,
        request_cancellation,
        reply,
    } = command;
    let PreparedRequest {
        request,
        body,
        write_timeout: _,
        response_timeout,
        inspect_exact_ack,
    } = prepared;

    let write_context = cancellation.clone();
    let write_request_cancellation = request_cancellation.clone();
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let write_probe = test_packet.clone();
    let write = async move {
        let mut sender = sender.ready().await.map_err(RequestFailure::H2)?;
        let end_stream = body.as_ref().is_none_or(|body| body.is_empty());
        let (response, send_stream) = {
            let _opening = opening
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if context_is_cancelled(&write_context, write_request_cancellation.as_ref()) {
                return Err(RequestFailure::Cancelled);
            }
            if Instant::now() >= write_deadline {
                return Err(RequestFailure::TimedOut);
            }
            let sent = sender
                .send_request(request, end_stream)
                .map_err(RequestFailure::H2)?;
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            observe_packet_stream(write_probe.as_ref(), &sent.0, &write_context);
            note_opened_response(&write_context, &sent.0);
            sent
        };
        if let Some(body) = body.filter(|body| !body.is_empty()) {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            let body = if let Some(test) = &write_probe {
                test.wire_body(body)
            } else {
                body
            };
            send_body_observed(send_stream, body, Some(write_context.counters.as_ref())).await?;
        }
        Ok::<_, RequestFailure>(response)
    };

    let write_result = await_optional_request_context(
        write_deadline,
        &cancellation,
        request_cancellation.as_ref(),
        write,
    )
    .await;
    let response = match write_result {
        Ok(response) => response,
        Err(failure) => {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            observe_packet_write_failure(test_packet.as_ref(), &failure);
            // B2-a error-classified retirement (native path only; the sync
            // path keeps its delivered behavior byte-identical):
            // connection-fatal (io/GOAWAY) and timeouts retire the parent;
            // request-scoped failures (RST/stream-closed/other transport)
            // close only their own request and leave the parent in service.
            let retire = packet_write_retires_parent(&cancellation, &failure);
            crate::h2_diag_observe::note_failure(diag_kind_of_packet_failure(&failure), retire);
            return RequestResult::new(reply, failure.into_outcome(), retire);
        }
    };
    let Some(mut response_deadline) = Instant::now().checked_add(response_timeout) else {
        return RequestResult::new(
            reply,
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction),
            false,
        );
    };
    if let Some(outer_deadline) = outer_deadline {
        response_deadline = response_deadline.min(outer_deadline);
    }
    let response_result = await_optional_request_context(
        response_deadline,
        &cancellation,
        request_cancellation.as_ref(),
        response,
    )
    .await;
    let response = match response_result {
        Ok(response) => response,
        Err(failure) => {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            observe_packet_response_failure(test_packet.as_ref(), &failure);
            let retire = !matches!(&failure, AwaitFailure::Cancelled);
            return RequestResult::new(reply, failure.into_outcome(), retire);
        }
    };

    let status = response.status().as_u16();
    let ack = if inspect_exact_ack {
        packet_response_ack(&response)
    } else {
        PacketHttpAck::Missing
    };
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let Some(test) = &test_packet {
        test.response(status, &ack);
    }
    drop(response.into_body());
    RequestResult::new(
        reply,
        PacketCommittedOutcome::Response { status, ack },
        false,
    )
}

pub(super) async fn execute_streaming_request(
    sender: SendRequest<Bytes>,
    command: StreamingCommand,
    cancellation: ParentCancellation,
    retirement: ParentRetirement,
) -> bool {
    let admission = &retirement.long_gets;
    let preserve_upload_slot = command.preserve_packet_upload_slot;
    let (request, completion) = command.into_parts();
    let observed_sender = sender.clone();
    let ready = await_optional_request_context(
        completion.header_deadline,
        &cancellation,
        completion.request_cancellation.as_ref(),
        sender.ready(),
    )
    .await;
    let mut sender = match ready {
        Ok(sender) => sender,
        Err(failure) => {
            let (error, retire) = streaming_open_failure(&failure);
            let _ = completion.reply.send(Err(error));
            return retire;
        }
    };
    // Reliable ACK-only and close are also GETs. Their canonical control
    // headers, unlike the reconnect offset, identify finite control replies.
    let long_get = preserve_upload_slot && is_long_streaming_get(&request);
    let mut request = Some(request);
    let (response, _permit) = loop {
        let permit = if long_get {
            let acquisition = streaming_get_acquisition(admission, &completion, &cancellation);
            match acquisition.await {
                Ok(permit) => Some(permit),
                Err(error) => {
                    let _ = completion.reply.send(Err(error));
                    return !matches!(error, H2StreamingOpenError::Cancelled);
                }
            }
        } else {
            None
        };
        let sent = {
            let _opening = retirement
                .opening
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            admission.observe_peer(sender.current_max_send_streams(), false);
            if let Err(failure) = check_streaming_open_context(
                completion.header_deadline,
                &cancellation,
                completion.request_cancellation.as_ref(),
            ) {
                let (error, retire) = streaming_open_failure(&failure);
                let _ = completion.reply.send(Err(error));
                return retire;
            }
            let state = admission
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                let _ = completion
                    .reply
                    .send(Err(H2StreamingOpenError::ConnectionLost));
                return true;
            }
            let permitted = long_get_permitted(long_get, &state);
            drop(state);
            if permitted {
                let Some(req) = request.take() else {
                    let _ = completion
                        .reply
                        .send(Err(H2StreamingOpenError::ConnectionLost));
                    return false;
                };
                let (response, _) = match sender.send_request(req, true) {
                    Ok(sent) => sent,
                    Err(error) => {
                        let (error, retire) = streaming_open_failure(&AwaitFailure::Inner(error));
                        let _ = completion.reply.send(Err(error));
                        return retire;
                    }
                };
                note_opened_response(&cancellation, &response);
                Some(response)
            } else {
                None
            }
        };
        if let Some(response) = sent {
            break (response, permit);
        }
        drop(permit);
    };
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let observed_stream_id = response.stream_id().as_u32();
    let response = observed_streaming_response(response, &retirement, admission, &observed_sender);
    // The permit remains in this original request owner through body EOS/drop,
    // rather than being returned when response HEADERS reaches the caller.
    execute_opened_streaming_response(
        response,
        completion,
        cancellation,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        observed_stream_id,
    )
    .await
}

