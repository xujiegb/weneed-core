// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AtomicU8, Buf, Bytes, CLOSE_FAILED_TIMEOUT, CLOSE_FLUSH_TIMEOUT, CancellationToken,
    DownlinkFrame, DownlinkFrameType, DownlinkRecoveryGeneration, DownlinkServer,
    DownlinkServerError, DownlinkSinkGeneration, Duration, H1ServerStreamEvent, Instant, Ordering,
    RecoveryObservation, mpsc, oneshot, poll_fn, timeout, watch,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{CLOSE_FAILED_ABORT, RealityH2ReliableDownlinkServer};
use super::actor_core::{
    ActiveSink, ActorContext, ActorError, ActorEvent, SinkMessage, publish_sink_lost, stop_sink,
};

pub(super) async fn process_write(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    bytes: Bytes,
    context: &ActorContext<'_>,
) -> Result<(), DownlinkServerError> {
    let write = state.push_data(&bytes)?;
    let Some(sink_generation) = write.sink() else {
        return Ok(());
    };
    let Some(sink) = active
        .as_ref()
        .filter(|sink| sink.generation == sink_generation)
    else {
        return Err(DownlinkServerError::InvariantViolation);
    };
    for frame in write.frames() {
        let failed = match encode_frame(DownlinkFrameType::Data, frame.offset(), frame.payload()) {
            Ok(encoded) => send_sink_data(sink, encoded, context.cancellation, context.shutdown)
                .await
                .is_err(),
            Err(_) => true,
        };
        if failed {
            lose_active_sink(state, active, recovery, context.origin, sink_generation).await?;
            return Ok(());
        }
    }
    Ok(())
}

pub(super) async fn lose_active_sink(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    origin: Instant,
    generation: DownlinkSinkGeneration,
) -> Result<(), DownlinkServerError> {
    let lost = active
        .take()
        .filter(|sink| sink.generation == generation)
        .ok_or(DownlinkServerError::InvariantViolation)?;
    stop_sink(lost)
        .await
        .map_err(|_| DownlinkServerError::InvariantViolation)?;
    let observation = state.sink_lost(generation, origin.elapsed())?;
    update_recovery(recovery, observation);
    Ok(())
}

pub(super) async fn process_close(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    close_failures: &AtomicU8,
) -> Result<(), ActorError> {
    let close = state.close();
    let Some(sink) = active.take() else {
        return Ok(());
    };
    if close.sink() != Some(sink.generation) {
        let _ = stop_sink(sink).await;
        return Err(ActorError::InvariantViolation);
    }
    let final_data = encode_frame(DownlinkFrameType::Close, close.offset(), &[])?;
    let (completed, completion) = oneshot::channel();
    let finish = SinkMessage::Finish {
        final_data: Some(final_data),
        completed,
    };
    let flushed = timeout(CLOSE_FLUSH_TIMEOUT, async {
        sink.frames
            .send(finish)
            .await
            .map_err(|_| ActorError::SinkUnavailable)?;
        completion.await.map_err(|_| ActorError::SinkUnavailable)
    })
    .await;
    if flushed.is_err() {
        close_failures.fetch_or(CLOSE_FAILED_TIMEOUT, Ordering::AcqRel);
    }
    stop_sink(sink).await
}

pub(super) fn update_recovery(
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    observation: RecoveryObservation,
) {
    match observation {
        RecoveryObservation::Started {
            generation,
            deadline,
        }
        | RecoveryObservation::AlreadyPending {
            generation,
            deadline,
        } => *recovery = Some((generation, deadline)),
        RecoveryObservation::StaleSink => {}
    }
}

pub(super) async fn send_sink_data(
    sink: &ActiveSink,
    bytes: Bytes,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ActorError> {
    if sink.abort.is_cancelled() {
        return Err(ActorError::SinkUnavailable);
    }
    tokio::select! {
        biased;
        () = wait_cancelled(sink.abort.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(cancellation.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(shutdown.clone()) => Err(ActorError::SinkUnavailable),
        result = sink.frames.send(SinkMessage::Data(bytes)) => result
            .map_err(|_| ActorError::SinkUnavailable),
    }
}

pub(super) async fn send_sink_ready(
    sink: &ActiveSink,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ActorError> {
    if sink.abort.is_cancelled() {
        return Err(ActorError::SinkUnavailable);
    }
    tokio::select! {
        biased;
        () = wait_cancelled(sink.abort.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(cancellation.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(shutdown.clone()) => Err(ActorError::SinkUnavailable),
        result = sink.frames.send(SinkMessage::Ready) => result
            .map_err(|_| ActorError::SinkUnavailable),
    }
}

pub(super) fn encode_frame(kind: DownlinkFrameType, value: u64, payload: &[u8]) -> Result<Bytes, ActorError> {
    let frame = DownlinkFrame::new(kind, value, payload.to_vec()).map_err(ActorError::Frame)?;
    frame.encode().map(Bytes::from).map_err(ActorError::Frame)
}

pub(super) struct H2SinkAuthorities {
    pub(super) generation: DownlinkSinkGeneration,
    pub(super) abort: CancellationToken,
    pub(super) cancellation: CancellationToken,
    pub(super) shutdown: CancellationToken,
}

impl H2SinkAuthorities {
    pub(super) fn into_parts(
        self,
    ) -> (
        DownlinkSinkGeneration,
        CancellationToken,
        CancellationToken,
        CancellationToken,
    ) {
        (self.generation, self.abort, self.cancellation, self.shutdown)
    }
}
pub(super) type H2SinkCancellationRefs<'a> = (
    &'a CancellationToken,
    &'a CancellationToken,
    &'a CancellationToken,
);

pub(super) use self::forward_h2_sink_inner as forward_h2_sink;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) async fn send_observed_protocol_reset(
    stream: &mut h2::SendStream<Bytes>,
    request: &crate::core_h2_remote54::Request,
    signals: H2SinkCancellationRefs<'_>,
) -> Result<(), String> {
    let (abort, cancellation, shutdown) = signals;
    let encoded = crate::core_h2_remote54::protocol_reset_bytes(
        request,
        stream.stream_id().as_u32(),
    );
    let result = match encoded {
        Ok(bytes) => {
            send_h2_bytes(stream, bytes, abort, cancellation, shutdown)
                .await
                .map_err(|error| format!("{error:?}"))
        }
        Err(error) => Err(format!("{error:?}")),
    };
    request.script.record(
        "server_protocol_reset_send_result",
        Some(request.identity.clone()),
        Some(stream.stream_id().as_u32()),
        format!("{result:?}"),
    );
    result
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn record_protocol_reset_end(
    request: &crate::core_h2_remote54::Request,
    stream_id: u32,
    ended: &Result<(), h2::Error>,
) -> Result<(), crate::core_h2_remote54::H2ErrorFact> {
    request.script.record(
        "server_protocol_reset_end_result",
        Some(request.identity.clone()),
        Some(stream_id),
        format!("{ended:?}"),
    );
    ended.as_ref().copied().map_err(crate::core_h2_remote54::H2ErrorFact::capture)
}

pub(super) async fn finish_reliable_h2_sink(
    stream: &mut h2::SendStream<Bytes>,
    final_data: Option<Bytes>,
    completed: oneshot::Sender<()>,
    generation: DownlinkSinkGeneration,
    events: &watch::Sender<Option<ActorEvent>>,
    signals: H2SinkCancellationRefs<'_>,
) {
    let (abort, cancellation, shutdown) = signals;
    let result = if let Some(bytes) = final_data {
        send_h2_bytes(stream, bytes, abort, cancellation, shutdown).await
    } else {
        Ok(())
    };
    if result.is_ok() {
        if stream.send_data(Bytes::new(), true).is_ok() {
            let _ = completed.send(());
        } else {
            publish_sink_lost(events, generation);
        }
    } else {
        publish_sink_lost(events, generation);
    }
}

pub(super) enum ReliableH2SinkTurn {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    Inject,
    Message(Option<SinkMessage>),
    Reset,
    Abort,
}


pub(super) async fn next_reliable_h2_sink_turn(
    stream: &mut h2::SendStream<Bytes>,
    frames: &mut mpsc::Receiver<SinkMessage>,
    signals: H2SinkCancellationRefs<'_>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] remote54: Option<&crate::core_h2_remote54::Request>,
) -> ReliableH2SinkTurn {
    let (abort, cancellation, shutdown) = signals;
    #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
    let turn = tokio::select! {
        biased;
        () = wait_cancelled(abort.clone()) => ReliableH2SinkTurn::Abort,
        () = wait_cancelled(cancellation.clone()) => ReliableH2SinkTurn::Abort,
        () = wait_cancelled(shutdown.clone()) => ReliableH2SinkTurn::Abort,
        _ = poll_fn(|context| stream.poll_reset(context)) => ReliableH2SinkTurn::Reset,
        message = frames.recv() => ReliableH2SinkTurn::Message(message),
    };
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let turn = tokio::select! {
        biased;
        () = wait_cancelled(abort.clone()) => ReliableH2SinkTurn::Abort,
        () = wait_cancelled(cancellation.clone()) => ReliableH2SinkTurn::Abort,
        () = wait_cancelled(shutdown.clone()) => ReliableH2SinkTurn::Abort,
        _ = poll_fn(|context| stream.poll_reset(context)) => ReliableH2SinkTurn::Reset,
        message = frames.recv() => ReliableH2SinkTurn::Message(message),
        ()=crate::core_h2_remote54::wait_stream_fault(remote54)=>ReliableH2SinkTurn::Inject,
    };
    turn
}

pub(super) fn forward_h2_sink_inner(
    input_stream: h2::SendStream<Bytes>,
    input_frames: mpsc::Receiver<SinkMessage>,
    input_events: watch::Sender<Option<ActorEvent>>,
    authorities: H2SinkAuthorities,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] input_remote54: Option<crate::core_h2_remote54::Request>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] input_fatal84: Option<RealityH2ReliableDownlinkServer>,
) -> impl Future<Output = ()> {
    let (input_generation, input_abort, input_cancellation, input_shutdown) = authorities.into_parts();
    async move {
        // The binding sequence intentionally mirrors the old async parameters.
        let generation = input_generation;
        let mut stream = input_stream;
        let mut frames = input_frames;
        let events = input_events;
        let abort = input_abort;
        let cancellation = input_cancellation;
        let shutdown = input_shutdown;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let remote54 = input_remote54;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let mut fatal84 = input_fatal84;
        loop {
            let turn = next_reliable_h2_sink_turn(
                &mut stream,
                &mut frames,
                (&abort, &cancellation, &shutdown),
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                remote54.as_ref(),
            ).await;
            match turn {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                ReliableH2SinkTurn::Inject => {
                    let request = remote54.as_ref().expect("selected protocol fault");
                    let result = send_observed_protocol_reset(
                        &mut stream, request, (&abort, &cancellation, &shutdown),
                    ).await;
                    if result.is_err() {
                        publish_sink_lost(&events, generation);
                        return;
                    }
                    // Complete the fatal response's original stream before dropping
                    // its SendStream, so sink retirement cannot replace RESET with
                    // an automatically generated local RST. No client-proof wait.
                    let ended = stream.send_data(Bytes::new(), true);
                    let ended_at84 = std::time::Instant::now();
                    let end_fact = record_protocol_reset_end(request, stream.stream_id().as_u32(), &ended);

                    drop(stream);
                    let owner = fatal84
                        .take()
                        .expect("fatal peer has its exact original logical owner");
                    crate::core_remote_remaining84::fatal_begin(
                        owner.fault_counter84(),
                        request,
                        CLOSE_FAILED_ABORT,
                        end_fact,
                        ended_at84,
                    );
                    owner.abort();
                    crate::core_remote_remaining84::fatal_returned(&owner.fault_counter84());
                    // Return releases this sink task. The original actor selects its
                    // shutdown and joins this task, then its original monitor closes
                    // the registry/application. Awaiting that actor here deadlocks.
                    return;
                }
                ReliableH2SinkTurn::Abort | ReliableH2SinkTurn::Message(None) => {
                    stream.send_reset(h2::Reason::CANCEL);
                    return;
                }
                ReliableH2SinkTurn::Reset => {
                    publish_sink_lost(&events, generation);
                    return;
                }
                ReliableH2SinkTurn::Message(Some(SinkMessage::Data(bytes))) => {
                    if send_h2_bytes(&mut stream, bytes, &abort, &cancellation, &shutdown)
                        .await
                        .is_err()
                    {
                        publish_sink_lost(&events, generation);
                        return;
                    }
                }
                ReliableH2SinkTurn::Message(Some(SinkMessage::Ready)) => {}
                // Only H1Confirmed candidates generate this message. Keeping an
                // explicit failure here prevents an accidental H2 route from
                // authenticating a completion that its writer never performed.
                ReliableH2SinkTurn::Message(Some(SinkMessage::FlushBarrier(_))) => return,
                ReliableH2SinkTurn::Message(Some(SinkMessage::Finish {
                    final_data,
                    completed,
                })) => {
                    finish_reliable_h2_sink(
                        &mut stream, final_data, completed, generation, &events,
                        (&abort, &cancellation, &shutdown),
                    ).await;
                    return;
                }
            }
        }
    }
}

pub(super) async fn forward_h1_sink(
    generation: DownlinkSinkGeneration,
    body: mpsc::Sender<H1ServerStreamEvent>,
    mut frames: mpsc::Receiver<SinkMessage>,
    events: watch::Sender<Option<ActorEvent>>,
    abort: CancellationToken,
    cancellation: CancellationToken,
    shutdown: CancellationToken,
) {
    enum Turn {
        Message(Option<SinkMessage>),
        Abort,
        ReceiverClosed,
    }

    loop {
        let turn = tokio::select! {
            biased;
            () = wait_cancelled(abort.clone()) => Turn::Abort,
            () = wait_cancelled(cancellation.clone()) => Turn::Abort,
            () = wait_cancelled(shutdown.clone()) => Turn::Abort,
            message = frames.recv() => Turn::Message(message),
            () = body.closed() => Turn::ReceiverClosed,
        };
        let event = match turn {
            Turn::Abort | Turn::Message(None) => return,
            Turn::ReceiverClosed => {
                publish_sink_lost(&events, generation);
                return;
            }
            Turn::Message(Some(SinkMessage::Data(bytes))) => H1ServerStreamEvent::Data(bytes),
            Turn::Message(Some(SinkMessage::FlushBarrier(completed))) => {
                H1ServerStreamEvent::FlushBarrier(completed)
            }
            Turn::Message(Some(SinkMessage::Ready)) => H1ServerStreamEvent::Ready,
            Turn::Message(Some(SinkMessage::Finish {
                final_data,
                completed,
            })) => {
                if let Some(bytes) = final_data
                    && send_h1_body_event(
                        &body,
                        H1ServerStreamEvent::Data(bytes),
                        &abort,
                        &cancellation,
                        &shutdown,
                    )
                    .await
                    .is_err()
                {
                    publish_sink_lost(&events, generation);
                    return;
                }
                if send_h1_body_event(
                    &body,
                    H1ServerStreamEvent::Finish,
                    &abort,
                    &cancellation,
                    &shutdown,
                )
                .await
                .is_ok()
                {
                    let _ = completed.send(());
                } else {
                    publish_sink_lost(&events, generation);
                }
                return;
            }
        };
        if send_h1_body_event(&body, event, &abort, &cancellation, &shutdown)
            .await
            .is_err()
        {
            publish_sink_lost(&events, generation);
            return;
        }
    }
}

pub(super) async fn send_h1_body_event(
    body: &mpsc::Sender<H1ServerStreamEvent>,
    event: H1ServerStreamEvent,
    abort: &CancellationToken,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        () = wait_cancelled(abort.clone()) => Err(()),
        () = wait_cancelled(cancellation.clone()) => Err(()),
        () = wait_cancelled(shutdown.clone()) => Err(()),
        result = body.send(event) => result.map_err(|_| ()),
    }
}

pub(super) async fn send_h2_bytes(
    stream: &mut h2::SendStream<Bytes>,
    mut bytes: Bytes,
    abort: &CancellationToken,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ()> {
    while bytes.has_remaining() {
        stream.reserve_capacity(bytes.remaining());
        let capacity = tokio::select! {
            biased;
            () = wait_cancelled(abort.clone()) => return Err(()),
            () = wait_cancelled(cancellation.clone()) => return Err(()),
            () = wait_cancelled(shutdown.clone()) => return Err(()),
            capacity = poll_fn(|context| stream.poll_capacity(context)) => capacity,
        };
        let capacity = capacity.ok_or(())?.map_err(|_| ())?;
        if capacity == 0 {
            return Err(());
        }
        let chunk = bytes.split_to(capacity.min(bytes.remaining()));
        stream.send_data(chunk, false).map_err(|_| ())?;
    }
    Ok(())
}

pub(super) async fn wait_cancelled(cancellation: CancellationToken) {
    cancellation.cancelled().await;
}

