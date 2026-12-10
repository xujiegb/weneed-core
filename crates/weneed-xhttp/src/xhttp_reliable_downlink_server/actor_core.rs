// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicU8, AttachCompletion, AttachOutcome, Bytes, CancellationToken,
    DownlinkAttachFencing, DownlinkFrameError, DownlinkFrameType, DownlinkRecoveryGeneration,
    DownlinkServer, DownlinkServerError, DownlinkSinkGeneration, Duration, H1ServerStreamEvent,
    Instant, RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT, RELIABLE_DOWNLINK_PREFACE,
    RealityH2ReliableDownlinkServerError, RecoveryExpiry, ReliableDownlinkAttachPlan,
    ReliableDownlinkServerTermination, SINK_FRAME_CAPACITY, TokioInstant, mpsc, oneshot,
    sleep_until, timeout, watch,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::RealityH2ReliableDownlinkServer;
use super::actor_sinks::{
    H2SinkAuthorities, encode_frame, forward_h1_sink, forward_h2_sink, lose_active_sink,
    process_close, process_write, send_sink_data, send_sink_ready, update_recovery, wait_cancelled,
};
use super::types::ReliableDownlinkWritePermits;

pub(super) enum ServerCommand {
    PrepareAttach {
        resume_offset: u64,
        fencing: DownlinkAttachFencing,
        reply: oneshot::Sender<Result<PreparedAttach, DownlinkServerError>>,
    },
    Acknowledge {
        offset: u64,
        reply: oneshot::Sender<Result<u64, DownlinkServerError>>,
    },
    Write {
        bytes: Bytes,
        permits: ReliableDownlinkWritePermits,
        reply: oneshot::Sender<Result<(), DownlinkServerError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), ActorError>>,
    },
}

pub(super) struct PreparedAttach {
    pub(super) sink: oneshot::Sender<ReliableDownlinkPhysicalSink>,
    pub(super) completion: oneshot::Receiver<Result<(), ActorError>>,
    pub(super) acknowledged_offset: u64,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
    pub(super) sink_generation: u64,
}

pub(super) enum ReliableDownlinkPhysicalSink {
    H2(h2::SendStream<Bytes>),
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    H2Observed(
        h2::SendStream<Bytes>,
        Option<crate::core_h2_remote54::Request>,
        Option<RealityH2ReliableDownlinkServer>,
    ),
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h3"))]
    H1(mpsc::Sender<H1ServerStreamEvent>),
    H1Confirmed(mpsc::Sender<H1ServerStreamEvent>),
}

#[derive(Clone, Debug)]
pub(super) enum ActorError {
    AttachTimeout,
    State(DownlinkServerError),
    Frame(DownlinkFrameError),
    SinkUnavailable,
    InvariantViolation,
}

pub(super) fn map_actor_error(error: ActorError) -> RealityH2ReliableDownlinkServerError {
    match error {
        ActorError::AttachTimeout => RealityH2ReliableDownlinkServerError::AttachTimeout,
        ActorError::State(error) => RealityH2ReliableDownlinkServerError::State(error),
        ActorError::Frame(error) => RealityH2ReliableDownlinkServerError::Frame(error),
        ActorError::SinkUnavailable => RealityH2ReliableDownlinkServerError::SinkUnavailable,
        ActorError::InvariantViolation => RealityH2ReliableDownlinkServerError::InvariantViolation,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActorEvent {
    SinkLost(DownlinkSinkGeneration),
}

pub(super) fn publish_sink_lost(
    events: &watch::Sender<Option<ActorEvent>>,
    generation: DownlinkSinkGeneration,
) {
    let _ = events.send_if_modified(|latest| {
        if matches!(
            latest,
            Some(ActorEvent::SinkLost(current)) if current.get() >= generation.get()
        ) {
            return false;
        }
        *latest = Some(ActorEvent::SinkLost(generation));
        true
    });
}

pub(super) struct ActiveSink {
    pub(super) generation: DownlinkSinkGeneration,
    pub(super) confirm_staging: bool,
    pub(super) frames: mpsc::Sender<SinkMessage>,
    pub(super) abort: CancellationToken,
    pub(super) worker: tokio::task::JoinHandle<()>,
}

pub(super) async fn stop_sink(sink: ActiveSink) -> Result<(), ActorError> {
    let ActiveSink {
        frames,
        abort,
        worker,
        generation: _,
        confirm_staging: _,
    } = sink;
    abort.cancel();
    drop(frames);
    let joined = worker.await;
    joined.map_err(|_| ActorError::InvariantViolation)
}

pub(super) enum SinkMessage {
    Data(Bytes),
    FlushBarrier(oneshot::Sender<()>),
    Ready,
    Finish {
        final_data: Option<Bytes>,
        completed: oneshot::Sender<()>,
    },
}

pub(super) enum ActorAction {
    Continue,
    Terminate(ReliableDownlinkServerTermination),
}

pub(super) enum ActorTurn {
    Command(Option<ServerCommand>),
    Event(Option<ActorEvent>),
    Recovery,
    Cancelled,
    Shutdown,
}

pub(super) struct ActorContext<'a> {
    pub(super) origin: Instant,
    pub(super) events: &'a watch::Sender<Option<ActorEvent>>,
    pub(super) cancellation: &'a CancellationToken,
    pub(super) shutdown: &'a CancellationToken,
    pub(super) close_failures: &'a AtomicU8,
}

pub(super) struct ServerActorState {
    pub(super) downlink: DownlinkServer,
    pub(super) close_failures: Arc<AtomicU8>,
}

impl ActorContext<'_> {
    pub(super) fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

pub(super) async fn run_server_actor(
    mut commands: mpsc::Receiver<ServerCommand>,
    mut events: watch::Receiver<Option<ActorEvent>>,
    event_sender: watch::Sender<Option<ActorEvent>>,
    cancellation: CancellationToken,
    shutdown: CancellationToken,
    termination_sender: watch::Sender<Option<ReliableDownlinkServerTermination>>,
    initial: ServerActorState,
) {
    let origin = Instant::now();
    let ServerActorState {
        downlink: mut state,
        close_failures,
    } = initial;
    let mut active: Option<ActiveSink> = None;
    let mut recovery: Option<(DownlinkRecoveryGeneration, Duration)> = None;

    let mut termination = loop {
        let turn = match next_actor_turn(
            &mut commands,
            &mut events,
            cancellation.clone(),
            shutdown.clone(),
            origin,
            recovery,
            active.as_ref(),
        )
        .await
        {
            Ok(turn) => turn,
            Err(reason) => break reason,
        };
        let termination = match turn {
            ActorTurn::Cancelled => Some(ReliableDownlinkServerTermination::Cancelled),
            ActorTurn::Shutdown => Some(ReliableDownlinkServerTermination::Closed),
            ActorTurn::Command(None) => Some(ReliableDownlinkServerTermination::HandlesDropped),
            ActorTurn::Event(None) => Some(ReliableDownlinkServerTermination::InvariantViolation),
            ActorTurn::Command(Some(command)) => {
                let context = ActorContext {
                    origin,
                    events: &event_sender,
                    cancellation: &cancellation,
                    shutdown: &shutdown,
                    close_failures: &close_failures,
                };
                process_actor_command(&mut state, &mut active, &mut recovery, command, &context)
                    .await
            }
            ActorTurn::Event(Some(ActorEvent::SinkLost(sink))) => {
                process_sink_lost_event(&mut state, &mut active, &mut recovery, origin, sink).await
            }
            ActorTurn::Recovery => process_recovery_turn(&mut state, &mut recovery, origin),
        };
        if let Some(reason) = termination {
            break reason;
        }
    };

    let cleanup = if shutdown.is_cancelled() {
        let _ = state.close();
        match active.take() {
            Some(sink) => stop_sink(sink).await,
            None => Ok(()),
        }
    } else {
        process_close(&mut state, &mut active, &close_failures).await
    };
    if cleanup.is_err() {
        termination = ReliableDownlinkServerTermination::InvariantViolation;
    }
    termination_sender.send_replace(Some(termination));
}

pub(super) async fn next_actor_turn(
    commands: &mut mpsc::Receiver<ServerCommand>,
    events: &mut watch::Receiver<Option<ActorEvent>>,
    cancellation: CancellationToken,
    shutdown: CancellationToken,
    origin: Instant,
    recovery: Option<(DownlinkRecoveryGeneration, Duration)>,
    active: Option<&ActiveSink>,
) -> Result<ActorTurn, ReliableDownlinkServerTermination> {
    if let Some((_, deadline)) = recovery {
        let deadline = origin
            .checked_add(deadline)
            .ok_or(ReliableDownlinkServerTermination::InvariantViolation)?;
        Ok(tokio::select! {
            biased;
            () = wait_cancelled(cancellation) => ActorTurn::Cancelled,
            () = wait_cancelled(shutdown) => ActorTurn::Shutdown,
            event = current_sink_closed(active) => ActorTurn::Event(Some(event)),
            () = sleep_until(TokioInstant::from_std(deadline)) => ActorTurn::Recovery,
            command = commands.recv() => ActorTurn::Command(command),
            event = events.changed() => ActorTurn::Event(event.ok().and_then(|()| *events.borrow_and_update())),
        })
    } else {
        Ok(tokio::select! {
            biased;
            () = wait_cancelled(cancellation) => ActorTurn::Cancelled,
            () = wait_cancelled(shutdown) => ActorTurn::Shutdown,
            event = current_sink_closed(active) => ActorTurn::Event(Some(event)),
            command = commands.recv() => ActorTurn::Command(command),
            event = events.changed() => ActorTurn::Event(event.ok().and_then(|()| *events.borrow_and_update())),
        })
    }
}

pub(super) async fn current_sink_closed(active: Option<&ActiveSink>) -> ActorEvent {
    if let Some(active) = active {
        // A failed newer candidate can occupy the generation-filtered mailbox.
        // Receiver closure is sticky even when this older active sink's event
        // was suppressed or consumed before the next actor turn. Observe it
        // ahead of commands so a stream of ACKs cannot starve recovery.
        active.frames.closed().await;
        ActorEvent::SinkLost(active.generation)
    } else {
        std::future::pending().await
    }
}

pub(super) async fn process_actor_command(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    command: ServerCommand,
    context: &ActorContext<'_>,
) -> Option<ReliableDownlinkServerTermination> {
    match command {
        ServerCommand::PrepareAttach {
            resume_offset,
            fencing,
            reply,
        } => actor_action_termination(
            process_attach(
                state,
                active,
                recovery,
                resume_offset,
                fencing,
                reply,
                context,
            )
            .await,
        ),
        ServerCommand::Acknowledge { offset, reply } => {
            let result = state.acknowledge_applied(offset);
            let termination = terminal_state_error(result.as_ref().err());
            let _ = reply.send(result);
            termination
        }
        ServerCommand::Write {
            bytes,
            permits: _permits,
            reply,
        } => {
            let result = process_write(state, active, recovery, bytes, context).await;
            let termination = terminal_state_error(result.as_ref().err());
            let _ = reply.send(result);
            termination
        }
        ServerCommand::Close { reply } => {
            let result = process_close(state, active, context.close_failures).await;
            let _ = reply.send(result);
            Some(ReliableDownlinkServerTermination::Closed)
        }
    }
}

pub(super) fn actor_action_termination(
    result: Result<ActorAction, ActorError>,
) -> Option<ReliableDownlinkServerTermination> {
    match result {
        Ok(ActorAction::Terminate(reason)) => Some(reason),
        Err(ActorError::State(error)) => terminal_state_error(Some(&error)),
        Err(ActorError::InvariantViolation) => {
            Some(ReliableDownlinkServerTermination::InvariantViolation)
        }
        Ok(ActorAction::Continue) | Err(_) => None,
    }
}

pub(super) async fn process_sink_lost_event(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    origin: Instant,
    sink: DownlinkSinkGeneration,
) -> Option<ReliableDownlinkServerTermination> {
    if active
        .as_ref()
        .is_some_and(|active| active.generation == sink)
    {
        let Some(sink) = active.take() else {
            return Some(ReliableDownlinkServerTermination::InvariantViolation);
        };
        if stop_sink(sink).await.is_err() {
            return Some(ReliableDownlinkServerTermination::InvariantViolation);
        }
    }
    match state.sink_lost(sink, origin.elapsed()) {
        Ok(observation) => {
            update_recovery(recovery, observation);
            None
        }
        Err(error) => Some(
            terminal_state_error(Some(&error))
                .unwrap_or(ReliableDownlinkServerTermination::InvariantViolation),
        ),
    }
}

pub(super) fn process_recovery_turn(
    state: &mut DownlinkServer,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    origin: Instant,
) -> Option<ReliableDownlinkServerTermination> {
    let (generation, _) = (*recovery)?;
    match state.expire_recovery(generation, origin.elapsed()) {
        Ok(RecoveryExpiry::Early { deadline }) => {
            *recovery = Some((generation, deadline));
            None
        }
        Ok(RecoveryExpiry::Expired) => Some(ReliableDownlinkServerTermination::RecoveryExpired),
        Ok(RecoveryExpiry::Stale) => {
            *recovery = None;
            None
        }
        Ok(RecoveryExpiry::DeferredByAttach) => None,
        Err(error) => Some(
            terminal_state_error(Some(&error))
                .unwrap_or(ReliableDownlinkServerTermination::InvariantViolation),
        ),
    }
}

pub(super) fn terminal_state_error(
    error: Option<&DownlinkServerError>,
) -> Option<ReliableDownlinkServerTermination> {
    match error {
        Some(DownlinkServerError::Closed) => Some(ReliableDownlinkServerTermination::Closed),
        Some(DownlinkServerError::RecoveryExpired) => {
            Some(ReliableDownlinkServerTermination::RecoveryExpired)
        }
        Some(DownlinkServerError::InvariantViolation) => {
            Some(ReliableDownlinkServerTermination::InvariantViolation)
        }
        _ => None,
    }
}

pub(super) async fn process_attach(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    resume_offset: u64,
    fencing: DownlinkAttachFencing,
    reply: oneshot::Sender<Result<PreparedAttach, DownlinkServerError>>,
    context: &ActorContext<'_>,
) -> Result<ActorAction, ActorError> {
    let (plan, acknowledged_offset) =
        match begin_attach_with_ack(state, resume_offset, fencing, context.elapsed()) {
            Ok(prepared) => prepared,
            Err(error) => {
                return reject_attach_before_staging(state, active.as_ref(), reply, error);
            }
        };
    let (sink_sender, sink_receiver) = oneshot::channel();
    let (completion_sender, completion_receiver) = oneshot::channel();
    if reply
        .send(Ok(PreparedAttach {
            sink: sink_sender,
            completion: completion_receiver,
            acknowledged_offset,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
            sink_generation: plan.sink().get(),
        }))
        .is_err()
    {
        complete_failed_attach(state, recovery, plan.operation(), context.elapsed())?;
        return Ok(ActorAction::Continue);
    }

    let sink = tokio::select! {
        biased;
        () = wait_cancelled(context.cancellation.clone()) => None,
        () = wait_cancelled(context.shutdown.clone()) => None,
        sink = sink_receiver => sink.ok(),
    };
    let Some(sink) = sink else {
        let result = complete_failed_attach(state, recovery, plan.operation(), context.elapsed());
        let _ = completion_sender.send(result.clone());
        return result.map(|()| ActorAction::Continue);
    };

    let candidate = spawn_sink(
        plan.sink(),
        sink,
        context.events.clone(),
        context.cancellation.clone(),
        context.shutdown.clone(),
    );
    if let Err(error) = stage_attach_with_timeout(
        &candidate,
        &plan,
        RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT,
        context.cancellation,
        context.shutdown,
    )
    .await
    {
        if stop_sink(candidate).await.is_err() {
            let failure = ActorError::InvariantViolation;
            let _ = completion_sender.send(Err(failure.clone()));
            return Err(failure);
        }
        let failure = complete_failed_attach(state, recovery, plan.operation(), context.elapsed())
            .err()
            .unwrap_or(error);
        let _ = completion_sender.send(Err(failure.clone()));
        return Err(failure);
    }

    commit_staged_attach(
        state,
        active,
        recovery,
        &plan,
        candidate,
        completion_sender,
        context,
    )
    .await
}

pub(super) async fn commit_staged_attach(
    state: &mut DownlinkServer,
    active: &mut Option<ActiveSink>,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    plan: &ReliableDownlinkAttachPlan,
    candidate: ActiveSink,
    completion_sender: oneshot::Sender<Result<(), ActorError>>,
    context: &ActorContext<'_>,
) -> Result<ActorAction, ActorError> {
    let completion =
        match state.complete_attach(plan.operation(), AttachOutcome::Ready, context.elapsed()) {
            Ok(completion) => completion,
            Err(error) => {
                stop_sink(candidate).await?;
                if matches!(
                    error,
                    DownlinkServerError::Closed | DownlinkServerError::RecoveryExpired
                ) && let Some(previous) = active.take()
                {
                    stop_sink(previous).await?;
                }
                let termination = if state.active_sink().is_none() {
                    if active.is_some() {
                        ReliableDownlinkServerTermination::InvariantViolation
                    } else {
                        terminal_state_error(Some(&error))
                            .unwrap_or(ReliableDownlinkServerTermination::AttachRejectedWithoutSink)
                    }
                } else {
                    let error = ActorError::State(error);
                    let _ = completion_sender.send(Err(error.clone()));
                    return Err(error);
                };
                let actor_error = ActorError::State(error);
                let _ = completion_sender.send(Err(actor_error));
                let _ = state.close();
                return Ok(ActorAction::Terminate(termination));
            }
        };
    let AttachCompletion::Committed { sink, replaced } = completion else {
        stop_sink(candidate).await?;
        let error = ActorError::InvariantViolation;
        let _ = completion_sender.send(Err(error.clone()));
        return Err(error);
    };
    if sink != candidate.generation {
        stop_sink(candidate).await?;
        let error = ActorError::InvariantViolation;
        let _ = completion_sender.send(Err(error.clone()));
        return Err(error);
    }
    let previous = active.take();
    match (replaced, previous) {
        (None, None) => {}
        (Some(expected), Some(previous)) if previous.generation == expected => {
            if stop_sink(previous).await.is_err() {
                let _ = state.close();
                stop_sink(candidate).await?;
                let error = ActorError::InvariantViolation;
                let _ = completion_sender.send(Err(error.clone()));
                return Err(error);
            }
        }
        (_, previous) => {
            if let Some(previous) = previous {
                let _ = stop_sink(previous).await;
            }
            stop_sink(candidate).await?;
            let _ = state.close();
            let error = ActorError::InvariantViolation;
            let _ = completion_sender.send(Err(error.clone()));
            return Err(error);
        }
    }
    *active = Some(candidate);
    *recovery = None;
    let Some(committed) = active.as_ref() else {
        let error = ActorError::InvariantViolation;
        let _ = completion_sender.send(Err(error.clone()));
        return Err(error);
    };
    if let Err(error) = send_sink_ready(committed, context.cancellation, context.shutdown).await {
        let generation = committed.generation;
        let loss = lose_active_sink(state, active, recovery, context.origin, generation).await;
        let _ = completion_sender.send(Err(error.clone()));
        loss.map_err(ActorError::State)?;
        return Ok(ActorAction::Continue);
    }
    let _ = completion_sender.send(Ok(()));
    Ok(ActorAction::Continue)
}

pub(super) fn begin_attach_with_ack(
    state: &mut DownlinkServer,
    resume_offset: u64,
    fencing: DownlinkAttachFencing,
    now: Duration,
) -> Result<(ReliableDownlinkAttachPlan, u64), DownlinkServerError> {
    let plan = state.begin_attach_with_ack(resume_offset, fencing, now)?;
    Ok((plan, state.acknowledged_offset()))
}

pub(super) fn reject_attach_before_staging(
    state: &mut DownlinkServer,
    active: Option<&ActiveSink>,
    reply: oneshot::Sender<Result<PreparedAttach, DownlinkServerError>>,
    error: DownlinkServerError,
) -> Result<ActorAction, ActorError> {
    if state.active_sink().is_none() && active.is_some() {
        return Err(ActorError::InvariantViolation);
    }
    // Validation rejection does not close a recoverable logical session. Its
    // existing recovery window or registry initial reaper remains authoritative,
    // including when no sink is currently attached (Go rejectReliableDownlinkResume).
    let termination = terminal_state_error(Some(&error));
    let _ = reply.send(Err(error));
    if let Some(reason) = termination {
        let _ = state.close();
        return Ok(ActorAction::Terminate(reason));
    }
    Ok(ActorAction::Continue)
}

pub(super) fn complete_failed_attach(
    state: &mut DownlinkServer,
    recovery: &mut Option<(DownlinkRecoveryGeneration, Duration)>,
    operation: weneed_transport_core::downlink::DownlinkAttachOperation,
    now: Duration,
) -> Result<(), ActorError> {
    let completion = state
        .complete_attach(operation, AttachOutcome::Failed, now)
        .map_err(ActorError::State)?;
    let AttachCompletion::PreservedPrevious {
        sink,
        recovery: observed,
    } = completion
    else {
        return Err(ActorError::InvariantViolation);
    };
    match (sink, observed, *recovery) {
        (Some(_), None, None) => Ok(()),
        (None, Some(generation), Some((current, _))) if generation == current => Ok(()),
        (None, Some(generation), None) => {
            let deadline = now
                .checked_add(state.recovery_timeout())
                .ok_or(ActorError::State(DownlinkServerError::TimeOverflow))?;
            *recovery = Some((generation, deadline));
            Ok(())
        }
        _ => Err(ActorError::InvariantViolation),
    }
}

pub(super) fn spawn_sink(
    generation: DownlinkSinkGeneration,
    sink: ReliableDownlinkPhysicalSink,
    events: watch::Sender<Option<ActorEvent>>,
    cancellation: CancellationToken,
    shutdown: CancellationToken,
) -> ActiveSink {
    let confirm_staging = matches!(&sink, ReliableDownlinkPhysicalSink::H1Confirmed(_));
    let (frames, receiver) = mpsc::channel(SINK_FRAME_CAPACITY);
    let abort = CancellationToken::new();
    let worker = match sink {
        ReliableDownlinkPhysicalSink::H2(stream) => tokio::spawn(forward_h2_sink(
            stream,
            receiver,
            events,
            H2SinkAuthorities { generation, abort: abort.clone(), cancellation, shutdown },
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            None,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            None,
        )),
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        ReliableDownlinkPhysicalSink::H2Observed(stream, remote54, fatal84) => {
            tokio::spawn(forward_h2_sink(
                stream,
                receiver,
                events,
                H2SinkAuthorities { generation, abort: abort.clone(), cancellation, shutdown },
                remote54,
                fatal84,
            ))
        }
        #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h3"))]
        ReliableDownlinkPhysicalSink::H1(body) => tokio::spawn(forward_h1_sink(
            generation,
            body,
            receiver,
            events,
            abort.clone(),
            cancellation,
            shutdown,
        )),
        ReliableDownlinkPhysicalSink::H1Confirmed(body) => tokio::spawn(forward_h1_sink(
            generation,
            body,
            receiver,
            events,
            abort.clone(),
            cancellation,
            shutdown,
        )),
    };
    ActiveSink {
        generation,
        confirm_staging,
        frames,
        abort,
        worker,
    }
}

pub(super) async fn stage_attach_with_timeout(
    sink: &ActiveSink,
    plan: &ReliableDownlinkAttachPlan,
    stage_timeout: Duration,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ActorError> {
    timeout(
        stage_timeout,
        stage_attach(sink, plan, cancellation, shutdown),
    )
    .await
    .map_err(|_| ActorError::AttachTimeout)?
}

pub(super) async fn stage_attach(
    sink: &ActiveSink,
    plan: &ReliableDownlinkAttachPlan,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ActorError> {
    send_sink_data(
        sink,
        Bytes::from_static(&RELIABLE_DOWNLINK_PREFACE),
        cancellation,
        shutdown,
    )
    .await?;
    send_sink_data(
        sink,
        encode_frame(DownlinkFrameType::Hello, plan.hello_offset(), &[])?,
        cancellation,
        shutdown,
    )
    .await?;
    for replay in plan.replay() {
        send_sink_data(
            sink,
            encode_frame(DownlinkFrameType::Data, replay.offset(), replay.payload())?,
            cancellation,
            shutdown,
        )
        .await?;
    }
    if sink.confirm_staging {
        confirm_h1_staging(sink, cancellation, shutdown).await?;
    }
    Ok(())
}

pub(super) async fn confirm_h1_staging(
    sink: &ActiveSink,
    cancellation: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), ActorError> {
    let (completed, completion) = oneshot::channel();
    tokio::select! {
        biased;
        () = wait_cancelled(sink.abort.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(cancellation.clone()) => Err(ActorError::SinkUnavailable),
        () = wait_cancelled(shutdown.clone()) => Err(ActorError::SinkUnavailable),
        result = async {
            sink.frames.send(SinkMessage::FlushBarrier(completed)).await
                .map_err(|_| ActorError::SinkUnavailable)?;
            completion.await.map_err(|_| ActorError::SinkUnavailable)
        } => result,
    }
}

