// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicU8, Bytes, CACHE_CONTROL, CLOSE_ABORT_TIMEOUT, CLOSE_FAILED_ABORT,
    CLOSE_FAILED_TIMEOUT, CLOSE_OPERATION_TIMEOUT, CONTENT_TYPE, CancellationToken, DownlinkServer,
    DownlinkServerError, Duration, H1ServerResponseStream, Handle, HeaderMap, HeaderName,
    HeaderValue, Ordering, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_FENCING_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE, RELIABLE_DOWNLINK_REPLAY_BYTES,
    RealityH2ReliableDownlinkServer, RealityH2ReliableDownlinkServerError,
    ReliableDownlinkH1Attach, ReliableDownlinkH1Staging, ReliableDownlinkH2Outcome,
    ReliableDownlinkH2Policy, ReliableDownlinkRequest, ReliableDownlinkServerTermination,
    ReliableDownlinkWriteBudget, Response, SERVER_COMMAND_CAPACITY, SINK_FRAME_CAPACITY,
    StatusCode, TokioInstant, WRITE_TICKET_TIMEOUT, mpsc, oneshot, timeout, timeout_at, watch,
};
#[cfg(any(test, feature = "test-support"))]
use super::{DownlinkAttachFencing, H1ServerStreamEvent};
use super::actor_core::{
    ReliableDownlinkPhysicalSink, ServerActorState, ServerCommand, map_actor_error,
    run_server_actor,
};
use super::actor_sinks::wait_cancelled;
use super::types::{ReliableDownlinkWritePermits, protocol_header};

impl RealityH2ReliableDownlinkServer {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    #[must_use]
    pub fn fault_counter84(&self) -> Arc<AtomicU8> {
        Arc::clone(&self.close_failures)
    }
    /// Spawns one Xray-compatible reliable-downlink session actor.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn(
        cancellation: CancellationToken,
    ) -> Result<Self, RealityH2ReliableDownlinkServerError> {
        Self::spawn_with_policy(cancellation, ReliableDownlinkH2Policy::default())
    }

    /// Spawns an actor with the outer XHTTP response-header policy.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn_with_policy(
        cancellation: CancellationToken,
        policy: ReliableDownlinkH2Policy,
    ) -> Result<Self, RealityH2ReliableDownlinkServerError> {
        let runtime = Handle::try_current()
            .map_err(|_| RealityH2ReliableDownlinkServerError::NoTokioRuntime)?;
        Ok(Self::spawn_on_runtime(
            &runtime,
            cancellation,
            policy,
            ReliableDownlinkWriteBudget::gateway(),
        ))
    }

    /// Spawns an actor on an explicitly owned runtime.
    ///
    /// This crate-private entry point prevents a logical session from
    /// accidentally inheriting a short-lived physical-parent runtime.
    #[must_use]
    pub fn spawn_on_runtime(
        runtime: &Handle,
        cancellation: CancellationToken,
        policy: ReliableDownlinkH2Policy,
        gateway_write_budget: ReliableDownlinkWriteBudget,
    ) -> Self {
        let (commands, receiver) = mpsc::channel(SERVER_COMMAND_CAPACITY);
        // A sink can report only its terminal generation. Keeping the newest
        // generation in a watch slot bounds failure notification memory and
        // leaves the sink's close path nonblocking even while the actor is busy.
        let (events, event_receiver) = watch::channel(None);
        let (termination_sender, termination) = watch::channel(None);
        let shutdown = CancellationToken::new();
        let close_failures = Arc::new(AtomicU8::new(0));
        let downlink = DownlinkServer::v9d();
        #[cfg(any(test, feature = "test-support"))]
        let downlink = downlink.with_recovery_timeout_for_test(policy.recovery_timeout);
        runtime.spawn(run_server_actor(
            receiver,
            event_receiver,
            events,
            cancellation.clone(),
            shutdown.clone(),
            termination_sender,
            ServerActorState {
                downlink,
                close_failures: Arc::clone(&close_failures),
            },
        ));
        Self {
            commands,
            cancellation,
            shutdown,
            policy,
            termination,
            close_failures,
            session_write_budget: ReliableDownlinkWriteBudget::session(),
            gateway_write_budget,
        }
    }

    /// Returns the terminal actor state without waiting.
    #[must_use]
    pub fn termination(&self) -> Option<ReliableDownlinkServerTermination> {
        *self.termination.borrow()
    }

    /// Waits until the logical session actor has permanently stopped.
    pub async fn wait_terminated(&self) -> ReliableDownlinkServerTermination {
        let mut termination = self.termination.clone();
        loop {
            if let Some(reason) = *termination.borrow_and_update() {
                return reason;
            }
            if termination.changed().await.is_err() {
                return ReliableDownlinkServerTermination::ActorUnavailable;
            }
        }
    }

    #[must_use]
    pub fn subscribe_termination(
        &self,
    ) -> watch::Receiver<Option<ReliableDownlinkServerTermination>> {
        self.termination.clone()
    }

    /// Retains application bytes and forwards them to the current H2 sink.
    ///
    /// A physical sink failure after replay admission does not fail this call:
    /// the bytes remain retained for a reconnect. Replay exhaustion and closed
    /// logical state are returned explicitly.
    ///
    /// # Errors
    ///
    /// Returns cancellation, actor-lifecycle, or reliable state errors.
    pub async fn write(&self, bytes: Bytes) -> Result<(), RealityH2ReliableDownlinkServerError> {
        if bytes.len() > RELIABLE_DOWNLINK_REPLAY_BYTES {
            return Err(RealityH2ReliableDownlinkServerError::State(
                DownlinkServerError::ReplayWindowFull,
            ));
        }
        let byte_permits = u32::try_from(bytes.len())
            .map_err(|_| RealityH2ReliableDownlinkServerError::InvariantViolation)?;
        let deadline = TokioInstant::now() + WRITE_TICKET_TIMEOUT;
        let permits = tokio::select! {
            biased;
            () = wait_cancelled(self.cancellation.clone()) => {
                return Err(RealityH2ReliableDownlinkServerError::Cancelled);
            }
            () = wait_cancelled(self.shutdown.clone()) => {
                return Err(RealityH2ReliableDownlinkServerError::ActorUnavailable);
            }
            result = timeout_at(deadline, self.acquire_write_permits(byte_permits)) => {
                result
                    .map_err(|_| RealityH2ReliableDownlinkServerError::WriteTimeout)??
            }
        };
        let (reply, response) = oneshot::channel();
        let operation = async {
            self.send_command(ServerCommand::Write {
                bytes,
                permits,
                reply,
            })
            .await?;
            self.await_reply(response).await?.map_err(Into::into)
        };
        if let Ok(result) = timeout_at(deadline, operation).await {
            result
        } else {
            self.shutdown.cancel();
            Err(RealityH2ReliableDownlinkServerError::WriteTimeout)
        }
    }

    pub(super) async fn acquire_write_permits(
        &self,
        bytes: u32,
    ) -> Result<ReliableDownlinkWritePermits, RealityH2ReliableDownlinkServerError> {
        let session_call = Arc::clone(&self.session_write_budget.calls)
            .acquire_owned()
            .await
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        let gateway_call = Arc::clone(&self.gateway_write_budget.calls)
            .acquire_owned()
            .await
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        let session_bytes = Arc::clone(&self.session_write_budget.bytes)
            .acquire_many_owned(bytes)
            .await
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        let gateway_bytes = Arc::clone(&self.gateway_write_budget.bytes)
            .acquire_many_owned(bytes)
            .await
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        Ok(ReliableDownlinkWritePermits {
            _session_call: session_call,
            _gateway_call: gateway_call,
            _session_bytes: session_bytes,
            _gateway_bytes: gateway_bytes,
        })
    }

    /// Applies an application-delivery ACK to this logical downlink session.
    ///
    /// The outer packet-up route uses this entry point for Xray-compatible
    /// piggyback ACKs without reclassifying the POST as a downlink control
    /// request. ACK-only GET requests use the same actor command internally.
    ///
    /// # Errors
    ///
    /// Returns cancellation, actor-lifecycle, or reliable state errors.
    pub async fn acknowledge(
        &self,
        offset: u64,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        self.acknowledge_applied(offset).await.map(|_| ())
    }

    /// Applies an ACK and returns the actor's true monotonic applied floor.
    ///
    /// # Errors
    ///
    /// Returns cancellation, actor-lifecycle, or reliable state errors.
    pub async fn acknowledge_applied(
        &self,
        offset: u64,
    ) -> Result<u64, RealityH2ReliableDownlinkServerError> {
        self.acknowledge_state(offset).await?.map_err(Into::into)
    }

    /// Handles a request already classified by
    /// [`classify_reliable_downlink_request`].
    ///
    /// Legacy requests are rejected locally without sending any response, so
    /// the outer router cannot accidentally consume the official raw path.
    ///
    /// # Errors
    ///
    /// Returns local actor, response-construction, H2, or framing failures.
    pub async fn serve_h2(
        &self,
        request: ReliableDownlinkRequest,
        respond: h2::server::SendResponse<Bytes>,
    ) -> Result<ReliableDownlinkH2Outcome, RealityH2ReliableDownlinkServerError> {
        self.serve_h2_with_response_headers(request, respond, &HeaderMap::new())
            .await
    }

    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    pub async fn serve_h2_with_response_headers(
        &self,
        request: ReliableDownlinkRequest,
        mut respond: h2::server::SendResponse<Bytes>,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH2Outcome, RealityH2ReliableDownlinkServerError> {
        match request {
            ReliableDownlinkRequest::Legacy => {
                Err(RealityH2ReliableDownlinkServerError::NotReliableRequest)
            }
            ReliableDownlinkRequest::InitialAttach { .. }
            | ReliableDownlinkRequest::ResumeAttach { .. } => {
                self.serve_attach(request, respond, response_headers).await
            }
            ReliableDownlinkRequest::AckOnly { offset } => {
                let (status, applied) = match self.ack_status(offset).await {
                    Ok(result) => result,
                    Err(RealityH2ReliableDownlinkServerError::ActorUnavailable) => {
                        (StatusCode::CONFLICT, None)
                    }
                    Err(error) => return Err(error),
                };
                send_ack_response_with_headers(&mut respond, status, applied, response_headers)?;
                Ok(if status == StatusCode::OK {
                    ReliableDownlinkH2Outcome::Control(status)
                } else {
                    ReliableDownlinkH2Outcome::Rejected(status)
                })
            }
            ReliableDownlinkRequest::Close => {
                self.close().await?;
                send_empty_response_with_headers(
                    &mut respond,
                    StatusCode::OK,
                    true,
                    response_headers,
                )
                .map_err(RealityH2ReliableDownlinkServerError::for_control_response)?;
                Ok(ReliableDownlinkH2Outcome::Control(StatusCode::OK))
            }
        }
    }

    /// Prepares one H1 chunked-body attach without waiting for staging to
    /// finish. Staging readiness is carried in-band through the returned body
    /// so the H1 writer can drain the bounded queue without deadlocking the
    /// single-owner actor.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    pub async fn open_h1_attach(
        &self,
        request: ReliableDownlinkRequest,
        staging: ReliableDownlinkH1Staging,
    ) -> Result<ReliableDownlinkH1Attach, RealityH2ReliableDownlinkServerError> {
        let (resume_offset, confirm_resume) = match request {
            ReliableDownlinkRequest::InitialAttach { .. } => (0, false),
            ReliableDownlinkRequest::ResumeAttach { resume_offset, .. } => (resume_offset, true),
            ReliableDownlinkRequest::Legacy
            | ReliableDownlinkRequest::AckOnly { .. }
            | ReliableDownlinkRequest::Close => {
                return Err(RealityH2ReliableDownlinkServerError::NotReliableRequest);
            }
        };
        let (reply, response) = oneshot::channel();
        self.send_command(ServerCommand::PrepareAttach {
            resume_offset,
            fencing: request.attach_fencing(),
            reply,
        })
        .await?;
        let prepared = self
            .await_reply(response)
            .await?
            .map_err(RealityH2ReliableDownlinkServerError::State)?;
        let (events, body) = H1ServerResponseStream::channel(SINK_FRAME_CAPACITY);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
        let body = {
            let mut body = body;
            body.set_sink_generation_for_test(prepared.sink_generation);
            body
        };
        let sink = match staging {
            #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h3"))]
            ReliableDownlinkH1Staging::Queued => ReliableDownlinkPhysicalSink::H1(events),
            ReliableDownlinkH1Staging::WriterComplete => {
                ReliableDownlinkPhysicalSink::H1Confirmed(events)
            }
        };
        prepared
            .sink
            .send(sink)
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        drop(prepared.completion);
        Ok(ReliableDownlinkH1Attach {
            body,
            applied_offset: confirm_resume.then_some(prepared.acknowledged_offset),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn attach_h1_sink_for_test(&self) -> mpsc::Receiver<H1ServerStreamEvent> {
        let (reply, response) = oneshot::channel();
        self.send_command(ServerCommand::PrepareAttach {
            resume_offset: 0,
            fencing: DownlinkAttachFencing::Legacy,
            reply,
        })
        .await
        .unwrap();
        let prepared = response.await.unwrap().unwrap();
        let (sink, mut receiver) = mpsc::channel(1);
        assert!(
            prepared
                .sink
                .send(ReliableDownlinkPhysicalSink::H1(sink))
                .is_ok()
        );
        loop {
            if matches!(receiver.recv().await.unwrap(), H1ServerStreamEvent::Ready) {
                break;
            }
        }
        prepared.completion.await.unwrap().unwrap();
        receiver
    }

    /// The H3 response pump uses this same physical event channel. Complete a
    /// real prepare, then fail the candidate's first write deterministically.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h3"))]
    pub async fn fail_h1_candidate_for_test(
        &self,
        resume_offset: u64,
        attempt: u64,
    ) -> Result<(u64, RealityH2ReliableDownlinkServerError), RealityH2ReliableDownlinkServerError>
    {
        let (reply, response) = oneshot::channel();
        self.send_command(ServerCommand::PrepareAttach {
            resume_offset,
            fencing: DownlinkAttachFencing::Attempt(attempt),
            reply,
        })
        .await?;
        let prepared = self
            .await_reply(response)
            .await?
            .map_err(RealityH2ReliableDownlinkServerError::State)?;
        let acknowledged = prepared.acknowledged_offset;
        let (sink, receiver) = mpsc::channel(1);
        drop(receiver);
        prepared
            .sink
            .send(ReliableDownlinkPhysicalSink::H1(sink))
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        match prepared.completion.await {
            Ok(Err(error)) => Ok((acknowledged, map_actor_error(error))),
            Ok(Ok(())) => Err(RealityH2ReliableDownlinkServerError::InvariantViolation),
            Err(_) => Err(RealityH2ReliableDownlinkServerError::ActorUnavailable),
        }
    }

    /// Closes the logical stream and makes one bounded best-effort Close-frame
    /// flush to the current sink.
    /// Already closed or naturally recovery-expired actors need no further
    /// wire work, so repeated local cleanup succeeds for those known states.
    ///
    /// # Errors
    ///
    /// Returns cancellation or actor-lifecycle failures.
    pub async fn close(&self) -> Result<(), RealityH2ReliableDownlinkServerError> {
        self.close_with_timeout(CLOSE_OPERATION_TIMEOUT).await
    }

    /// Closes and joins the actor while preserving evidence of a forced or
    /// timed-out drain. The compatible `close` API remains best effort, but a
    /// competing call to that API cannot hide a timeout from this strict path.
    /// A peer-reset sink is already disconnected and needs no Close delivery.
    ///
    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    #[cfg(any(feature = "experimental-h3", any(test, feature = "test-support")))]
    pub async fn close_gracefully(
        &self,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        let result = self.close().await;
        let termination = timeout(CLOSE_ABORT_TIMEOUT, self.wait_terminated()).await;
        let failures = self.close_failures.load(Ordering::Acquire);
        if failures & CLOSE_FAILED_TIMEOUT != 0 {
            return Err(RealityH2ReliableDownlinkServerError::CloseTimeout);
        }
        if failures & CLOSE_FAILED_ABORT != 0 {
            return Err(RealityH2ReliableDownlinkServerError::Cancelled);
        }
        match (result, termination) {
            (
                Ok(()) | Err(RealityH2ReliableDownlinkServerError::ActorUnavailable),
                Ok(
                    ReliableDownlinkServerTermination::Closed
                    | ReliableDownlinkServerTermination::RecoveryExpired,
                ),
            ) => Ok(()),
            (Err(error), _) => Err(error),
            (_, Ok(ReliableDownlinkServerTermination::Cancelled)) => {
                Err(RealityH2ReliableDownlinkServerError::Cancelled)
            }
            _ => Err(RealityH2ReliableDownlinkServerError::ActorUnavailable),
        }
    }

    /// Synchronously starts an unordered local shutdown.
    ///
    /// This is the cancellation fallback for owners being dropped while an
    /// async close can no longer be awaited. Ordinary lifecycle paths should
    /// continue to use [`Self::close`] so the actor can emit its bounded
    /// best-effort Close frame.
    pub fn abort(&self) {
        if self.termination().is_none() {
            self.close_failures
                .fetch_or(CLOSE_FAILED_ABORT, Ordering::AcqRel);
        }
        self.shutdown.cancel();
    }

    pub(super) async fn close_with_timeout(
        &self,
        operation_timeout: Duration,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        if self.cancellation.is_cancelled() {
            return Err(RealityH2ReliableDownlinkServerError::Cancelled);
        }
        match self.termination() {
            Some(
                ReliableDownlinkServerTermination::Closed
                | ReliableDownlinkServerTermination::RecoveryExpired,
            ) => return Ok(()),
            Some(_) => return Err(RealityH2ReliableDownlinkServerError::ActorUnavailable),
            None => {}
        }

        let (reply, response) = oneshot::channel();
        let orderly = timeout(operation_timeout, async {
            self.send_command(ServerCommand::Close { reply }).await?;
            self.await_reply(response).await?.map_err(map_actor_error)
        })
        .await;
        match orderly {
            Ok(Ok(())) => {
                self.shutdown.cancel();
                Ok(())
            }
            Ok(Err(RealityH2ReliableDownlinkServerError::ActorUnavailable))
                if !self.shutdown.is_cancelled() =>
            {
                self.reconcile_unavailable_close().await
            }
            Ok(Err(error)) if !self.shutdown.is_cancelled() => Err(error),
            Ok(Err(_)) => self.finish_forced_close().await,
            Err(_) => {
                self.close_failures
                    .fetch_or(CLOSE_FAILED_TIMEOUT, Ordering::AcqRel);
                self.finish_forced_close().await
            }
        }
    }

    pub(super) async fn finish_forced_close(&self) -> Result<(), RealityH2ReliableDownlinkServerError> {
        self.shutdown.cancel();
        self.reconcile_unavailable_close().await
    }

    pub(super) async fn reconcile_unavailable_close(
        &self,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        match timeout(CLOSE_ABORT_TIMEOUT, self.wait_terminated()).await {
            Ok(
                ReliableDownlinkServerTermination::Closed
                | ReliableDownlinkServerTermination::RecoveryExpired,
            ) => Ok(()),
            Ok(ReliableDownlinkServerTermination::Cancelled) => {
                Err(RealityH2ReliableDownlinkServerError::Cancelled)
            }
            Ok(_) | Err(_) => Err(RealityH2ReliableDownlinkServerError::ActorUnavailable),
        }
    }

    pub(super) fn make_h2_physical_sink(
        stream: h2::SendStream<Bytes>,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] owner: &Self,
    ) -> ReliableDownlinkPhysicalSink {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        {
            {
                let request = crate::core_h2_remote54::current();
                let owner = request
                    .as_ref()
                    .filter(|r| {
                        r.selected
                            && r.script.plan.fault
                                == crate::core_h2_remote54::Fault::ProtocolReset
                    })
                    .map(|_| owner.clone());
                if request.is_none() && owner.is_none() {
                    ReliableDownlinkPhysicalSink::H2(stream)
                } else {
                    ReliableDownlinkPhysicalSink::H2Observed(stream, request, owner)
                }
            }
        }
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        {
            ReliableDownlinkPhysicalSink::H2(stream)
        }
    }

    pub(super) async fn serve_attach(
        &self,
        request: ReliableDownlinkRequest,
        mut respond: h2::server::SendResponse<Bytes>,
        response_headers: &HeaderMap,
    ) -> Result<ReliableDownlinkH2Outcome, RealityH2ReliableDownlinkServerError> {
        let (resume_offset, confirm_resume) = match request {
            ReliableDownlinkRequest::InitialAttach { .. } => (0, false),
            ReliableDownlinkRequest::ResumeAttach { resume_offset, .. } => (resume_offset, true),
            _ => return Err(RealityH2ReliableDownlinkServerError::NotReliableRequest),
        };
        let (reply, response) = oneshot::channel();
        match self
            .send_command(ServerCommand::PrepareAttach {
                resume_offset,
                fencing: request.attach_fencing(),
                reply,
            })
            .await
        {
            Ok(()) => {}
            Err(RealityH2ReliableDownlinkServerError::ActorUnavailable) => {
                send_empty_response_with_headers(
                    &mut respond,
                    StatusCode::CONFLICT,
                    true,
                    response_headers,
                )?;
                return Ok(ReliableDownlinkH2Outcome::Rejected(StatusCode::CONFLICT));
            }
            Err(error) => return Err(error),
        }
        let prepared = match self.await_reply(response).await {
            Err(RealityH2ReliableDownlinkServerError::ActorUnavailable) => {
                send_empty_response_with_headers(
                    &mut respond,
                    StatusCode::CONFLICT,
                    true,
                    response_headers,
                )?;
                return Ok(ReliableDownlinkH2Outcome::Rejected(StatusCode::CONFLICT));
            }
            Err(error) => return Err(error),
            Ok(result) => match result {
                Ok(prepared) => prepared,
                Err(error) => {
                    let status = attach_rejection_status(&error);
                    let mut response = Response::builder()
                        .status(status)
                        .body(())
                        .map_err(RealityH2ReliableDownlinkServerError::ResponseBuild)?;
                    *response.headers_mut() =
                        attach_rejection_headers(self.policy, response_headers, &error)?;
                    respond
                        .send_response(response, true)
                        .map_err(RealityH2ReliableDownlinkServerError::H2)?;
                    return Ok(ReliableDownlinkH2Outcome::Rejected(status));
                }
            },
        };

        let applied = confirm_resume.then_some(prepared.acknowledged_offset);
        let response = streaming_response_with_applied(
            self.policy,
            response_headers,
            applied,
            request.fencing_echo(),
        )?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        crate::core_h2_remote54::before_headers(&mut respond).await;
        let stream = respond.send_response(response, false);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        crate::core_h2_remote54::header_send_result(&stream);
        let stream = stream.map_err(RealityH2ReliableDownlinkServerError::H2)?;
        prepared
            .sink
            .send(Self::make_h2_physical_sink(
                stream,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                self,
            ))
            .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable)?;
        self.await_reply(prepared.completion)
            .await?
            .map_err(map_actor_error)?;
        Ok(ReliableDownlinkH2Outcome::Streaming)
    }

    /// # Errors
    ///
    /// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
    pub async fn ack_status(
        &self,
        offset: u64,
    ) -> Result<(StatusCode, Option<u64>), RealityH2ReliableDownlinkServerError> {
        Ok(match self.acknowledge_state(offset).await? {
            Ok(applied) => (StatusCode::OK, Some(applied)),
            Err(error) => (ack_rejection_status(&error), None),
        })
    }

    pub(super) async fn acknowledge_state(
        &self,
        offset: u64,
    ) -> Result<Result<u64, DownlinkServerError>, RealityH2ReliableDownlinkServerError> {
        let (reply, response) = oneshot::channel();
        self.send_command(ServerCommand::Acknowledge { offset, reply })
            .await?;
        self.await_reply(response).await
    }

    pub(super) async fn send_command(
        &self,
        command: ServerCommand,
    ) -> Result<(), RealityH2ReliableDownlinkServerError> {
        if self.cancellation.is_cancelled() {
            return Err(RealityH2ReliableDownlinkServerError::Cancelled);
        }
        if self.shutdown.is_cancelled() {
            return Err(RealityH2ReliableDownlinkServerError::ActorUnavailable);
        }
        tokio::select! {
            biased;
            () = wait_cancelled(self.cancellation.clone()) => {
                Err(RealityH2ReliableDownlinkServerError::Cancelled)
            }
            () = wait_cancelled(self.shutdown.clone()) => {
                Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
            }
            result = self.commands.send(command) => result
                .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable),
        }
    }

    pub(super) async fn await_reply<T>(
        &self,
        reply: oneshot::Receiver<T>,
    ) -> Result<T, RealityH2ReliableDownlinkServerError> {
        tokio::select! {
            biased;
            () = wait_cancelled(self.cancellation.clone()) => {
                Err(RealityH2ReliableDownlinkServerError::Cancelled)
            }
            () = wait_cancelled(self.shutdown.clone()) => {
                Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
            }
            result = reply => result
                .map_err(|_| RealityH2ReliableDownlinkServerError::ActorUnavailable),
        }
    }
}

#[cfg(test)]
pub(super) fn streaming_response(
    policy: ReliableDownlinkH2Policy,
) -> Result<Response<()>, RealityH2ReliableDownlinkServerError> {
    streaming_response_with_headers(policy, &HeaderMap::new())
}

#[cfg(test)]
pub(super) fn streaming_response_with_headers(
    policy: ReliableDownlinkH2Policy,
    response_headers: &HeaderMap,
) -> Result<Response<()>, RealityH2ReliableDownlinkServerError> {
    streaming_response_with_applied(policy, response_headers, None, FencingEcho::None)
}

pub(super) fn streaming_response_with_applied(
    policy: ReliableDownlinkH2Policy,
    response_headers: &HeaderMap,
    applied: Option<u64>,
    fencing: FencingEcho,
) -> Result<Response<()>, RealityH2ReliableDownlinkServerError> {
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(RealityH2ReliableDownlinkServerError::ResponseBuild)?;
    *response.headers_mut() =
        streaming_response_headers_with_applied(policy, response_headers, applied, fencing)?;
    Ok(response)
}

/// # Errors
///
/// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
pub fn streaming_response_headers_with_applied(
    policy: ReliableDownlinkH2Policy,
    response_headers: &HeaderMap,
    applied: Option<u64>,
    fencing: FencingEcho,
) -> Result<HeaderMap, RealityH2ReliableDownlinkServerError> {
    let mut headers = response_headers.clone();
    write_ack_evidence(&mut headers, applied)?;
    write_fencing_evidence(&mut headers, fencing)?;
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    if policy.include_sse_content_type() {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    }
    Ok(headers)
}

/// # Errors
///
/// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
pub fn send_empty_response_with_headers(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    no_store: bool,
    response_headers: &HeaderMap,
) -> Result<(), RealityH2ReliableDownlinkServerError> {
    let mut response = Response::builder()
        .status(status)
        .body(())
        .map_err(RealityH2ReliableDownlinkServerError::ResponseBuild)?;
    response.headers_mut().clone_from(response_headers);
    clear_ack_evidence(response.headers_mut());
    clear_fencing_evidence(response.headers_mut());
    if no_store {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    respond
        .send_response(response, true)
        .map_err(RealityH2ReliableDownlinkServerError::H2)?;
    Ok(())
}

pub(super) fn send_ack_response_with_headers(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    applied: Option<u64>,
    response_headers: &HeaderMap,
) -> Result<(), RealityH2ReliableDownlinkServerError> {
    let mut response = Response::builder()
        .status(status)
        .body(())
        .map_err(RealityH2ReliableDownlinkServerError::ResponseBuild)?;
    response.headers_mut().clone_from(response_headers);
    if status == StatusCode::OK {
        write_ack_evidence(response.headers_mut(), applied)?;
    } else {
        clear_ack_evidence(response.headers_mut());
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    respond
        .send_response(response, true)
        .map_err(RealityH2ReliableDownlinkServerError::ControlResponse)?;
    Ok(())
}

pub fn clear_ack_evidence(headers: &mut HeaderMap) {
    headers.remove(protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME));
    headers.remove(protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME));
}

/// Fencing/attempt evidence echoed on a successful streaming attach response,
/// mirroring the Go hub: an initial attach that carried a fencing offer is
/// answered with the fencing header alone, while a fenced resume is answered
/// with the fencing header and the identical decimal attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FencingEcho {
    None,
    Offer,
    Attempt(u64),
}

impl FencingEcho {
    #[must_use]
    pub const fn from_offer(offer: bool) -> Self {
        if offer { Self::Offer } else { Self::None }
    }

    #[must_use]
    pub const fn from_attempt(attempt: Option<u64>) -> Self {
        match attempt {
            Some(attempt) => Self::Attempt(attempt),
            None => Self::None,
        }
    }
}

pub fn clear_fencing_evidence(headers: &mut HeaderMap) {
    headers.remove(protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME));
    headers.remove(protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME));
}

/// # Errors
///
/// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
pub fn write_fencing_evidence(
    headers: &mut HeaderMap,
    fencing: FencingEcho,
) -> Result<(), RealityH2ReliableDownlinkServerError> {
    clear_fencing_evidence(headers);
    match fencing {
        FencingEcho::None => {}
        FencingEcho::Offer => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
        }
        FencingEcho::Attempt(attempt) => {
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
            let attempt = HeaderValue::from_str(&attempt.to_string())
                .map_err(|_| RealityH2ReliableDownlinkServerError::InvariantViolation)?;
            headers.insert(
                protocol_header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
                attempt,
            );
        }
    }
    Ok(())
}

/// # Errors
///
/// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
pub fn write_ack_evidence(
    headers: &mut HeaderMap,
    applied: Option<u64>,
) -> Result<(), RealityH2ReliableDownlinkServerError> {
    clear_ack_evidence(headers);
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    if let Some(applied) = applied {
        let applied = HeaderValue::from_str(&applied.to_string())
            .map_err(|_| RealityH2ReliableDownlinkServerError::InvariantViolation)?;
        headers.insert(
            protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME),
            applied,
        );
    }
    Ok(())
}

#[must_use]
pub fn attach_rejection_status(error: &DownlinkServerError) -> StatusCode {
    match error {
        DownlinkServerError::ResumeOutOfRange { .. }
        | DownlinkServerError::Closed
        | DownlinkServerError::RecoveryExpired
        | DownlinkServerError::AttachInProgress
        | DownlinkServerError::FencingRequired
        | DownlinkServerError::FencingNotOffered
        | DownlinkServerError::StaleAttempt { .. }
        | DownlinkServerError::AckBeyondProduced { .. } => StatusCode::CONFLICT,
        DownlinkServerError::ZeroAttempt => StatusCode::BAD_REQUEST,
        DownlinkServerError::ZeroReplayLimit
        | DownlinkServerError::ReplayWindowFull
        | DownlinkServerError::StaleAttachOperation
        | DownlinkServerError::OffsetOverflow
        | DownlinkServerError::TimeOverflow
        | DownlinkServerError::IdentifierExhausted
        | DownlinkServerError::AllocationFailed
        | DownlinkServerError::InvariantViolation => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Only a stale-attempt rejection authenticates the request's precise attempt.
/// As in the Go hub, attach validation precedes Ack-Applied, so no rejected
/// attach can claim to have applied an ACK (including configured header values).
///
/// # Errors
///
/// Returns `RealityH2ReliableDownlinkServerError` if validation, state transition, or transport execution fails.
pub fn attach_rejection_headers(
    policy: ReliableDownlinkH2Policy,
    response_headers: &HeaderMap,
    error: &DownlinkServerError,
) -> Result<HeaderMap, RealityH2ReliableDownlinkServerError> {
    let fencing = match error {
        DownlinkServerError::StaleAttempt { attempted, .. } => FencingEcho::Attempt(*attempted),
        _ => FencingEcho::None,
    };
    streaming_response_headers_with_applied(policy, response_headers, None, fencing)
}

pub(super) fn ack_rejection_status(error: &DownlinkServerError) -> StatusCode {
    match error {
        DownlinkServerError::Closed | DownlinkServerError::RecoveryExpired => StatusCode::CONFLICT,
        DownlinkServerError::AckBeyondProduced { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

