// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Buf, Bytes, CACHE_CONTROL, CONTENT_TYPE, CancellationToken, Duration, Error, HeaderMap,
    HeaderValue, LEGACY_PADDING_CHUNK, LEGACY_TRANSFER_CHUNK_BYTES, LegacySessionControl,
    RealityH2ReliableDownlinkRegistryError, Response, SendResponse, StatusCode,
    X_ACCEL_BUFFERING, XhttpH2LegacyDispatchError, XhttpH2LegacySessionLease, fmt, io, mpsc,
    poll_fn, send_empty_response_with_headers, sleep,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{OwnedFaultProof, remote54};
#[cfg(any(test, feature = "test-support"))]
use super::{FirstObservation, PeerResetProof, RequestTrace};
use super::executor::{LegacyEntropy, LegacyRange, LegacyResponsePlan};
use super::session_io::{LegacyDownlinkCommand, LegacyUploadMessage, LegacyWriteFailure};

pub(super) struct LegacyRequestGuard {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) owned: std::sync::Mutex<Option<OwnedFaultProof>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) peer: std::sync::Mutex<Option<PeerResetProof>>,
    pub(super) lease: XhttpH2LegacySessionLease,
}

impl LegacyRequestGuard {
    pub(super) fn new(lease: XhttpH2LegacySessionLease) -> Self {
        Self {
            lease,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            owned: std::sync::Mutex::default(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            peer: std::sync::Mutex::default(),
        }
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn prepare_peer(&self, proof: Option<PeerResetProof>) {
        *self.peer.lock().unwrap() = proof;
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn prepare_owned(&self, proof: Option<OwnedFaultProof>) {
        *self.owned.lock().unwrap() = proof;
    }
}

impl Drop for LegacyRequestGuard {
    fn drop(&mut self) {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        {
            let cancellation_proof = self.owned.lock().unwrap().clone();
            let peer = self.peer.lock().unwrap().clone();
            let owner = self.lease.control().test_identity();
            crate::core_remote_remaining84::with_peer_close(owner, peer, || {
                remote54::with_local_cancel(owner, cancellation_proof, || self.lease.cancel());
            });
        }
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        self.lease.cancel();
    }
}

pub(super) fn reject_admission(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    error: &RealityH2ReliableDownlinkRegistryError,
) -> Result<(), XhttpH2LegacyError> {
    send_empty_response_with_headers(&mut respond, admission_status(error), true, response_headers)
        .map_err(XhttpH2LegacyError::Response)
}

pub(super) fn admission_status(error: &RealityH2ReliableDownlinkRegistryError) -> StatusCode {
    match error {
        RealityH2ReliableDownlinkRegistryError::InvalidSessionId => StatusCode::BAD_REQUEST,
        RealityH2ReliableDownlinkRegistryError::ClientAuthForbidden => StatusCode::FORBIDDEN,
        RealityH2ReliableDownlinkRegistryError::SessionCapacityExceeded
        | RealityH2ReliableDownlinkRegistryError::PacketUp(
            crate::xhttp_packet_up_server::PacketUpServerError::Inbox(
                weneed_transport_core::PacketInboxError::PacketBudgetExceeded
                | weneed_transport_core::PacketInboxError::ByteBudgetExceeded,
            ),
        ) => StatusCode::SERVICE_UNAVAILABLE,
        RealityH2ReliableDownlinkRegistryError::SessionNotFound
        | RealityH2ReliableDownlinkRegistryError::ApplicationNotReady
        | RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken
        | RealityH2ReliableDownlinkRegistryError::ApplicationConflict
        | RealityH2ReliableDownlinkRegistryError::ApplicationClosed
        | RealityH2ReliableDownlinkRegistryError::UploadSourceConflict
        | RealityH2ReliableDownlinkRegistryError::DuplicateStreamUp => StatusCode::CONFLICT,
        RealityH2ReliableDownlinkRegistryError::NoTokioRuntime
        | RealityH2ReliableDownlinkRegistryError::ApplicationPolicy(_)
        | RealityH2ReliableDownlinkRegistryError::PacketUp(_)
        | RealityH2ReliableDownlinkRegistryError::Server(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub(super) fn reject_dispatch(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    _error: XhttpH2LegacyDispatchError,
) -> Result<(), XhttpH2LegacyError> {
    send_empty_response_with_headers(
        &mut respond,
        StatusCode::SERVICE_UNAVAILABLE,
        true,
        response_headers,
    )
    .map_err(XhttpH2LegacyError::Response)
}

pub(super) fn legacy_response_headers(headers: &mut HeaderMap, include_sse_content_type: bool) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_ACCEL_BUFFERING, HeaderValue::from_static("no"));
    if include_sse_content_type {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    }
}

#[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
pub(super) fn start_legacy_response(
    mut respond: SendResponse<Bytes>,
    mut response_headers: HeaderMap,
    include_sse_content_type: bool,
) -> Result<h2::SendStream<Bytes>, XhttpH2LegacyError> {
    legacy_response_headers(&mut response_headers, include_sse_content_type);
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|error| XhttpH2LegacyError::ResponseBuild(error.to_string().into_boxed_str()))?;
    response.headers_mut().clone_from(&response_headers);
    respond
        .send_response(response, false)
        .map_err(XhttpH2LegacyError::H2)
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) async fn start_legacy_response(
    mut respond: SendResponse<Bytes>,
    mut response_headers: HeaderMap,
    include_sse_content_type: bool,
) -> Result<h2::SendStream<Bytes>, XhttpH2LegacyError> {
    legacy_response_headers(&mut response_headers, include_sse_content_type);
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|error| XhttpH2LegacyError::ResponseBuild(error.to_string().into_boxed_str()))?;
    response.headers_mut().clone_from(&response_headers);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    remote54::before_headers(&mut respond).await;
    let result = respond.send_response(response, false);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    remote54::header_send_result(&result);
    result.map_err(XhttpH2LegacyError::H2)
}

pub(super) fn upload_body_failure(
    error: &h2::Error,
    #[cfg(any(test, feature = "test-support"))] stream_id: u32,
    sender: &LegacyUploadSender,
    control: &LegacySessionControl,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<&Arc<RequestTrace>>,
) -> XhttpH2LegacyError {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let owned=remote54::owned_recv_error(error, stream_id);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let Some(trace)=test_trace{trace.local_failure_source("upload",owned.clone());}
    #[cfg(any(test, feature = "test-support"))]
    let test_proof = test_trace.and_then(|trace| trace.recv_error(error, stream_id));
    #[cfg(any(test, feature = "test-support"))]
    if let Some(trace) = test_trace { trace.failure_source("upload", test_proof.clone()); }
    let message = error.to_string().into_boxed_str();
    let _ = sender.try_send(LegacyUploadMessage::Error {
        kind: io::ErrorKind::ConnectionReset,
        message: message.clone(),
        #[cfg(any(test, feature = "test-support"))] proof: test_proof.clone(),
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        owned:owned.clone(),
    });
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    remote54::with_local_cancel(control.test_identity(),owned,||control.test_cancel_from(test_proof));
    #[cfg(all(any(test, feature = "test-support"), not(feature = "experimental-h2-async")))]
    control.test_cancel_from(test_proof);
    #[cfg(not(any(test, feature = "test-support")))]
    control.cancel();
    XhttpH2LegacyError::Upload(message)
}

pub(super) async fn finish_upload_body(
    sender: &LegacyUploadSender,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) {
    let sent = tokio::select! {
        biased;
        result = sender.send(LegacyUploadMessage::End) => result.is_ok(),
        () = control.cancelled() => false,
        () = wait_cancelled(
            process_cancellation.clone(),
            cancellation_poll_interval,
        ) => {
            control.cancel();
            false
        },
    };
    if !sent {
        control.cancel();
    }
}

pub(super) async fn pump_upload_body(
    mut body: h2::RecvStream,
    sender: LegacyUploadSender,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    cancellation_poll_interval: Duration,
    mut first_payload_lease: Option<XhttpH2LegacySessionLease>,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let mut window_credit_debt = 0;
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let Some(probe) = &control.window69 {
        probe.bind_server(body.flow_control());
    }
    loop {
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        let next_data = body.data();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let mut window_credit_failed = false;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let next_data = async {
            loop {
                tokio::select! { biased;
                    () = async {
                        if let Some(probe)=&control.window69 {probe.wait_release().await;}
                        else {std::future::pending::<()>().await;}
                    }, if window_credit_debt != 0 => {
                        // Actual original owner releases retained
                        // credits even when no further DATA can arrive.
                        let credit=std::mem::take(&mut window_credit_debt);
                        if let Err(error)=body.flow_control().release_capacity(credit) {
                            window_credit_failed=true;break Some(Err(error));
                        }
                    },
                    data = body.data() => break data,
                }
            }
        };

        tokio::select! {
            biased;
            () = control.cancelled() => {
                return Ok(());
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                return Ok(());
            }
            data = next_data => match data {
                Some(Ok(mut bytes)) => {
                    if !bytes.is_empty()
                        && let Some(lease) = first_payload_lease.take()
                    {
                        lease.mark_stream_up_payload();
                    }
                    while bytes.has_remaining() {
                        let length = bytes.remaining().min(LEGACY_TRANSFER_CHUNK_BYTES);
                        let chunk = bytes.split_to(length);
                        let sent = tokio::select! {
                            biased;
                            () = control.cancelled() => false,
                            () = wait_cancelled(
                                process_cancellation.clone(),
                                cancellation_poll_interval,
                            ) => {
                                control.cancel();
                                false
                            },
                            result = sender.send(LegacyUploadMessage::Data(chunk)) => {
                                result.is_ok()
                            },
                        };
                        if !sent {
                            control.cancel();
                            return Ok(());
                        }
                        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                        let length = control.window69.as_ref().map_or(length, |probe| probe.server_credit(length,&mut window_credit_debt));
                        if let Err(error) = body.flow_control().release_capacity(length) {
                            control.cancel();
                            return Err(XhttpH2LegacyError::H2(error));
                        }
                    }
                }
                Some(Err(error)) => {
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    if window_credit_failed { control.cancel();return Err(XhttpH2LegacyError::H2(error)); }
                    return Err(upload_body_failure(
                        &error,
                        #[cfg(any(test, feature = "test-support"))]
                        body.stream_id().as_u32(),
                        &sender,
                        &control,
                        #[cfg(any(test, feature = "test-support"))]
                        test_trace.as_ref(),
                    ));
                }
                None => {
                    finish_upload_body(&sender, &control, &process_cancellation, cancellation_poll_interval).await;
                    return Ok(());
                }
            }
        }
    }
}

pub(super) fn finish_legacy_response(response: &mut h2::SendStream<Bytes>, control: &LegacySessionControl) {
    if control.error_termination() {
        response.send_reset(h2::Reason::CANCEL);
    } else {
        let _ = response.send_data(Bytes::new(), true);
    }
}

pub(super) fn finish_cancelled_downlink(response: &mut h2::SendStream<Bytes>, #[cfg(any(test, feature = "test-support"))] receiver: &LegacyDownlinkReceiver, control: &LegacySessionControl) {
    #[cfg(any(test, feature = "test-support"))]
    {
        let proof = control.test_first_cancel.at_cancelled_branch();
        #[cfg(feature = "experimental-h2-async")]
        if proof.is_none() {
            receiver.record_owned_close(control.owned_cancelled());
        }
        receiver.record_close(proof);
    }
    if control.error_termination() {
        response.send_reset(h2::Reason::CANCEL);
    } else {
        let _ = response.send_data(Bytes::new(), true);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn record_downlink_reset(
    value: &Result<h2::Reason, h2::Error>,
    response: &h2::SendStream<Bytes>,
    receiver: &LegacyDownlinkReceiver,
    control: &LegacySessionControl,
    test_trace: Option<&Arc<RequestTrace>>,
) {
    let proof = test_trace.and_then(|trace| {
        trace.poll_reset("downlink.poll_reset", value, response.stream_id().as_u32())
    });
    if let Some(trace) = test_trace {
        trace.failure_source("downlink", proof.clone());
    }
    #[cfg(not(feature = "experimental-h2-async"))]
    receiver.record_close(proof.clone());
    #[cfg(feature = "experimental-h2-async")]
    if proof.is_some() {
        receiver.record_close(proof.clone());
    }
    #[cfg(feature = "experimental-h2-async")]
    {
        let owned = remote54::owned_poll_reset(value, response.stream_id().as_u32());
        if proof.is_none() {
            receiver.record_owned_close(owned.clone());
        }
        if let Some(trace) = test_trace {
            trace.local_failure_source("downlink", owned.clone());
        }

        remote54::with_local_cancel(control.test_identity(), owned, || {
            control.test_cancel_from(proof);
        });
    }
    #[cfg(not(feature = "experimental-h2-async"))]
    control.test_cancel_from(proof);
}

pub(super) enum LegacyDownlinkTurn {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    Inject,
    Cancelled,
    #[cfg(any(test, feature = "test-support"))]
    Reset(Result<h2::Reason, h2::Error>),
    #[cfg(not(any(test, feature = "test-support")))]
    Reset,
    Command(Option<LegacyDownlinkCommand>),
}

pub(super) async fn pump_downlink_response(
    mut response: h2::SendStream<Bytes>,
    mut receiver: LegacyDownlinkReceiver,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    cancellation_poll_interval: Duration,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let remote = remote54::current();
    loop {
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        let turn = tokio::select! {
            biased;
            () = control.cancelled() => {
                LegacyDownlinkTurn::Cancelled
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                LegacyDownlinkTurn::Cancelled
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] { LegacyDownlinkTurn::Reset(value) }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; LegacyDownlinkTurn::Reset }
            },
            command = receiver.recv() => LegacyDownlinkTurn::Command(command),
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let turn = tokio::select! {
            biased;
            () = control.cancelled() => {
                LegacyDownlinkTurn::Cancelled
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                LegacyDownlinkTurn::Cancelled
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] { LegacyDownlinkTurn::Reset(value) }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; LegacyDownlinkTurn::Reset }
            },
            command = receiver.recv() => LegacyDownlinkTurn::Command(command),
            () = remote54::wait_stream_fault(remote.as_ref()) => LegacyDownlinkTurn::Inject,
        };
        match turn {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            LegacyDownlinkTurn::Inject => {
                remote54::reset_stream(remote.as_ref().expect("selected fault"), &mut response);
            }
            LegacyDownlinkTurn::Cancelled => {
                finish_cancelled_downlink(
                    &mut response,
                    #[cfg(any(test, feature = "test-support"))]
                    &receiver,
                    &control,
                );
                return Ok(());
            }
            LegacyDownlinkTurn::Command(None) => {
                #[cfg(any(test, feature = "test-support"))]
                receiver.record_close(None);
                finish_legacy_response(&mut response, &control);

                return Ok(());
            }
            #[cfg(any(test, feature = "test-support"))]
            LegacyDownlinkTurn::Reset(value) => {
                record_downlink_reset(&value, &response, &receiver, &control, test_trace.as_ref());
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            #[cfg(not(any(test, feature = "test-support")))]
            LegacyDownlinkTurn::Reset => {
                control.cancel();
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            LegacyDownlinkTurn::Command(Some(command)) => {
                let result = send_h2_bytes(
                    &mut response,
                    command.bytes,
                    &control,
                    &process_cancellation,
                    cancellation_poll_interval,
                )
                .await;
                let completion = match &result {
                    Ok(()) => Ok(()),
                    Err(XhttpH2LegacyError::DownlinkReset) => Err(LegacyWriteFailure::Reset),
                    Err(XhttpH2LegacyError::Cancelled) => Err(LegacyWriteFailure::Cancelled),
                    Err(_) => Err(LegacyWriteFailure::H2),
                };
                let _ = command.completed.send(completion);
                if let Err(error) = result {
                    control.cancel();
                    return Err(error);
                }
            }
        }
    }
}

pub(super) async fn hold_stream_up_without_padding(
    response: &mut h2::SendStream<Bytes>,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<&Arc<RequestTrace>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))] remote: Option<&remote54::Request>,
) -> Result<(), XhttpH2LegacyError> {
    #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
    tokio::select! {
        biased;
        () = control.cancelled() => {
            if control.error_termination() {
                response.send_reset(h2::Reason::CANCEL);
            } else {
                let _ = response.send_data(Bytes::new(), true);
            }
            Ok(())
        }
        () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
            control.cancel();
            if control.error_termination() {
                response.send_reset(h2::Reason::CANCEL);
            } else {
                let _ = response.send_data(Bytes::new(), true);
            }
            Ok(())
        }
        value = poll_fn(|context| response.poll_reset(context)) => {
            #[cfg(any(test, feature = "test-support"))] {
                let proof = test_trace.and_then(|trace| trace.poll_reset("post_hold_no_padding.poll_reset", &value, response.stream_id().as_u32()));
                if let Some(trace) = test_trace { trace.failure_source("post_hold", proof.clone()); }
                #[cfg(feature = "experimental-h2-async")]
            {let owned=remote54::owned_poll_reset(&value,response.stream_id().as_u32());
            if let Some(trace)=test_trace{trace.local_failure_source("post_hold",owned.clone());}

            remote54::with_local_cancel(control.test_identity(),owned,||control.test_cancel_from(proof));}
            #[cfg(not(feature = "experimental-h2-async"))]
            control.test_cancel_from(proof);
            }
            #[cfg(not(any(test, feature = "test-support")))] { let _ = value; control.cancel(); }
            Err(XhttpH2LegacyError::DownlinkReset)
        }
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    loop {
        tokio::select! {
            biased;
            () = control.cancelled() => {
                if control.error_termination() {
                    response.send_reset(h2::Reason::CANCEL);
                } else {
                    let _ = response.send_data(Bytes::new(), true);
                }
                return Ok(());
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                if control.error_termination() {
                    response.send_reset(h2::Reason::CANCEL);
                } else {
                    let _ = response.send_data(Bytes::new(), true);
                }
                return Ok(());
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] {
                    let proof = test_trace.and_then(|trace| trace.poll_reset("post_hold_no_padding.poll_reset", &value, response.stream_id().as_u32()));
                    if let Some(trace) = test_trace { trace.failure_source("post_hold", proof.clone()); }
                    #[cfg(feature = "experimental-h2-async")]
                {let owned=remote54::owned_poll_reset(&value,response.stream_id().as_u32());
                if let Some(trace)=test_trace{trace.local_failure_source("post_hold",owned.clone());}

                remote54::with_local_cancel(control.test_identity(),owned,||control.test_cancel_from(proof));}
                #[cfg(not(feature = "experimental-h2-async"))]
                control.test_cancel_from(proof);
                }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; control.cancel(); }
                return Err(XhttpH2LegacyError::DownlinkReset);
            }

            ()=remote54::wait_stream_fault(remote)=>{remote54::reset_stream(remote.expect("selected fault"),response);}
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn record_post_hold_reset(
    value: &Result<h2::Reason, h2::Error>,
    response: &h2::SendStream<Bytes>,
    control: &LegacySessionControl,
    test_trace: Option<&Arc<RequestTrace>>,
) {
    let proof = test_trace.and_then(|trace| {
        trace.poll_reset(
            "post_hold.poll_reset",
            value,
            response.stream_id().as_u32(),
        )
    });
    if let Some(trace) = test_trace {
        trace.failure_source("post_hold", proof.clone());
    }
    #[cfg(feature = "experimental-h2-async")]
    {
        let owned = remote54::owned_poll_reset(value, response.stream_id().as_u32());
        if let Some(trace) = test_trace {
            trace.local_failure_source("post_hold", owned.clone());
        }

        remote54::with_local_cancel(control.test_identity(), owned, || {
            control.test_cancel_from(proof);
        });
    }
    #[cfg(not(feature = "experimental-h2-async"))]
    control.test_cancel_from(proof);
}

pub(super) enum StreamUpHoldTurn {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    Inject,
    Cancelled,
    #[cfg(any(test, feature = "test-support"))]
    Reset(Result<h2::Reason, h2::Error>),
    #[cfg(not(any(test, feature = "test-support")))]
    Reset,
    NextPadding,
}


pub(super) async fn hold_stream_up_response(
    mut response: h2::SendStream<Bytes>,
    settings: (bool, LegacyResponsePlan, Duration),
    entropy: Arc<dyn LegacyEntropy>,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    let (padding_eligible, plan, cancellation_poll_interval) = settings;
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let remote = remote54::current();
    let padding_enabled = padding_eligible && plan.stream_up_server_secs.to > 0;
    if !padding_enabled {
        return hold_stream_up_without_padding(
            &mut response, &control, &process_cancellation, cancellation_poll_interval,
            #[cfg(any(test, feature = "test-support"))]
            test_trace.as_ref(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            remote.as_ref(),
        ).await;
    }
    loop {
        let length = usize::try_from(sample_range(plan.padding_bytes, entropy.as_ref())?)
            .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange)?;
        send_h2_padding(
            &mut response,
            length,
            &control,
            &process_cancellation,
            cancellation_poll_interval,
        )
        .await?;

        let delay = sample_duration(plan.stream_up_server_secs, entropy.as_ref())?;
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        let turn = tokio::select! {
            biased;
            () = control.cancelled() => {
                StreamUpHoldTurn::Cancelled
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                StreamUpHoldTurn::Cancelled
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] { StreamUpHoldTurn::Reset(value) }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; StreamUpHoldTurn::Reset }
            },
            () = sleep(delay) => StreamUpHoldTurn::NextPadding,
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let turn = loop {
            let selected = tokio::select! {
                biased;
                () = control.cancelled() => {
                    StreamUpHoldTurn::Cancelled
                }
                () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                    control.cancel();
                    StreamUpHoldTurn::Cancelled
                }
                value = poll_fn(|context| response.poll_reset(context)) => {
                    #[cfg(any(test, feature = "test-support"))] { StreamUpHoldTurn::Reset(value) }
                    #[cfg(not(any(test, feature = "test-support")))] { let _ = value; StreamUpHoldTurn::Reset }
                },
                () = sleep(delay) => StreamUpHoldTurn::NextPadding,
                () = remote54::wait_stream_fault(remote.as_ref()) => StreamUpHoldTurn::Inject,
            };
            if matches!(selected, StreamUpHoldTurn::Inject) {
                remote54::reset_stream(remote.as_ref().expect("selected fault"), &mut response);
                continue;
            }
            break selected;
        };
        match turn {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            StreamUpHoldTurn::Inject => unreachable!("fault consumed by original selection loop"),
            StreamUpHoldTurn::Cancelled => {
                finish_legacy_response(&mut response, &control);

                return Ok(());
            }
            #[cfg(any(test, feature = "test-support"))]
            StreamUpHoldTurn::Reset(value) => {
                record_post_hold_reset(&value, &response, &control, test_trace.as_ref());
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            #[cfg(not(any(test, feature = "test-support")))]
            StreamUpHoldTurn::Reset => {
                control.cancel();
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            StreamUpHoldTurn::NextPadding => {}
        }
    }
}

pub(super) async fn send_h2_padding(
    stream: &mut h2::SendStream<Bytes>,
    mut remaining: usize,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) -> Result<(), XhttpH2LegacyError> {
    while remaining > 0 {
        let length = remaining.min(LEGACY_TRANSFER_CHUNK_BYTES);
        let chunk = Bytes::from_static(&LEGACY_PADDING_CHUNK).slice(..length);
        send_h2_bytes(
            stream,
            chunk,
            control,
            process_cancellation,
            cancellation_poll_interval,
        )
        .await?;
        remaining -= length;
    }
    Ok(())
}

pub(super) async fn send_h2_bytes(
    stream: &mut h2::SendStream<Bytes>,
    mut bytes: Bytes,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) -> Result<(), XhttpH2LegacyError> {
    while bytes.has_remaining() {
        stream.reserve_capacity(bytes.remaining());
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let mut window_wait = control
            .window69
            .as_ref()
            .map(|probe| probe.wait("server_send", stream.stream_id().as_u32()));
        let capacity = tokio::select! {
            biased;
            () = control.cancelled() => {
                return Err(XhttpH2LegacyError::Cancelled);
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                return Err(XhttpH2LegacyError::Cancelled);
            }
            capacity = poll_fn(|context| {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                let window_capacity_before=stream.capacity();
                let result = stream.poll_capacity(context);
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                let window_capacity_after=stream.capacity();
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(wait) = &mut window_wait { wait.poll(&result,window_capacity_before,window_capacity_after); }
                result
            }) => capacity,
        };
        let capacity = capacity
            .ok_or(XhttpH2LegacyError::DownlinkReset)?
            .map_err(XhttpH2LegacyError::H2)?;
        if capacity == 0 {
            return Err(XhttpH2LegacyError::DownlinkReset);
        }
        let chunk = bytes.split_to(capacity.min(bytes.remaining()));
        stream
            .send_data(chunk, false)
            .map_err(XhttpH2LegacyError::H2)?;
    }
    Ok(())
}

pub(super) async fn wait_cancelled(cancellation: CancellationToken, poll_interval: Duration) {
    while !cancellation.is_cancelled() {
        sleep(poll_interval).await;
    }
}

pub(super) fn sample_duration(
    range: LegacyRange,
    entropy: &dyn LegacyEntropy,
) -> Result<Duration, XhttpH2LegacyError> {
    let seconds = sample_range(range, entropy)?.max(0);
    Ok(Duration::from_secs(
        u64::try_from(seconds).unwrap_or_default(),
    ))
}

pub(super) fn sample_range(
    range: LegacyRange,
    entropy: &dyn LegacyEntropy,
) -> Result<i32, XhttpH2LegacyError> {
    if range.from == range.to {
        return Ok(range.from);
    }
    let width = u32::try_from(i64::from(range.to) - i64::from(range.from))
        .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange)?;
    let threshold = width.wrapping_neg() % width;
    loop {
        let mut bytes = [0_u8; 4];
        entropy.fill(&mut bytes)?;
        let sample = u32::from_ne_bytes(bytes);
        if sample >= threshold {
            let offset = sample % width;
            return i32::try_from(i64::from(range.from) + i64::from(offset))
                .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange);
        }
    }
}

#[derive(Debug)]
pub enum XhttpH2LegacyError {
    Response(crate::RealityH2ReliableDownlinkServerError),
    ResponseBuild(Box<str>),
    H2(h2::Error),
    Upload(Box<str>),
    DownlinkReset,
    Cancelled,
    EntropyUnavailable,
    InvalidPaddingRange,
}

impl fmt::Display for XhttpH2LegacyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response(error) => write!(formatter, "sending Legacy XHTTP response: {error}"),
            Self::ResponseBuild(error) => {
                write!(formatter, "building Legacy XHTTP response: {error}")
            }
            Self::H2(error) => write!(formatter, "Legacy XHTTP H2 failure: {error}"),
            Self::Upload(error) => write!(formatter, "Legacy XHTTP upload failed: {error}"),
            Self::DownlinkReset => formatter.write_str("Legacy XHTTP downlink was reset"),
            Self::Cancelled => formatter.write_str("Legacy XHTTP request was cancelled"),
            Self::EntropyUnavailable => {
                formatter.write_str("Legacy XHTTP padding entropy is unavailable")
            }
            Self::InvalidPaddingRange => {
                formatter.write_str("Legacy XHTTP padding range is invalid")
            }
        }
    }
}

impl Error for XhttpH2LegacyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Response(error) => Some(error),
            Self::H2(error) => Some(error),
            Self::ResponseBuild(_)
            | Self::Upload(_)
            | Self::DownlinkReset
            | Self::Cancelled
            | Self::EntropyUnavailable
            | Self::InvalidPaddingRange => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub(super) struct TestChannelClose {
    // Observed includes an unknown source; later facts cannot rewrite it.
    pub(super) proof: std::sync::Mutex<FirstObservation<crate::h2_legacy_reset_test_proof::CancellationSource>>,
}
#[cfg(any(test, feature = "test-support"))]
impl TestChannelClose {
    pub(super) fn record(&self, proof: Option<PeerResetProof>) {
        self.record_source(proof.map(crate::h2_legacy_reset_test_proof::CancellationSource::Peer));
    }
    pub(super) fn record_source(&self, proof: Option<crate::h2_legacy_reset_test_proof::CancellationSource>) {
        let mut state = self.proof.lock().unwrap();
        if state.is_unobserved() {
            *state = FirstObservation::Observed(proof);
        }
    }
    pub(super) fn captured(&self) -> Option<PeerResetProof> {
        match self.proof.lock().unwrap().value().cloned() {
            Some(crate::h2_legacy_reset_test_proof::CancellationSource::Peer(proof)) => Some(proof),
            _ => None,
        }
    }
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn owned(&self) -> Option<OwnedFaultProof> {
        match self.proof.lock().unwrap().value().cloned() {
            Some(crate::h2_legacy_reset_test_proof::CancellationSource::Owned(proof)) => {
                Some(proof)
            }
            _ => None,
        }
    }
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn record_owned(&self, proof: Option<OwnedFaultProof>) {
        self.record_source(proof.map(crate::h2_legacy_reset_test_proof::CancellationSource::Owned));
    }
}
#[cfg(not(any(test, feature = "test-support")))]
pub(super) type LegacyDownlinkSender = mpsc::Sender<LegacyDownlinkCommand>;
#[cfg(not(any(test, feature = "test-support")))]
pub(super) type LegacyDownlinkReceiver = mpsc::Receiver<LegacyDownlinkCommand>;
#[cfg(any(test, feature = "test-support"))]
pub(super) struct LegacyDownlinkSender {
    pub(super) sender: mpsc::Sender<LegacyDownlinkCommand>,
    pub(super) close: Arc<TestChannelClose>,
}
#[cfg(any(test, feature = "test-support"))]
pub(super) struct LegacyDownlinkReceiver {
    pub(super) receiver: mpsc::Receiver<LegacyDownlinkCommand>,
    pub(super) close: Arc<TestChannelClose>,
}
#[cfg(any(test, feature = "test-support"))]
impl LegacyDownlinkSender {
    pub(super) fn blocking_send(
        &self,
        command: LegacyDownlinkCommand,
    ) -> Result<(), mpsc::error::SendError<LegacyDownlinkCommand>> {
        self.sender.blocking_send(command)
    }
    pub(super) fn captured_close(&self) -> Option<PeerResetProof> {
        self.close.captured()
    }
}
#[cfg(any(test, feature = "test-support"))]
impl LegacyDownlinkReceiver {
    pub(super) async fn recv(&mut self) -> Option<LegacyDownlinkCommand> {
        self.receiver.recv().await
    }
    pub(super) fn record_close(&self, proof: Option<PeerResetProof>) {
        self.close.record(proof);
    }
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn record_owned_close(&self, proof: Option<OwnedFaultProof>) {
        self.close.record_owned(proof);
    }
}

#[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
pub(super) type LegacyUploadSender = mpsc::Sender<LegacyUploadMessage>;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) struct LegacyUploadSender {
    pub(super) sender: mpsc::Sender<LegacyUploadMessage>,
    pub(super) close: Arc<remote54::UploadClose>,
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
impl LegacyUploadSender {
    pub(super) async fn send(
        &self,
        message: LegacyUploadMessage,
    ) -> Result<(), mpsc::error::SendError<LegacyUploadMessage>> {
        self.sender.send(message).await
    }
    pub(super) fn try_send(
        &self,
        message: LegacyUploadMessage,
    ) -> Result<(), mpsc::error::TrySendError<LegacyUploadMessage>> {
        self.sender.try_send(message)
    }
    pub(super) fn prepare_owned_close(&self, proof: Option<OwnedFaultProof>) {
        self.close.prepare(proof);
    }
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
impl Drop for LegacyUploadSender {
    fn drop(&mut self) {
        self.close.drop_sender();
    }
}
