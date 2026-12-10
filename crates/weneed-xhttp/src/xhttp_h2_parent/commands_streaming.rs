// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AmbiguousPacketFailure, Arc, AtomicBool, Buf, Bytes, CANCELLATION_POLL_INTERVAL,
    CancellationToken, Condvar, Context, Future, H2RequestCancellation, H2RequestJoinOutcome,
    H2RequestJoinReceipt, H2StreamUpPost, Instant, Mutex, Notify, Ordering,
    PacketCommittedOutcome, PacketPreflightFailure, Poll, PreparedRequest, Request,
    STREAM_UPLOAD_CHUNK_BYTES, Wake, Waker, io, mpsc, oneshot, response_complete60, std_mpsc,
    thread,
};
#[cfg(feature = "experimental-h2-async")]
use super::TokioInstant;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{response_observation55, window69};
use super::receipts_registry::{ParentCancellation, ParentReply};
use super::request_prep::{context_is_cancelled, preflight_for_context};
use super::streaming_execution::{
    AwaitFailure, await_request_context, await_until, check_streaming_open_context,
    streaming_open_failure,
};

#[derive(Clone)]
pub(super) struct ParentHandle {
    pub(super) commands: mpsc::Sender<ParentCommand>,
    pub(super) healthy: Arc<AtomicBool>,
    pub(super) cancellation: CancellationToken,
    pub(super) tls_guard:
        Arc<std::sync::OnceLock<crate::raw_tls_config::ClientTlsSessionGuard>>,
}

#[derive(Clone)]
pub(super) struct ParentRetirement {
    pub(super) healthy: Arc<AtomicBool>,
    pub(super) changed: Arc<Notify>,
    // Original owner progress also publishes health loss to native admission.
    pub(super) progress: Arc<Notify>,
    // Fires only at the parent driver's tail, after in-flight requests have
    // drained. The connection task drops its sender clone on this signal —
    // never on `changed` (retire), which can arrive mid-drain and would cut
    // admitted siblings with an early client GOAWAY.
    pub(super) close_changed: Arc<Notify>,
    pub(super) long_gets: Arc<LongGetAdmission>,
    pub(super) opening: Arc<Mutex<()>>,
}

impl ParentRetirement {
    pub(super) fn retire(&self) {
        crate::h2_diag_observe::note_retire();
        self.healthy.store(false, Ordering::Release);
        self.long_gets.close();
        self.changed.notify_one();
        self.progress.notify_waiters();
    }
}

#[derive(Default)]
pub(super) struct LongGetAdmission {
    pub(super) state: Mutex<LongGetAdmissionState>,
    pub(super) changed: Notify,
}

#[derive(Default)]
pub(super) struct LongGetAdmissionState {
    pub(super) active: usize,
    pub(super) peer_max: Option<usize>,
    pub(super) closed: bool,
}

impl LongGetAdmission {
    pub(super) fn observe_peer(&self, maximum: usize, response_received: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The library starts at usize::MAX, before receiving any SETTINGS.
        // A response also proves SETTINGS was processed when the peer omitted
        // MAX_CONCURRENT_STREAMS, leaving its default unlimited value intact.
        if (maximum != usize::MAX || response_received || state.peer_max.is_some())
            && state.peer_max != Some(maximum)
        {
            state.peer_max = Some(maximum);
            drop(state);
            self.changed.notify_waiters();
        }
    }

    pub(super) fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
        self.changed.notify_waiters();
    }

    #[cfg(test)]
    pub(super) async fn acquire(
        self: &Arc<Self>,
        deadline: Instant,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
    ) -> Result<LongGetPermit, H2StreamingOpenError> {
        self.acquire_with_context(deadline, &cancellation.clone().into(), request_cancellation)
            .await
    }

    pub(super) async fn acquire_with_context(
        self: &Arc<Self>,
        deadline: Instant,
        cancellation: &ParentCancellation,
        request_cancellation: Option<&H2RequestCancellation>,
    ) -> Result<LongGetPermit, H2StreamingOpenError> {
        let wait = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                check_streaming_open_context(deadline, cancellation, request_cancellation)
                    .map_err(|failure| streaming_open_failure(&failure).0)?;
                {
                    let mut state = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if state.closed {
                        return Err(H2StreamingOpenError::ConnectionLost);
                    }
                    // Unknown SETTINGS allows one bootstrap GET. Thereafter a
                    // known limit reserves one stream for short POST/HEAD work.
                    let limit = state.peer_max.map_or(1, |limit| limit.saturating_sub(1));
                    if state.active < limit {
                        state.active += 1;
                        return Ok(LongGetPermit(Arc::clone(self)));
                    }
                }
                changed.await;
            }
        };
        let result = match request_cancellation {
            Some(request_cancellation) => {
                await_request_context(deadline, cancellation, request_cancellation, wait).await
            }
            None => await_until(deadline, cancellation, wait).await,
        };
        match result {
            Ok(permit) => Ok(permit),
            Err(AwaitFailure::Cancelled) => Err(H2StreamingOpenError::Cancelled),
            Err(AwaitFailure::TimedOut) => Err(H2StreamingOpenError::TimedOut),
            Err(AwaitFailure::Inner(error)) => Err(error),
        }
    }
}

pub(super) struct LongGetPermit(pub(super) Arc<LongGetAdmission>);

impl Drop for LongGetPermit {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active -= 1;
        drop(state);
        self.0.changed.notify_waiters();
    }
}

impl ParentHandle {
    pub(super) fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
            && !self.commands.is_closed()
            && !self
                .tls_guard
                .get()
                .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }
}

#[derive(Default)]
pub(super) struct StreamingCommandWake {
    pub(super) ready: Mutex<bool>,
    pub(super) changed: Condvar,
}

impl Wake for StreamingCommandWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mut ready = self
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *ready = true;
        self.changed.notify_one();
    }
}

pub(super) fn check_streaming_command_context(
    parent: &ParentHandle,
    deadline: Instant,
    request_cancellation: Option<&H2RequestCancellation>,
) -> Result<(), PacketPreflightFailure> {
    if context_is_cancelled(&parent.cancellation, request_cancellation) {
        Err(PacketPreflightFailure::Cancelled)
    } else if Instant::now() >= deadline || !parent.is_healthy() {
        Err(PacketPreflightFailure::Unavailable)
    } else {
        Ok(())
    }
}

pub(super) fn reserve_streaming_command(
    parent: &ParentHandle,
    deadline: Instant,
    request_cancellation: Option<&H2RequestCancellation>,
) -> Result<mpsc::OwnedPermit<ParentCommand>, PacketPreflightFailure> {
    check_streaming_command_context(parent, deadline, request_cancellation)?;
    let sender = match parent.commands.clone().try_reserve_owned() {
        Ok(permit) => {
            check_streaming_command_context(parent, deadline, request_cancellation)?;
            return Ok(permit);
        }
        Err(mpsc::error::TrySendError::Full(sender)) => sender,
        Err(mpsc::error::TrySendError::Closed(_)) => {
            return Err(preflight_for_context(
                &parent.cancellation,
                request_cancellation,
            ));
        }
    };
    wait_streaming_reservation(sender.reserve_owned(), deadline, || {
        check_streaming_command_context(parent, deadline, request_cancellation)
    })
}

pub(super) fn wait_streaming_reservation<F, T, C>(
    future: F,
    deadline: Instant,
    check: C,
) -> Result<T, PacketPreflightFailure>
where
    F: Future<Output = Result<T, mpsc::error::SendError<()>>>,
    C: Fn() -> Result<(), PacketPreflightFailure>,
{
    // Poll only the original channel's permit future on this existing Sync
    // caller thread. No runtime, worker or second command queue is created.
    let mut reserve = std::pin::pin!(future);
    let wake = Arc::new(StreamingCommandWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut context = Context::from_waker(&waker);
    loop {
        check()?;
        *wake
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        match reserve.as_mut().poll(&mut context) {
            Poll::Ready(Ok(permit)) => {
                check()?;
                return Ok(permit);
            }
            Poll::Ready(Err(_)) => {
                check()?;
                return Err(PacketPreflightFailure::Unavailable);
            }
            Poll::Pending => {}
        }
        let ready = wake
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*ready {
            // Capacity/closure wake directly. All request authorities retain
            // the original Sync cancellation-poll bound, within this same
            // already-created header deadline; successful wakes never reset it.
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(CANCELLATION_POLL_INTERVAL);
            drop(
                wake.changed
                    .wait_timeout(ready, wait)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
    }
}

pub(super) struct PacketCommand {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_packet: Option<crate::h2_packet_submission_test_probe::Attempt>,
    pub(super) prepared: PreparedRequest,
    pub(super) write_deadline: Instant,
    pub(super) outer_deadline: Option<Instant>,
    pub(super) request_cancellation: Option<H2RequestCancellation>,
    pub(super) reply: ParentReply<PacketCommittedOutcome>,
}

pub(super) enum ParentCommand {
    Packet(PacketCommand),
    Streaming(StreamingCommand),
    StreamingUpload(StreamingUploadCommand),
    StreamingPair(Box<StreamingPairCommand>),
    StreamingPairRequestSlot { deadline: Instant },
}

impl ParentCommand {
    pub(super) fn receipt(&self) -> Option<H2RequestJoinReceipt> {
        match self {
            Self::Packet(command) => command.reply.receipt(),
            Self::Streaming(command) => command.reply.receipt(),
            Self::StreamingUpload(command) => command.reply.receipt(),
            Self::StreamingPair(command) => command.upload.reply.receipt(),
            Self::StreamingPairRequestSlot { .. } => None,
        }
    }
    pub(super) fn slots(&self) -> u64 {
        match self {
            Self::StreamingPair(_) => 2,
            Self::StreamingPairRequestSlot { .. } => 0,
            _ => 1,
        }
    }
    pub(super) fn reject_unstarted(self) {
        let receipt = self.receipt();
        match self {
            Self::Packet(command) => {
                let _ = command.reply.send(PacketCommittedOutcome::Ambiguous(
                    AmbiguousPacketFailure::ConnectionLost,
                ));
            }
            Self::Streaming(command) => {
                let _ = command
                    .reply
                    .send(Err(H2StreamingOpenError::ConnectionLost));
            }
            Self::StreamingUpload(command) => {
                command.reply.open_failed(H2StreamingOpenError::ConnectionLost);
            }
            Self::StreamingPair(command) => {
                command.upload.reply.open_failed(H2StreamingOpenError::ConnectionLost);
                let _ = command
                    .download
                    .reply
                    .send(Err(H2StreamingOpenError::ConnectionLost));
            }
            Self::StreamingPairRequestSlot { .. } => {}
        }
        if let Some(receipt) = receipt {
            receipt.publish(H2RequestJoinOutcome::NotStarted);
        }
    }
    pub(super) const fn handshake_deadline(&self) -> Instant {
        match self {
            Self::Packet(command) => command.write_deadline,
            Self::Streaming(command) => command.header_deadline,
            Self::StreamingUpload(command) => command.header_deadline,
            Self::StreamingPair(command) => command.upload.header_deadline,
            Self::StreamingPairRequestSlot { deadline } => *deadline,
        }
    }

    pub(super) fn reply_handshake_failure(self, failure: AwaitFailure<h2::Error>) {
        match self {
            Self::Packet(command) => {
                let _ = command.reply.send(failure.into_outcome());
            }
            Self::Streaming(command) => {
                let (error, _) = streaming_open_failure(&failure);
                let _ = command.reply.send(Err(error));
            }
            Self::StreamingUpload(command) => {
                command.reply.reject(failure);
            }
            Self::StreamingPair(command) => {
                let (error, _) = streaming_open_failure(&failure);
                command.upload.reply.reject_with_kind(failure, error);
                let _ = command.download.reply.send(Err(error));
            }
            Self::StreamingPairRequestSlot { .. } => {}
        }
    }

    pub(super) fn request_cancellation(&self) -> Option<&H2RequestCancellation> {
        match self {
            Self::Packet(command) => command.request_cancellation.as_ref(),
            Self::Streaming(command) => command.request_cancellation.as_ref(),
            Self::StreamingUpload(command) => Some(&command.request_cancellation),
            Self::StreamingPair(command) => command.download.request_cancellation.as_ref(),
            Self::StreamingPairRequestSlot { .. } => None,
        }
    }
}

pub(super) struct StreamingCommand {
    pub(super) preserve_packet_upload_slot: bool,
    pub(super) request: Request<()>,
    pub(super) header_deadline: Instant,
    pub(super) request_cancellation: Option<H2RequestCancellation>,
    pub(super) reply: ParentReply<Result<H2StreamingResponse, H2StreamingOpenError>>,
}

pub(super) struct StreamingResponseCompletion {
    pub(super) header_deadline: Instant,
    pub(super) request_cancellation: Option<H2RequestCancellation>,
    pub(super) reply: ParentReply<Result<H2StreamingResponse, H2StreamingOpenError>>,
}

impl StreamingCommand {
    pub(super) fn into_parts(self) -> (Request<()>, StreamingResponseCompletion) {
        (
            self.request,
            StreamingResponseCompletion {
                header_deadline: self.header_deadline,
                request_cancellation: self.request_cancellation,
                reply: self.reply,
            },
        )
    }
}

pub(super) enum StreamingPairPermits<'a> {
    Shared(mpsc::PermitIterator<'a, ParentCommand>),
    Separate {
        upload: mpsc::OwnedPermit<ParentCommand>,
        download: mpsc::OwnedPermit<ParentCommand>,
    },
}

pub(super) struct StreamingUploadCommand {
    pub(super) request: Request<()>,
    pub(super) header_deadline: Instant,
    pub(super) body: mpsc::Receiver<StreamingUploadEvent>,
    pub(super) aborted: oneshot::Receiver<()>,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) reply: StreamingUploadReply,
}

pub(super) enum StreamingUploadReply {
    Response(ParentReply<Result<H2StreamingResponse, H2StreamingOpenError>>),
    StreamUp(Arc<H2StreamUpPost>),
}

impl StreamingUploadReply {
    pub(super) fn stream_up_post(&self) -> Option<&Arc<H2StreamUpPost>> {
        match self {
            Self::Response(_) => None,
            Self::StreamUp(post) => Some(post),
        }
    }

    pub(super) fn receipt(&self) -> Option<H2RequestJoinReceipt> {
        match self {
            Self::Response(reply) => reply.receipt(),
            Self::StreamUp(_) => None,
        }
    }

    pub(super) fn open_failed(self, kind: H2StreamingOpenError) {
        match self {
            Self::Response(reply) => {
                let _ = reply.send(Err(kind));
            }
            Self::StreamUp(post) => post.open_failed(kind),
        }
    }

    pub(super) fn reject(self, failure: AwaitFailure<h2::Error>) -> bool {
        let (kind, retire) = streaming_open_failure(&failure);
        self.reject_with_kind(failure, kind);
        retire
    }

    pub(super) fn reject_with_kind(self, failure: AwaitFailure<h2::Error>, kind: H2StreamingOpenError) {
        match (self, failure) {
            (Self::StreamUp(post), AwaitFailure::Inner(error)) => {
                post.wire_failed("request opening", error);
            }
            (reply, _) => reply.open_failed(kind),
        }
    }
}

pub(super) struct StreamingPairCommand {
    pub(super) upload: StreamingUploadCommand,
    pub(super) download: StreamingCommand,
}

pub(super) struct StreamingUploadCompletion {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) window69: Option<Arc<window69::Probe>>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) complete63: Option<Arc<crate::core_h2_complete63::Probe>>,
    pub(super) response_witness: Option<response_complete60::Witness>,
    pub(super) header_deadline: Instant,
    pub(super) body: mpsc::Receiver<StreamingUploadEvent>,
    pub(super) aborted: oneshot::Receiver<()>,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) reply: StreamingUploadReply,
}

impl StreamingUploadCommand {
    pub(super) fn into_parts(self) -> (Request<()>, StreamingUploadCompletion) {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let complete63 = crate::core_h2_complete63::claim(self.request.uri().path());
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let window69 = window69::Probe::lookup(self.request.uri().path());
        (
            self.request,
            StreamingUploadCompletion {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                window69,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                complete63,
                response_witness: None,
                header_deadline: self.header_deadline,
                body: self.body,
                aborted: self.aborted,
                request_cancellation: self.request_cancellation,
                reply: self.reply,
            },
        )
    }
}

pub(super) enum StreamingUploadEvent {
    Data(Bytes),
    End,
}

pub(super) struct StreamingUploadControl {
    pub(super) body: mpsc::Sender<StreamingUploadEvent>,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) abort_changed: Notify,
    pub(super) abort: Mutex<Option<oneshot::Sender<()>>>,
    pub(super) aborted: AtomicBool,
    pub(super) parent_cancellation: CancellationToken,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) stream_up_post: Option<Arc<H2StreamUpPost>>,
}

impl StreamingUploadControl {
    pub(super) fn check_post(&self) -> io::Result<()> {
        self.stream_up_post
            .as_deref()
            .map_or(Ok(()), H2StreamUpPost::check)
    }

    pub(super) fn peer_finished_post(&self) -> bool {
        self.stream_up_post.as_deref().is_some_and(H2StreamUpPost::peer_finished)
    }

    pub(super) fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        #[cfg(feature = "experimental-h2-async")]
        self.abort_changed.notify_waiters();
        if let Ok(mut abort) = self.abort.lock()
            && let Some(abort) = abort.take()
        {
            let _ = abort.send(());
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
            || self.parent_cancellation.is_cancelled()
            || self.request_cancellation.is_cancelled()
    }
}

#[derive(Clone)]
pub struct H2StreamingUploadAbort {
    pub(super) control: Arc<StreamingUploadControl>,
}

impl H2StreamingUploadAbort {
    pub fn abort(&self) {
        self.control.abort();
    }
}

pub struct H2StreamingUpload {
    pub(super) control: Arc<StreamingUploadControl>,
    pub(super) write_closed: bool,
}

impl H2StreamingUpload {
    #[cfg(feature = "experimental-h2-async")]
    pub(super) async fn write_native(&mut self, input: &[u8], deadline: Option<Instant>) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP upload is closed",
            ));
        }
        let accepted = input.len().min(STREAM_UPLOAD_CHUNK_BYTES);
        let chunk = input.get(..accepted).unwrap_or(input);
        send_stream_upload_event_native(
            &self.control,
            StreamingUploadEvent::Data(Bytes::copy_from_slice(chunk)),
            deadline,
        )
        .await?;
        Ok(accepted)
    }

    #[cfg(feature = "experimental-h2-async")]
    pub(super) async fn close_write_native(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        if self.write_closed {
            return Ok(());
        }
        send_stream_upload_event_native(&self.control, StreamingUploadEvent::End, deadline).await?;
        self.write_closed = true;
        Ok(())
    }

    #[must_use]
    pub fn abort_handle(&self) -> H2StreamingUploadAbort {
        H2StreamingUploadAbort {
            control: Arc::clone(&self.control),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.close_write_with_deadline(None)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn close_write_with_deadline(
        &mut self,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        if self.write_closed {
            return Ok(());
        }
        match send_stream_upload_event(&self.control, StreamingUploadEvent::End, deadline) {
            Ok(()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::BrokenPipe && self.control.peer_finished_post() => {}
            Err(error) => return Err(error),
        }
        self.write_closed = true;
        Ok(())
    }

    /// A successful result transfers the entire returned prefix into the
    /// queue. An error transfers none of this call's event; there is no replay.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn write_with_deadline(
        &mut self,
        input: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.write_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP upload is closed",
            ));
        }
        let accepted = input.len().min(STREAM_UPLOAD_CHUNK_BYTES);
        let chunk = input.get(..accepted).unwrap_or(input);
        send_stream_upload_event(
            &self.control,
            StreamingUploadEvent::Data(Bytes::copy_from_slice(chunk)),
            deadline,
        )?;
        Ok(accepted)
    }
}

impl io::Write for H2StreamingUpload {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.write_with_deadline(input, None)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.control.check_post()?;
        if self.control.is_cancelled() {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP upload was cancelled",
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for H2StreamingUpload {
    fn drop(&mut self) {
        if !self.write_closed {
            self.control.abort();
        }
    }
}

pub(super) fn send_stream_upload_event(
    control: &StreamingUploadControl,
    mut event: StreamingUploadEvent,
    deadline: Option<Instant>,
) -> io::Result<()> {
    loop {
        control.check_post()?;
        if control.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP upload was cancelled",
            ));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "XHTTP upload deadline expired before queue admission",
            ));
        }
        if control.peer_finished_post() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer completed the XHTTP POST",
            ));
        }
        match control.body.try_send(event) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Full(returned)) => {
                event = returned;
                thread::sleep(CANCELLATION_POLL_INTERVAL);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                control.check_post()?;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP upload stream is unavailable",
                ));
            }
        }
    }
}

#[cfg(feature = "experimental-h2-async")]
pub(super) async fn wait_optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(TokioInstant::from_std(deadline)).await,
        None => std::future::pending().await,
    }
}

#[cfg(feature = "experimental-h2-async")]
pub(super) async fn send_stream_upload_event_native(
    control: &StreamingUploadControl,
    event: StreamingUploadEvent,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let check = || {
        if control.is_cancelled() {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP upload was cancelled",
            ))
        } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "XHTTP upload deadline expired before queue admission",
            ))
        } else {
            Ok(())
        }
    };
    let aborted = control.abort_changed.notified();
    tokio::pin!(aborted);
    aborted.as_mut().enable();
    check()?;
    let permit = tokio::select! {
        biased;
        () = control.parent_cancellation.cancelled() => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "XHTTP upload was cancelled")),
        () = control.request_cancellation.cancelled() => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "XHTTP upload was cancelled")),
        () = &mut aborted => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "XHTTP upload was cancelled")),
        () = wait_optional_deadline(deadline) => return Err(io::Error::new(io::ErrorKind::TimedOut, "XHTTP upload deadline expired before queue admission")),
        permit = control.body.reserve() => permit.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload stream is unavailable"))?,
    };
    check()?;
    permit.send(event);
    Ok(())
}

pub struct H2PendingStreamingResponse {
    pub(super) response: std_mpsc::Receiver<Result<H2StreamingResponse, H2StreamingOpenError>>,
}

impl H2PendingStreamingResponse {
    /// Waits for this already submitted response without renewing its budget
    /// or submitting another request. Cancellation never requires a body lock.
    ///
    /// # Errors
    ///
    /// Returns `H2StreamingOpenError` if validation, state transition, or transport execution fails.
    pub fn wait_with_context(
        self,
        deadline: Instant,
        cancellations: &[&CancellationToken],
    ) -> Result<H2StreamingResponse, H2StreamingOpenError> {
        loop {
            if cancellations.iter().any(|token| token.is_cancelled()) {
                return Err(H2StreamingOpenError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(H2StreamingOpenError::TimedOut);
            }
            match self
                .response
                .recv_timeout(remaining.min(CANCELLATION_POLL_INTERVAL))
            {
                Ok(result) => return result,
                Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(H2StreamingOpenError::ConnectionLost);
                }
            }
        }
    }

    /// # Errors
    ///
    /// Returns `H2StreamingOpenError` if validation, state transition, or transport execution fails.
    pub fn wait(self) -> Result<H2StreamingResponse, H2StreamingOpenError> {
        self.response
            .recv()
            .unwrap_or(Err(H2StreamingOpenError::ConnectionLost))
    }

    /// # Errors
    ///
    /// Returns `H2StreamingOpenError` if validation, state transition, or transport execution fails.
    pub fn try_wait(&self) -> Result<Option<H2StreamingResponse>, H2StreamingOpenError> {
        match self.response.try_recv() {
            Ok(result) => result.map(Some),
            Err(std_mpsc::TryRecvError::Empty) => Ok(None),
            Err(std_mpsc::TryRecvError::Disconnected) => Err(H2StreamingOpenError::ConnectionLost),
        }
    }
}

pub struct H2StreamingResponse {
    pub(super) status: u16,
    pub(super) headers: http::HeaderMap,
    pub(super) body: H2StreamingBody,
}

impl H2StreamingResponse {
    pub const fn status(&self) -> u16 {
        self.status
    }

    pub fn headers(&self) -> &http::HeaderMap {
        &self.headers
    }

    pub fn into_body(self) -> H2StreamingBody {
        self.body
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2StreamingOpenError {
    Cancelled,
    TimedOut,
    ConnectionLost,
    Transport,
}

pub(super) enum StreamingBodyEvent {
    Data(Bytes),
    End,
    Error(h2::Error),
}

#[derive(Clone, Debug)]
pub struct H2StreamingBodyReadCancelled {
    pub(super) authority: CancellationToken,
}

impl H2StreamingBodyReadCancelled {
    #[must_use]
    pub fn from_error(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref::<Self>()
    }

    #[must_use]
    pub fn was_cancelled_by(&self, caller: &CancellationToken) -> bool {
        self.authority.same_authority(caller)
    }
}

impl std::fmt::Display for H2StreamingBodyReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("XHTTP response body was cancelled")
    }
}

impl std::error::Error for H2StreamingBodyReadCancelled {}

pub struct H2StreamingBody {
    pub(super) events: mpsc::Receiver<StreamingBodyEvent>,
    pub(super) current: Bytes,
    pub(super) control: Arc<StreamingBodyControl>,
    pub(super) finished: bool,
    pub(super) discard_error: Option<h2::Error>,
}

pub(super) struct StreamingBodyControl {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) test_response_probe: Mutex<Option<response_observation55::TestResponseProbe>>,
    pub(super) cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub(super) discard_payload: AtomicBool,
    pub(super) discard_changed: Notify,
}

impl StreamingBodyControl {
    pub(super) fn new(cancel: oneshot::Sender<()>) -> Self {
        Self {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_response_probe: Mutex::new(None),
            cancel: Mutex::new(Some(cancel)),
            discard_payload: AtomicBool::new(false),
            discard_changed: Notify::new(),
        }
    }

    pub(super) fn abort(&self) {
        if let Ok(mut cancel) = self.cancel.lock()
            && let Some(cancel) = cancel.take()
        {
            let _ = cancel.send(());
        }
    }
}

#[derive(Clone)]
pub struct H2StreamingBodyAbort {
    pub(super) control: Arc<StreamingBodyControl>,
}

impl H2StreamingBodyAbort {
    pub fn abort(&self) {
        self.control.abort();
    }
}

impl H2StreamingBody {
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn consume_native(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        if output.is_empty() {
            return Ok(Some(0));
        }
        if let Some(error) = self.discard_error.take() {
            self.finished = true;
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            self.control.test_failure("consumer", &error);
            return Err(io::Error::other(error));
        }
        if self.current.has_remaining() {
            let copied = output.len().min(self.current.remaining());
            if let Some(dst) = output.get_mut(..copied) {
                self.current.copy_to_slice(dst);
            }
            return Ok(Some(copied));
        }
        Ok(self.finished.then_some(0))
    }

    #[cfg(feature = "experimental-h2-async")]
    pub(super) async fn ensure_native(
        &mut self,
        deadline: Option<Instant>,
        cancellation: &H2RequestCancellation,
    ) -> io::Result<()> {
        loop {
            if self.current.has_remaining() || self.finished || self.discard_error.is_some() {
                return Ok(());
            }
            if cancellation.is_cancelled() {
                self.control.abort();
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "XHTTP response body was cancelled",
                ));
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                self.control.abort();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "XHTTP response body deadline expired",
                ));
            }
            let event = tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    self.control.abort();
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "XHTTP response body was cancelled"));
                }
                () = wait_optional_deadline(deadline) => {
                    self.control.abort();
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "XHTTP response body deadline expired"));
                }
                event = self.events.recv() => event,
            };
            match event {
                Some(StreamingBodyEvent::Data(bytes)) => {
                    if !self.control.discard_payload.load(Ordering::Acquire) {
                        self.current = bytes;
                    }
                }
                Some(StreamingBodyEvent::End) => self.finished = true,
                None => {
                    self.finished = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "XHTTP response owner ended without an explicit body END",
                    ));
                }
                Some(StreamingBodyEvent::Error(error)) => self.discard_error = Some(error),
            }
        }
    }

    pub fn abort_handle(&self) -> H2StreamingBodyAbort {
        H2StreamingBodyAbort {
            control: Arc::clone(&self.control),
        }
    }

    /// Keeps this response stream owned while its existing forwarder consumes
    /// padding instead of delivering payload. This does not close either H2
    /// direction or cancel the request's still-active upload.
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn discard_payload(&mut self) {
        self.control.discard_payload.store(true, Ordering::Release);
        self.current = Bytes::new();
        while let Ok(event) = self.events.try_recv() {
            match event {
                StreamingBodyEvent::Data(_) => {}
                StreamingBodyEvent::End => self.finished = true,
                StreamingBodyEvent::Error(error) => self.discard_error = Some(error),
            }
        }
        self.control.discard_changed.notify_waiters();
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn read_with_context(
        &mut self,
        output: &mut [u8],
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: &CancellationToken,
    ) -> io::Result<usize> {
        self.read_with_cancellations(
            output,
            Some(deadline),
            &[endpoint_cancellation, request_cancellation],
        )
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn read_with_cancellations(
        &mut self,
        output: &mut [u8],
        deadline: Option<Instant>,
        cancellations: &[&CancellationToken],
    ) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(error) = self.discard_error.take() {
                self.finished = true;
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                self.control.test_failure("consumer", &error);
                return Err(io::Error::other(error));
            }
            if self.current.has_remaining() {
                let copied = output.len().min(self.current.remaining());
                if let Some(dst) = output.get_mut(..copied) {
                    self.current.copy_to_slice(dst);
                }
                return Ok(copied);
            }
            if self.finished {
                return Ok(0);
            }
            let event = self.events.try_recv();
            let now = Instant::now();
            // Preserve a wire failure already delivered by the response owner
            // when cancellation or the deadline is observed on this poll.
            if !matches!(event, Ok(StreamingBodyEvent::Error(_))) {
                if let Some(authority) = cancellations
                    .iter()
                    .copied()
                    .find(|token| token.is_cancelled())
                {
                    self.control.abort();
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        H2StreamingBodyReadCancelled {
                            authority: authority.clone(),
                        },
                    ));
                }
                if deadline.is_some_and(|deadline| now >= deadline) {
                    self.control.abort();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XHTTP response body deadline expired",
                    ));
                }
            }
            match event {
                Ok(StreamingBodyEvent::Data(bytes)) => {
                    if !self.control.discard_payload.load(Ordering::Acquire) {
                        self.current = bytes;
                    }
                }
                Ok(StreamingBodyEvent::End) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.finished = true;
                }
                Ok(StreamingBodyEvent::Error(error)) => {
                    self.finished = true;
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    self.control.test_failure("consumer", &error);
                    return Err(io::Error::other(error));
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    let wait = deadline.map_or(CANCELLATION_POLL_INTERVAL, |deadline| {
                        CANCELLATION_POLL_INTERVAL.min(deadline.saturating_duration_since(now))
                    });
                    thread::sleep(wait);
                }
            }
        }
    }
}

impl io::Read for H2StreamingBody {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(error) = self.discard_error.take() {
                self.finished = true;
                return Err(io::Error::other(error));
            }
            if self.current.has_remaining() {
                let copied = output.len().min(self.current.remaining());
                if let Some(dst) = output.get_mut(..copied) {
                    self.current.copy_to_slice(dst);
                }
                return Ok(copied);
            }
            if self.finished {
                return Ok(0);
            }
            match self.events.blocking_recv() {
                Some(StreamingBodyEvent::Data(bytes)) => {
                    if !self.control.discard_payload.load(Ordering::Acquire) {
                        self.current = bytes;
                    }
                }
                Some(StreamingBodyEvent::End) | None => self.finished = true,
                Some(StreamingBodyEvent::Error(error)) => {
                    self.finished = true;
                    return Err(io::Error::other(error));
                }
            }
        }
    }
}

impl Drop for H2StreamingBody {
    fn drop(&mut self) {
        self.control.abort();
    }
}

