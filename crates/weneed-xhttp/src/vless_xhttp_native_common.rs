// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared native Packet payload submission, abandonment and VLESS response gate.
//! Physical adapters retain their own session/body owners and mode endings.

use super::halves_and_transport::VlessResponsePhase;
use super::{PendingPlainVlessOutbound, VlessXhttpClientSessionError};
use crate::xhttp_h1_async_reliable::AsyncDownlinkFuture;
use crate::xhttp_native_response::NativeResponseBody;
use std::collections::VecDeque;
use std::io::{Cursor, Read};
#[cfg(feature = "experimental-h2-async")]
use std::io::Write;
use std::sync::atomic::Ordering;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;

#[derive(Default)]
pub struct NativeEncReadFacade {
    incoming: VecDeque<u8>,
    eof: bool,
}

impl NativeEncReadFacade {
    fn push(&mut self, bytes: &[u8]) {
        self.incoming.extend(bytes);
    }

    const fn mark_eof(&mut self) {
        self.eof = true;
    }
}

impl Read for NativeEncReadFacade {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.incoming.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            };
        }
        let (front, _) = self.incoming.as_slices();
        let count = front.len().min(output.len());
        if let (Some(src), Some(dst)) = (front.get(..count), output.get_mut(..count)) {
            dst.copy_from_slice(src);
            self.incoming.drain(..count);
            Ok(count)
        } else {
            Ok(0)
        }
    }
}

#[cfg(feature = "experimental-h2-async")]
#[derive(Default)]
pub struct NativeEncWriteFacade {
    wire: Vec<u8>,
}

#[cfg(feature = "experimental-h2-async")]
impl NativeEncWriteFacade {
    pub fn take_wire(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.wire)
    }
}

#[cfg(feature = "experimental-h2-async")]
impl Write for NativeEncWriteFacade {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.wire.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "experimental-h2-async")]
#[derive(Default)]
struct NativeEncDuplex {
    read: NativeEncReadFacade,
    write: NativeEncWriteFacade,
}

#[cfg(feature = "experimental-h2-async")]
impl Read for NativeEncDuplex {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.read.read(output)
    }
}

#[cfg(feature = "experimental-h2-async")]
impl Write for NativeEncDuplex {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.write.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write.flush()
    }
}

pub type NativeEncReader = crate::EncryptedVlessStream<NativeEncReadFacade>;
#[cfg(feature = "experimental-h2-async")]
pub type NativeEncWriter = crate::EncryptedVlessStream<NativeEncWriteFacade>;

#[cfg(feature = "experimental-h2-async")]
pub fn split_native_encrypted(
    established: weneed_vless_encryption::EstablishedCrypto,
) -> Result<(NativeEncReader, NativeEncWriter), crate::EncryptedVlessStreamBuildError> {
    let stream = crate::EncryptedVlessStream::new(NativeEncDuplex::default(), established)?;
    let Ok((reader, writer, ())) = stream.try_split_with(|duplex| {
        Ok::<_, std::convert::Infallible>((duplex.read, duplex.write, ()))
    });
    Ok((reader, writer))
}

#[cfg(feature = "experimental-h2-async")]
pub fn seal_native_chunk(
    writer: &mut NativeEncWriter,
    input: &[u8],
) -> io::Result<(usize, Vec<u8>)> {
    let accepted = writer.write(input)?;
    let wire = writer.get_mut().take_wire();
    Ok((accepted, wire))
}

pub struct NativeReadState<R: NativeResponseBody> {
    pub reader: R,
    pub pending: Option<PendingPlainVlessOutbound<io::Empty>>,
    pub prefix: Vec<u8>,
    pub failure: Option<VlessXhttpClientSessionError>,
    pub encrypted: Option<Box<NativeEncReader>>,
}

impl<R: NativeResponseBody> NativeReadState<R> {
    pub fn consume_decrypted(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(enc) = self.encrypted.as_mut() else {
            return self.reader.consume_ready(output);
        };
        if output.is_empty() {
            return Ok(Some(0));
        }
        let mut wire = [0_u8; 16 * 1024];
        loop {
            match enc.read(output) {
                Ok(count) => return Ok(Some(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let Some(received) = self.reader.consume_ready(&mut wire)? else {
                        return Ok(None);
                    };
                    if received == 0 {
                        enc.get_mut().mark_eof();
                    } else if let Some(slice) = wire.get(..received) {
                        enc.get_mut().push(slice);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Consume only the complete protocol prefix through the original validator.
/// Readiness remains distinct from application byte delivery.
pub fn validate_response<R: NativeResponseBody>(
    read: &mut NativeReadState<R>,
    phase: &VlessResponsePhase,
    cancellation: &XhttpRequestCancellation,
    classify: impl Fn(VlessXhttpClientSessionError) -> VlessXhttpClientSessionError,
    cancel: impl Fn(),
) -> Result<bool, VlessXhttpClientSessionError> {
    if let Some(error) = read.failure {
        return Err(error);
    }
    if phase.validated.load(Ordering::Acquire) {
        return Ok(true);
    }
    let result = (|| {
        if cancellation.is_cancelled() {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        if Instant::now() >= phase.deadline {
            return Err(VlessXhttpClientSessionError::DeadlineExceeded);
        }
        loop {
            let target = read
                .prefix
                .get(1)
                .map_or(2, |&len| 2 + usize::from(len));
            if read.prefix.len() >= target {
                break;
            }
            let mut buffer = [0_u8; 257];
            let needed = target.saturating_sub(read.prefix.len());
            let Some(slot) = buffer.get_mut(..needed) else {
                return Err(VlessXhttpClientSessionError::Vless);
            };
            let Some(count) = read
                .consume_decrypted(slot)
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::InvalidData {
                        VlessXhttpClientSessionError::Vless
                    } else {
                        classify(VlessXhttpClientSessionError::Transport)
                    }
                })?
            else {
                return Ok(false);
            };
            if count == 0 {
                return Err(VlessXhttpClientSessionError::Vless);
            }
            if let Some(chunk) = buffer.get(..count) {
                read.prefix.extend_from_slice(chunk);
            }
        }
        let pending = read
            .pending
            .take()
            .ok_or(VlessXhttpClientSessionError::Internal)?;
        let prefix = std::mem::take(&mut read.prefix);
        let (pending, _, ()) = pending.try_split_with(|_| {
            Ok::<_, VlessXhttpClientSessionError>((Cursor::new(prefix), io::sink(), ()))
        })?;
        pending
            .read_response()
            .map_err(|_| VlessXhttpClientSessionError::Vless)?;
        phase.mark_validated();
        read.reader.finish_establishment();
        Ok(true)
    })();
    if let Err(error) = result {
        read.failure = Some(error);
        cancel();
    }
    result
}
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

use super::session_control::packet_payload_write_len;
use super::{
    PacketPayloadNotSubmitted, VlessPayloadDisposition, VlessPayloadProgress,
    VlessPayloadWriteFailure,
};
use crate::xhttp_native_packet::NativePacketSubmission;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::H2XmuxOperationError;
use weneed_transport_core::{PacketDelivery, PacketDeliveryMode};

/// Concrete owners provide state access and existing driver scheduling only.
/// Read cancellation restores this operation's reader; it does not consume
/// application bytes or replace the session's cancellation/close authority.
pub trait NativeReadSession: Send + Sync + 'static {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn remote54(&self) -> Option<Arc<crate::core_h2_remote54::Script>> {
        None
    }
    type Reader: NativeResponseBody;
    fn read_slot(&self) -> &Mutex<NativeReadSlot<Self::Reader>>;
    fn read_changed(&self) -> &Notify;
    fn phase(&self) -> &VlessResponsePhase;
    fn cancellation(&self) -> &XhttpRequestCancellation;
    fn is_closed(&self) -> bool;
    fn error(&self, fallback: VlessXhttpClientSessionError) -> VlessXhttpClientSessionError;
    fn cancelled_io(&self) -> io::Error;
    fn cancel_local(&self);
    fn retire(self: &Arc<Self>);
    fn schedule(&self, future: AsyncDownlinkFuture<()>);
    fn check_runtime(&self) -> io::Result<()>;
}

pub struct NativeReadSlot<R: NativeResponseBody> {
    pub state: Option<NativeReadState<R>>,
    pub busy: bool,
    pub error: Option<io::Error>,
    pub error_category: Option<VlessXhttpClientSessionError>,
}

#[derive(Debug)]
pub struct CapturedNativeReadError {
    category: VlessXhttpClientSessionError,
    source: io::Error,
}
impl CapturedNativeReadError {
    pub fn category(&self) -> VlessXhttpClientSessionError {
        self.category
    }
}
impl std::fmt::Display for CapturedNativeReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}: {}", self.category, self.source)
    }
}
impl std::error::Error for CapturedNativeReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Only a driver-owned task may hold the reader across an await. Its guard
/// restores decoder state even when cancellation/abort drops that task.
struct NativeReadRestore<S: NativeReadSession> {
    session: Arc<S>,
    state: Option<NativeReadState<S::Reader>>,
    error: Option<io::Error>,
    category: Option<VlessXhttpClientSessionError>,
}
impl<S: NativeReadSession> Drop for NativeReadRestore<S> {
    fn drop(&mut self) {
        let failed = self.error.is_some();
        let category = self.category.or_else(|| {
            failed.then(|| self.session.error(VlessXhttpClientSessionError::Transport))
        });
        let mut slot = self
            .session
            .read_slot()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.state.take();
        let retired = if self.session.is_closed() {
            state
        } else {
            slot.state = state;
            None
        };
        slot.error = self.error.take();
        slot.error_category = category;
        slot.busy = false;
        drop(slot);
        drop(retired);
        if failed {
            self.session.retire();
        }
        self.session.read_changed().notify_waiters();
    }
}

pub struct CancelOnDrop {
    pub token: CancellationToken,
    pub armed: bool,
}
impl CancelOnDrop {
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            armed: true,
        }
    }
}

impl Default for CancelOnDrop {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

fn read_front<S: NativeReadSession>(
    session: &S,
    output: Option<&mut [u8]>,
) -> io::Result<Option<usize>> {
    let mut slot = session
        .read_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(error) = slot.error.take() {
        let category = slot.error_category.take();
        if !session.phase().validated.load(Ordering::Acquire)
            && let Some(category) = category
        {
            return Err(io::Error::other(CapturedNativeReadError {
                category,
                source: error,
            }));
        }
        return Err(error);
    }
    if session.is_closed() {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "reliable downlink is closed",
        ));
    }
    if session.cancellation().is_cancelled() {
        return Err(session.cancelled_io());
    }
    let Some(read) = slot.state.as_mut() else {
        return Ok(None);
    };
    if !validate_response(
        read,
        session.phase(),
        session.cancellation(),
        |fallback| session.error(fallback),
        || session.cancel_local(),
    )
    .map_err(io::Error::other)?
    {
        return Ok(None);
    }
    match output {
        Some(output) => read.consume_decrypted(output),
        None => Ok(Some(0)),
    }
}

fn start_read<S: NativeReadSession>(session: &Arc<S>, cancellation: CancellationToken) {
    let mut slot = session
        .read_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.busy || session.is_closed() {
        return;
    }
    let Some(state) = slot.state.take() else {
        return;
    };
    slot.busy = true;
    drop(slot);
    let mut restore = NativeReadRestore {
        session: Arc::clone(session),
        state: Some(state),
        error: Some(io::Error::other(
            "owned native read stopped before completion",
        )),
        category: None,
    };
    let phase = session.phase();
    let deadline = (!phase.validated.load(Ordering::Acquire)).then_some(phase.deadline);
    session.schedule(Box::pin(async move {
        let (result, category) = if let Some(state) = restore.state.as_mut() {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => (Ok(()), None),
                () = optional_deadline(deadline) => (Err(io::Error::new(io::ErrorKind::TimedOut, "VLESS response deadline exceeded")), Some(VlessXhttpClientSessionError::DeadlineExceeded)),
                result = state.reader.ensure_read_ready() => {
                    let category = result.as_ref().err().map(|_| restore.session.error(VlessXhttpClientSessionError::Transport));
                    (result, category)
                },
            }
        } else {
            (
                Err(io::Error::other("owned native reader missing")),
                Some(restore.session.error(VlessXhttpClientSessionError::Internal)),
            )
        };
        restore.error = result.err();
        restore.category = category;
        drop(restore);
    }));
}

pub async fn wait_read<S: NativeReadSession>(
    session: &Arc<S>,
    mut output: Option<&mut [u8]>,
) -> io::Result<usize> {
    session.check_runtime()?;
    let cancellation = CancelOnDrop::new();
    loop {
        let changed = session.read_changed().notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let result = read_front(session.as_ref(), output.as_deref_mut());
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let (Some(script), Err(error)) = (session.remote54(), &result) {
            // Observe the actual returned error while its original owner still
            // holds it. A pre-read peek misses direct consume_ready failures
            // and errors which arrive between that peek and read_front.
            let captured = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<CapturedNativeReadError>());
            let original = captured.map_or(error, |captured| &captured.source);
            let mut fact = crate::core_h2_remote54::Script::capture_read_error(
                session.phase().validated.load(Ordering::Acquire),
                captured.is_some(),
                original,
            );
            fact.returned_kind = error.kind();
            script.hold_real_captured_error(fact).await;
        }
        match result {
            Ok(Some(count)) => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if count == 0 && output.as_ref().is_some_and(|buffer| !buffer.is_empty())
                    && let Some(script) = session.remote54()
                {
                    script.record(
                        "original_read_eof",
                        None,
                        None,
                        format!(
                            "VLESS_validated={}",
                            session.phase().validated.load(Ordering::Acquire)
                        ),
                    );
                }
                return Ok(count);
            }
            Ok(None) => (),
            Err(error) => {
                session.retire();
                return Err(error);
            }
        }
        start_read(session, cancellation.token.clone());
        changed.await;
    }
}

async fn optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

/// Only execution and observation hooks; no alternative Packet controller.
pub trait NativePacketWriteSession: Send + Sync + 'static {
    type Operation: Send + 'static;
    fn check_runtime(&self) -> io::Result<()>;
    fn cancellation(&self) -> &XhttpRequestCancellation;
    fn progress(&self) -> &Mutex<VlessPayloadProgress>;
    fn write_busy(&self) -> &Mutex<bool>;
    fn write_changed(&self) -> &Notify;
    fn maximum(&self) -> usize;
    fn reserve(&self, payload: Vec<u8>) -> Option<Self::Operation>;
    fn note_submitted(&self);
    fn cancel_local(&self);
    fn retire(self: &Arc<Self>);
    fn schedule(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>);
    fn drive(
        self: Arc<Self>,
        operation: Self::Operation,
        submission: Option<Arc<dyn NativePacketSubmission>>,
    ) -> impl Future<Output = Result<PacketDelivery, H2XmuxOperationError>> + Send;
}

struct NativeWriteBusy<S: NativePacketWriteSession>(Arc<S>);
impl<S: NativePacketWriteSession> Drop for NativeWriteBusy<S> {
    fn drop(&mut self) {
        *self
            .0
            .write_busy()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        self.0.write_changed().notify_waiters();
    }
}

struct PayloadAttemptGuard<S: NativePacketWriteSession> {
    attempt: Arc<PayloadAttempt<S>>,
    completed: bool,
}

struct PayloadAttempt<S: NativePacketWriteSession> {
    session: Arc<S>,
    count: usize,
    offered: usize,
    state: Mutex<PayloadAttemptState>,
    changed: Notify,
}

#[derive(Default)]
struct PayloadAttemptState {
    submitted: bool,
    abandoned: bool,
    outcome: Option<Result<PacketDelivery, H2XmuxOperationError>>,
}

struct PayloadCompletion<S: NativePacketWriteSession> {
    attempt: Arc<PayloadAttempt<S>>,
    completed: bool,
}
impl<S: NativePacketWriteSession> Drop for PayloadCompletion<S> {
    fn drop(&mut self) {
        if !self.completed {
            self.attempt.finish(Err(H2XmuxOperationError::Drive(
                crate::PacketDriveError::Wait(crate::PacketRetryWaitError::Cancelled),
            )));
        }
    }
}

impl<S: NativePacketWriteSession> NativePacketSubmission for PayloadAttempt<S> {
    fn try_commit(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.abandoned || self.session.cancellation().is_cancelled() {
            return false;
        }
        state.submitted = true;
        self.session.note_submitted();
        true
    }
}

impl<S: NativePacketWriteSession> PayloadAttempt<S> {
    fn finish(&self, outcome: Result<PacketDelivery, H2XmuxOperationError>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Publication is irreversible, including if a caller-supplied waker
        // panics while it is being notified and cleanup runs during unwinding.
        if state.outcome.is_some() {
            return;
        }
        if !state.abandoned {
            let mut progress = self
                .session
                .progress()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Ok(delivery) = outcome {
                progress.submitted += self.count;
                if delivery.mode() == PacketDeliveryMode::ExactAck {
                    progress.acknowledged += self.count;
                }
            } else {
                if state.submitted {
                    progress.uncertain += self.count;
                }
                self.session.cancel_local();
            }
        }
        let retire = state.abandoned || outcome.is_err();
        state.outcome = Some(outcome);
        drop(state);
        if retire {
            self.session.retire();
        }
        self.changed.notify_waiters();
    }

    fn result(&self, outcome: Result<PacketDelivery, H2XmuxOperationError>) -> io::Result<usize> {
        match outcome {
            Ok(_) => Ok(self.count),
            Err(error) => {
                let uncertain = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .submitted;
                let kind = if matches!(
                    error,
                    H2XmuxOperationError::Drive(crate::PacketDriveError::Wait(
                        crate::PacketRetryWaitError::DeadlineExceeded
                    ))
                ) {
                    io::ErrorKind::TimedOut
                } else {
                    io::ErrorKind::ConnectionAborted
                };
                Err(io::Error::new(
                    kind,
                    VlessPayloadWriteFailure {
                        kind,
                        offered: self.offered,
                        unsubmitted: if uncertain {
                            self.offered - self.count
                        } else {
                            self.offered
                        },
                        disposition: if uncertain {
                            VlessPayloadDisposition::Uncertain
                        } else {
                            VlessPayloadDisposition::NotSubmitted
                        },
                        progress: *self
                            .session
                            .progress()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    },
                ))
            }
        }
    }
}

impl<S: NativePacketWriteSession> Drop for PayloadAttemptGuard<S> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut state = self
            .attempt
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.outcome.is_some() || state.abandoned {
            return;
        }
        state.abandoned = true;
        // Cancellation and the pre-commit decision share this lock. The
        // background task cannot submit after a NotSubmitted abandonment.
        self.attempt.session.cancel_local();
        if state.submitted {
            self.attempt
                .session
                .progress()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .uncertain += self.attempt.count;
        }
        drop(state);
        self.attempt.session.retire();
    }
}

pub async fn write_packet<S: NativePacketWriteSession>(
    session: &Arc<S>,
    input: &[u8],
) -> io::Result<usize> {
    session.check_runtime()?;
    if input.is_empty() {
        return Ok(0);
    }
    loop {
        let changed = session.write_changed().notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let acquired = {
            let mut busy = session
                .write_busy()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *busy {
                false
            } else {
                *busy = true;
                true
            }
        };
        if acquired {
            break;
        }
        tokio::select! {
            biased;
            () = session.cancellation().cancelled() => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted)),
            () = changed => (),
        }
    }
    let busy = NativeWriteBusy(Arc::clone(session));
    if session.cancellation().is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            PacketPayloadNotSubmitted,
        ));
    }
    let count = packet_payload_write_len(input.len(), session.maximum());
    let payload = input.get(..count).unwrap_or(input).to_vec();
    let operation = session.reserve(payload).ok_or_else(|| {
        io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted)
    })?;
    let attempt = Arc::new(PayloadAttempt {
        session: Arc::clone(session),
        count,
        offered: input.len(),
        state: Mutex::new(PayloadAttemptState::default()),
        changed: Notify::new(),
    });
    let mut guard = PayloadAttemptGuard {
        attempt: Arc::clone(&attempt),
        completed: false,
    };
    let owned = Arc::clone(&attempt);
    let completion = PayloadCompletion {
        attempt: Arc::clone(&attempt),
        completed: false,
    };
    session.schedule(Box::pin(async move {
        let _busy = busy;
        let mut completion = completion;
        let submission: Arc<dyn NativePacketSubmission> = owned.clone();
        let outcome = Arc::clone(&owned.session)
            .drive(operation, Some(submission))
            .await;
        owned.finish(outcome);
        completion.completed = true;
    }));
    loop {
        let changed = attempt.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let outcome = attempt
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outcome;
        if let Some(outcome) = outcome {
            guard.completed = true;
            return attempt.result(outcome);
        }
        changed.await;
    }
}
