// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncDownlinkFuture, AsyncDownlinkTasks, AsyncH2Upload, AtomicBool, CancellationToken,
    EndpointInner,
    H2ReadTransport, H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession,
    Handle, Instant, Mutex, NativeH2ParentPool, NativePacketMetrics, NativePacketSubmission,
    NativePacketWriteSession, Notify, Ordering, PacketDelivery, PacketPayloadNotSubmitted,
    VlessPayloadProgress, VlessResponsePhase, VlessXhttpClientMode, VlessXhttpClientSessionError,
    VlessXhttpH2AsyncPacketCounters, VlessXhttpH2AsyncStreamCounters, Weak,
    XhttpRequestCancellation, io, normal_close155,
};
#[cfg(any(test, feature = "test-support"))]
use super::NativeH2RequestReceipt;
use super::driver::SessionTasks;
use super::endpoint_types::{NativeIoFailure, PacketObserver, Receipts, join_receipts};

pub struct SessionShared {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) remote54: Option<Arc<crate::core_h2_remote54::Script>>,
    pub(super) endpoint: Weak<EndpointInner>,
    pub logical: Option<H2XmuxPacketUpSession<NativeH2ParentPool>>,
    pub(super) protocol_id: Option<Box<str>>,
    pub(super) mode: VlessXhttpClientMode,
    pub read: Mutex<crate::vless_xhttp_client::native_common::NativeReadSlot<H2ReadTransport>>,
    pub read_changed: Notify,
    pub(super) upload: tokio::sync::Mutex<Option<AsyncH2Upload>>,
    pub(super) enc_write:
        tokio::sync::Mutex<Option<Box<crate::vless_xhttp_client::native_common::NativeEncWriter>>>,
    pub(super) upload_ended: AtomicBool,
    pub write: Mutex<bool>,
    pub write_changed: Notify,
    pub cancellation: XhttpRequestCancellation,
    pub local: CancellationToken,
    pub(super) phase: Arc<VlessResponsePhase>,
    pub(super) identity: u64,
    pub(super) maximum: usize,
    pub(super) metrics: Arc<Mutex<NativePacketMetrics>>,
    pub(super) stream_metrics: Mutex<VlessXhttpH2AsyncStreamCounters>,
    pub(super) progress: Mutex<VlessPayloadProgress>,
    pub(super) first_payload_submitted: std::sync::OnceLock<Instant>,
    pub(super) metrics_retired: AtomicBool,
    pub(super) retirement_started: AtomicBool,
    pub(super) application: Mutex<normal_close155::PacketApplication>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) normal_close_test: normal_close155::TestCloseControl,
    pub closed: AtomicBool,
    pub(super) establishment_done: AtomicBool,
    pub(super) establishment_changed: Notify,
    pub(super) close_result: Mutex<Option<Result<(), NativeIoFailure>>>,
    pub(super) close_changed: Notify,
    pub(super) tasks: Arc<SessionTasks>,
    pub receipts: Receipts,
}

/// The initial operation cannot release its session slot ahead of construction
/// cleanup. A dropped begin first ends this ownership phase, then retires.
pub(super) struct EstablishmentGuard {
    pub(super) session: Arc<SessionShared>,
    pub(super) published: bool,
}
impl Drop for EstablishmentGuard {
    fn drop(&mut self) {
        self.session
            .establishment_done
            .store(true, Ordering::Release);
        self.session.establishment_changed.notify_waiters();
        if !self.published {
            self.session.retire();
        }
    }
}

pub(super) struct SessionCloseCompletion {
    pub(super) session: Arc<SessionShared>,
    pub(super) completed: bool,
}
impl Drop for SessionCloseCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.session
            .tasks
            .driver
            .cleanup_failures
            .fetch_add(1, Ordering::AcqRel);
        let session = Arc::clone(&self.session);
        self.session.cancel_local();
        // Keep the original capacity owner until recovery finishes; never
        // announce a joined request merely because the cleanup future dropped.
        self.session.tasks.retire(Box::pin(async move {
            let _ = session.close_owned().await;
            *session
                .close_result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(Err(NativeIoFailure::capture(&io::Error::other(
                    "owned H2 session cleanup did not complete normally",
                ))));
            session.close_changed.notify_waiters();
        }));
    }
}

impl SessionShared {
    pub(super) fn check_runtime(&self) -> io::Result<()> {
        require_runtime(&self.tasks.driver.handle)
    }
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.phase.deadline()
    }
    pub(super) fn error(&self, fallback: VlessXhttpClientSessionError) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled() {
            VlessXhttpClientSessionError::Cancelled
        } else if self
            .deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            fallback
        }
    }
    pub(super) fn cancel_local(&self) {
        self.local.cancel();
    }
    pub(super) fn retire(self: &Arc<Self>) {
        let first = !self.retirement_started.swap(true, Ordering::AcqRel);
        if first {
            self.note_close_invoked();
        }
        // A late explicit abort must cancel even when normal retirement owns
        // the one close job already. No second job or new authority is created.
        self.cancel_packet_session();
        self.close_packet_application();
        if first {
            self.start_close_job(false);
        }
    }
    pub(super) fn note_close_invoked(&self) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(qualification) = &self.phase.h2_ack_qualification {
            qualification.event(crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::CloseInvoked,
                Instant::now(),
            ));
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = self;
    }
    pub(super) fn cancel_packet_session(&self) {
        self.cancel_local();
        if let Some(logical) = &self.logical {
            logical.close();
        }
    }
    pub(super) fn start_close_job(self: &Arc<Self>, normal: bool) {
        #[cfg(any(test, feature = "test-support"))]
        let gate = self.normal_close_test.start(normal);
        let session = Arc::clone(self);
        let completion = SessionCloseCompletion {
            session: Arc::clone(&session),
            completed: false,
        };
        self.tasks.retire(Box::pin(async move {
            let mut completion = completion;
            #[cfg(any(test, feature = "test-support"))]
            if let Some(gate) = gate {
                gate.wait(normal).await;
            }
            let ack_result = if normal {
                session.await_normal_ack().await
            } else {
                Ok(())
            };
            let closed = session.close_owned().await;
            let result = ack_result
                .and(closed)
                .map_err(|error| NativeIoFailure::capture(&error));
            *session
                .close_result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
            completion.completed = true;
            session.close_changed.notify_waiters();
        }));
    }
    pub(super) async fn close(self: &Arc<Self>) -> io::Result<()> {
        self.check_runtime()?;
        self.retire();
        self.wait_closed().await
    }
    pub(super) async fn close_normally(self: &Arc<Self>) -> io::Result<()> {
        self.check_runtime()?;
        self.retire_normally();
        self.wait_closed().await
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn wait_closed(&self) -> io::Result<()> {
        loop {
            let changed = self.close_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(result) = self
                .close_result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                return result.as_ref().copied().map_err(NativeIoFailure::error);
            }
            changed.await;
        }
    }
    pub(super) async fn close_owned(&self) -> io::Result<()> {
        self.check_runtime()?;
        self.cancel_local();
        if let Some(logical) = &self.logical {
            logical.close();
        }
        loop {
            let changed = self.establishment_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.establishment_done.load(Ordering::Acquire) {
                break;
            }
            changed.await;
        }
        loop {
            let changed = self.write_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if !*self
                .write
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                break;
            }
            changed.await;
        }
        let mut state = loop {
            let changed = self.read_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let ready = {
                let mut slot = self
                    .read
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if slot.busy {
                    None
                } else {
                    Some(slot.state.take())
                }
            };
            if let Some(state) = ready {
                break state;
            }
            changed.await;
        };
        let reader_result = match state.as_mut().map(|state| &mut state.reader) {
            Some(H2ReadTransport::Packet(reader)) => reader.close().await,
            Some(H2ReadTransport::Streaming(_)) | None => Ok(()),
        };
        drop(state);
        let enc_write = self.enc_write.lock().await.take();
        drop(enc_write);
        let upload = self.upload.lock().await.take();
        drop(upload);
        let joined = join_receipts(&self.receipts).await;
        let first_close = !self.closed.swap(true, Ordering::AcqRel);
        self.read_changed.notify_waiters();
        self.retire_metrics();
        self.tasks.release();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(script) = &self.remote54 {
            script.operation(self.identity, "close_reader", &reader_result);
            script.operation(self.identity, "close_receipts", &joined);
        }
        let result = reader_result.and(joined);
        #[cfg(any(test, feature = "test-support"))]
        if first_close && let Some(qualification) = &self.phase.h2_ack_qualification {
            let mut event = crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::SessionFinished,
                Instant::now(),
            );
            if result.is_ok() {
                "cleanup_complete"
            } else {
                "cleanup_failed"
            }
            .clone_into(&mut event.detail);
            qualification.event(event);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = first_close;
        result
    }
    pub(super) fn retire_metrics(&self) {
        if let Some(endpoint) = self.endpoint.upgrade() {
            let mut retired = endpoint
                .retired_packets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.metrics_retired.swap(true, Ordering::AcqRel) {
                return;
            }
            add_packet_metrics(
                &mut retired,
                *self
                    .metrics
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            drop(retired);
            endpoint
                .counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sessions_finished += 1;
        }
    }
}

impl crate::vless_xhttp_client::native_common::NativeReadSession for SessionShared {
    #[cfg(any(test, feature = "test-support"))]
    fn remote54(&self) -> Option<Arc<crate::core_h2_remote54::Script>> {
        self.remote54.clone()
    }
    type Reader = H2ReadTransport;
    fn read_slot(&self) -> &Mutex<crate::vless_xhttp_client::native_common::NativeReadSlot<Self::Reader>> {
        &self.read
    }
    fn read_changed(&self) -> &Notify {
        &self.read_changed
    }
    fn phase(&self) -> &VlessResponsePhase {
        &self.phase
    }
    fn cancellation(&self) -> &XhttpRequestCancellation {
        &self.cancellation
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    fn error(&self, fallback: VlessXhttpClientSessionError) -> VlessXhttpClientSessionError {
        SessionShared::error(self, fallback)
    }
    fn cancel_local(&self) {
        SessionShared::cancel_local(self);
    }
    fn retire(self: &Arc<Self>) {
        SessionShared::retire(self);
    }
    fn schedule(&self, future: AsyncDownlinkFuture<()>) {
        self.tasks.retire(future);
    }
    fn check_runtime(&self) -> io::Result<()> {
        SessionShared::check_runtime(self)
    }
    fn cancelled_io(&self) -> io::Error {
        cancelled_io()
    }
}

impl NativePacketWriteSession for SessionShared {
    type Operation = H2XmuxPacketUpOperation<NativeH2ParentPool>;
    fn check_runtime(&self) -> io::Result<()> {
        SessionShared::check_runtime(self)
    }
    fn cancellation(&self) -> &XhttpRequestCancellation {
        &self.cancellation
    }
    fn progress(&self) -> &Mutex<VlessPayloadProgress> {
        &self.progress
    }
    fn write_busy(&self) -> &Mutex<bool> {
        &self.write
    }
    fn write_changed(&self) -> &Notify {
        &self.write_changed
    }
    fn maximum(&self) -> usize {
        self.maximum
    }
    fn reserve(&self, payload: Vec<u8>) -> Option<Self::Operation> {
        self.logical.as_ref()?.reserve(payload).ok()
    }
    fn note_submitted(&self) {
        self.first_payload_submitted.get_or_init(|| {
            let at = Instant::now();
            #[cfg(any(test, feature = "test-support"))]
            if let Some(qualification) = &self.phase.h2_ack_qualification {
                let mut event = crate::H2AckQualificationEvent::new(
                    crate::H2AckQualificationEventKind::UploadStarted,
                    at,
                );
                "packet_submission".clone_into(&mut event.detail);
                qualification.event(event);
            }
            at
        });
    }
    fn cancel_local(&self) {
        SessionShared::cancel_local(self);
    }
    fn retire(self: &Arc<Self>) {
        SessionShared::retire(self);
    }
    fn schedule(&self, future: AsyncDownlinkFuture<()>) {
        self.tasks.retire(future);
    }
    async fn drive(
        self: Arc<Self>,
        operation: Self::Operation,
        submission: Option<Arc<dyn NativePacketSubmission>>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        crate::xhttp_native_packet::drive_operation_observed(
            operation,
            self.cancellation.clone(),
            self.deadline(),
            Arc::clone(&self.metrics),
            submission,
            PacketObserver,
        )
        .await
    }
}

pub(super) fn add_packet_metrics(total: &mut NativePacketMetrics, value: NativePacketMetrics) {
    total.attempts += value.attempts;
    total.retries += value.retries;
    total.exact_acked += value.exact_acked;
    total.unconfirmed_deliveries += value.unconfirmed_deliveries;
    total.failed_operations += value.failed_operations;
    total.active_operations += value.active_operations;
}

pub(super) fn cancelled_io() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "native H2 session cancelled",
    )
}
pub(super) fn require_runtime(expected: &Handle) -> io::Result<()> {
    if Handle::try_current().is_ok_and(|current| current.id() == expected.id()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native H2 operation requires its owning runtime",
        ))
    }
}

pub enum UploadReadyVlessXhttpH2AsyncSession {
    Packet {
        reader: VlessXhttpH2AsyncReadHalf,
        writer: VlessXhttpH2AsyncPacketWriteHalf,
    },
    Streaming {
        reader: VlessXhttpH2AsyncReadHalf,
        writer: VlessXhttpH2AsyncStreamingWriteHalf,
    },
}

pub struct VlessXhttpH2AsyncReadHalf {
    pub session: Arc<SessionShared>,
}
pub struct VlessXhttpH2AsyncPacketWriteHalf {
    pub session: Arc<SessionShared>,
    pub(super) protocol_id: String,
}
pub struct VlessXhttpH2AsyncStreamingWriteHalf {
    pub(super) session: Arc<SessionShared>,
}

impl Drop for VlessXhttpH2AsyncReadHalf {
    fn drop(&mut self) {
        self.session.retire();
    }
}
impl Drop for VlessXhttpH2AsyncPacketWriteHalf {
    fn drop(&mut self) {
        self.session.retire();
    }
}
impl Drop for VlessXhttpH2AsyncStreamingWriteHalf {
    fn drop(&mut self) {
        if !self.session.upload_ended.load(Ordering::Acquire) {
            self.session.retire();
        }
    }
}

impl VlessXhttpH2AsyncReadHalf {
    /// # Errors
    /// Returns the original response, framing, cancellation or transport failure.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let mut application = if self.session.mode == VlessXhttpClientMode::PacketUp {
            Some(
                self.session
                    .begin_packet_application()
                    .ok_or_else(cancelled_io)?,
            )
        } else {
            None
        };
        let result = crate::vless_xhttp_client::native_common::wait_read(&self.session, Some(output)).await;
        if let Some(application) = &mut application {
            application.finish(result.is_ok());
        }
        if self.session.mode != VlessXhttpClientMode::PacketUp {
            let mut counters = self
                .session
                .stream_metrics
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counters.read_calls += 1;
            if let Ok(count) = result {
                counters.delivered_download_bytes += count as u64;
            }
            drop(counters);
            if let (Some(endpoint), Ok(count)) = (self.session.endpoint.upgrade(), &result) {
                endpoint
                    .counters
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stream_delivered_download_bytes += *count as u64;
            }
        }
        result
    }
}

impl UploadReadyVlessXhttpH2AsyncSession {
    /// Validate the sole VLESS response without sending any application payload.
    ///
    /// # Errors
    /// Retains the original protocol/transport category before local retirement.
    pub async fn wait_response(self) -> Result<Self, VlessXhttpClientSessionError> {
        let session = match &self {
            Self::Packet { reader, .. } | Self::Streaming { reader, .. } => &reader.session,
        };
        let mut application = if session.mode == VlessXhttpClientMode::PacketUp {
            Some(
                session
                    .begin_packet_application()
                    .ok_or(VlessXhttpClientSessionError::Cancelled)?,
            )
        } else {
            None
        };
        let result = crate::vless_xhttp_client::native_common::wait_read(session, None)
            .await
            .map_err(|error| {
                error
                    .get_ref()
                    .and_then(|error| {
                        error.downcast_ref::<crate::vless_xhttp_client::native_common::CapturedNativeReadError>()
                    })
                    .map_or_else(
                        || session.error(VlessXhttpClientSessionError::Vless),
                        crate::vless_xhttp_client::native_common::CapturedNativeReadError::category,
                    )
            });
        if let Some(application) = &mut application {
            application.finish(result.is_ok());
        }
        drop(application);
        result?;
        Ok(self)
    }
}

impl VlessXhttpH2AsyncPacketWriteHalf {
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_response_receipts(&self) -> Vec<NativeH2RequestReceipt> {
        self.session
            .receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// # Errors
    /// Reports the original Packet submission/ACK failure without replay.
    pub async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return crate::vless_xhttp_client::native_common::write_packet(&self.session, input).await;
        }
        let mut application = self.session.begin_packet_application().ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted)
        })?;
        let result = {
            let mut enc = self.session.enc_write.lock().await;
            if let Some(writer) = enc.as_mut() {
                let record_overhead = weneed_vless_encryption::RECORD_HEADER_LEN
                    + weneed_vless_encryption::AEAD_TAG_LEN;
                let max_plain = self
                    .session
                    .maximum
                    .saturating_sub(record_overhead)
                    .clamp(1, weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN);
                let slice = input.get(..input.len().min(max_plain)).unwrap_or(input);
                let (plain_len, wire) =
                    crate::vless_xhttp_client::native_common::seal_native_chunk(writer, slice)?;
                let mut offset = 0_usize;
                let mut send_result = Ok(plain_len);
                while offset < wire.len() {
                    let remaining = wire.get(offset..).unwrap_or(&[]);
                    match crate::vless_xhttp_client::native_common::write_packet(
                        &self.session,
                        remaining,
                    )
                    .await
                    {
                        Ok(0) => {
                            send_result = Err(io::Error::from(io::ErrorKind::WriteZero));
                            break;
                        }
                        Ok(sent) => offset = offset.saturating_add(sent),
                        Err(error) => {
                            send_result = Err(error);
                            break;
                        }
                    }
                }
                send_result
            } else {
                drop(enc);
                crate::vless_xhttp_client::native_common::write_packet(&self.session, input).await
            }
        };
        application.finish(result.is_ok());
        result
    }
    /// Packet-up retains its existing whole-logical-session close.
    ///
    /// # Errors
    /// Returns the first local cleanup failure after its owned requests finish.
    pub async fn close_write(&mut self) -> io::Result<()> {
        self.session.close_normally().await
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn close_session_immediately(&mut self) -> io::Result<()> {
        self.session.close().await
    }
    pub fn abort(&self) {
        self.session.retire();
    }
    /// Returns this packet session's protocol identity.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.protocol_id
    }
    #[must_use]
    pub fn progress(&self) -> VlessPayloadProgress {
        *self
            .session
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[must_use]
    pub fn packet_counters(&self) -> VlessXhttpH2AsyncPacketCounters {
        let value = *self
            .session
            .metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        VlessXhttpH2AsyncPacketCounters {
            attempts: value.attempts,
            retries: value.retries,
            exact_acked: value.exact_acked,
            unconfirmed_deliveries: value.unconfirmed_deliveries,
            failed_operations: value.failed_operations,
            active_operations: value.active_operations,
        }
    }
    #[must_use]
    pub fn first_payload_submitted_at(&self) -> Option<Instant> {
        self.session.first_payload_submitted.get().copied()
    }
}

impl VlessXhttpH2AsyncStreamingWriteHalf {
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_response_receipts(&self) -> Vec<NativeH2RequestReceipt> {
        self.session
            .receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Transfer at most one original bounded chunk to the upload owner.
    ///
    /// # Errors
    /// A failed queue admission submits none of that event; queued bytes are
    /// never reconstructed as a new request.
    #[cfg(not(any(test, feature = "test-support")))]
    pub async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.session.check_runtime()?;
        if input.is_empty() {
            return Ok(0);
        }
        if self.session.cancellation.is_cancelled() {
            return Err(cancelled_io());
        }
        let result = {
            let mut enc = self.session.enc_write.lock().await;
            let mut upload = self.session.upload.lock().await;
            match (enc.as_mut(), upload.as_mut()) {
                (Some(writer), Some(upload)) => {
                    match crate::vless_xhttp_client::native_common::seal_native_chunk(writer, input)
                    {
                        Ok((plain_len, wire)) => {
                            let mut remaining = wire.as_slice();
                            let mut write_err = None;
                            while !remaining.is_empty() {
                                match upload
                                    .write_with_deadline(remaining, self.session.deadline())
                                    .await
                                {
                                    Ok(0) => {
                                        write_err = Some(io::Error::from(io::ErrorKind::WriteZero));
                                        break;
                                    }
                                    Ok(count) => {
                                        remaining = remaining.get(count..).unwrap_or(&[]);
                                    }
                                    Err(error) => {
                                        write_err = Some(error);
                                        break;
                                    }
                                }
                            }
                            match write_err {
                                Some(error) => Err(error),
                                None => Ok(plain_len),
                            }
                        }
                        Err(error) => Err(error),
                    }
                }
                (None, Some(upload)) => {
                    drop(enc);
                    upload
                        .write_with_deadline(input, self.session.deadline())
                        .await
                }
                (_, None) => Err(cancelled_io()),
            }
        };
        let mut counters = self
            .session
            .stream_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counters.write_calls += 1;
        match result.as_ref() {
            Ok(count) => counters.queued_upload_bytes += *count as u64,
            Err(_) => counters.write_failures += 1,
        }
        drop(counters);
        match &result {
            Ok(count) if *count > 0 => {
                self.session
                    .first_payload_submitted
                    .get_or_init(Instant::now);
                if let Some(endpoint) = self.session.endpoint.upgrade() {
                    endpoint
                        .counters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .stream_queued_upload_bytes += *count as u64;
                }
            }
            Err(_) => self.session.retire(),
            Ok(_) => (),
        }
        result
    }
    /// Writes through the original upload owner and records the test observation.
    ///
    /// # Errors
    /// Returns the original runtime, cancellation, upload, or deadline error.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let result = self.remote54_original_write(input).await;
        if let Some(script) = &self.session.remote54 {
            script.operation(self.session.identity, "write", &result);
        }
        result
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) async fn remote54_original_write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.session.check_runtime()?;
        if input.is_empty() {
            return Ok(0);
        }
        if self.session.cancellation.is_cancelled() {
            return Err(cancelled_io());
        }
        let result = {
            let mut enc = self.session.enc_write.lock().await;
            let mut upload = self.session.upload.lock().await;
            match (enc.as_mut(), upload.as_mut()) {
                (Some(writer), Some(upload)) => {
                    match crate::vless_xhttp_client::native_common::seal_native_chunk(writer, input)
                    {
                        Ok((plain_len, wire)) => {
                            let mut remaining = wire.as_slice();
                            let mut write_err = None;
                            while !remaining.is_empty() {
                                match upload
                                    .write_with_deadline(remaining, self.session.deadline())
                                    .await
                                {
                                    Ok(0) => {
                                        write_err = Some(io::Error::from(io::ErrorKind::WriteZero));
                                        break;
                                    }
                                    Ok(count) => {
                                        remaining = remaining.get(count..).unwrap_or(&[]);
                                    }
                                    Err(error) => {
                                        write_err = Some(error);
                                        break;
                                    }
                                }
                            }
                            match write_err {
                                Some(error) => Err(error),
                                None => Ok(plain_len),
                            }
                        }
                        Err(error) => Err(error),
                    }
                }
                (None, Some(upload)) => {
                    drop(enc);
                    upload
                        .write_with_deadline(input, self.session.deadline())
                        .await
                }
                (_, None) => Err(cancelled_io()),
            }
        };
        let mut counters = self
            .session
            .stream_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counters.write_calls += 1;
        match result.as_ref() {
            Ok(count) => counters.queued_upload_bytes += *count as u64,
            Err(_) => counters.write_failures += 1,
        }
        drop(counters);
        match &result {
            Ok(count) if *count > 0 => {
                self.session
                    .first_payload_submitted
                    .get_or_init(Instant::now);
                if let Some(endpoint) = self.session.endpoint.upgrade() {
                    endpoint
                        .counters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .stream_queued_upload_bytes += *count as u64;
                }
            }
            Err(_) => self.session.retire(),
            Ok(_) => (),
        }
        result
    }
    /// Queue the original upload end marker while preserving the receive side.
    /// Success does not assert that the target has observed TCP EOF.
    ///
    /// # Errors
    /// Returns the original upload-owner cancellation/deadline/closure error.
    #[cfg(not(any(test, feature = "test-support")))]
    pub async fn close_write(&mut self) -> io::Result<()> {
        self.session.check_runtime()?;
        if self.session.upload_ended.load(Ordering::Acquire) {
            return Ok(());
        }
        let result = {
            let mut upload = self.session.upload.lock().await;
            match upload.as_mut() {
                Some(upload) => {
                    upload
                        .close_write_with_deadline(self.session.deadline())
                        .await
                }
                None => Err(cancelled_io()),
            }
        };
        if result.is_ok() && !self.session.upload_ended.swap(true, Ordering::AcqRel) {
            self.session
                .stream_metrics
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .queued_upload_end_markers += 1;
            if let Some(endpoint) = self.session.endpoint.upgrade() {
                endpoint
                    .counters
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stream_upload_markers += 1;
            }
        } else if result.is_err() {
            self.session.retire();
        }
        result
    }
    /// Closes the original upload direction and records the test observation.
    ///
    /// # Errors
    /// Returns the original runtime, missing-upload, transport, or deadline error.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn close_write(&mut self) -> io::Result<()> {
        let result = self.remote54_original_close_write().await;
        if let Some(script) = &self.session.remote54 {
            script.operation(self.session.identity, "close_write", &result);
        }
        result
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) async fn remote54_original_close_write(&mut self) -> io::Result<()> {
        self.session.check_runtime()?;
        if self.session.upload_ended.load(Ordering::Acquire) {
            return Ok(());
        }
        let result = {
            let mut upload = self.session.upload.lock().await;
            match upload.as_mut() {
                Some(upload) => {
                    upload
                        .close_write_with_deadline(self.session.deadline())
                        .await
                }
                None => Err(cancelled_io()),
            }
        };
        if result.is_ok() && !self.session.upload_ended.swap(true, Ordering::AcqRel) {
            self.session
                .stream_metrics
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .queued_upload_end_markers += 1;
            if let Some(endpoint) = self.session.endpoint.upgrade() {
                endpoint
                    .counters
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stream_upload_markers += 1;
            }
        } else if result.is_err() {
            self.session.retire();
        }
        result
    }
    /// # Errors
    /// Returns cleanup failure after both directional/request owners retire.
    pub async fn close_session(&mut self) -> io::Result<()> {
        self.session.close().await
    }
    pub fn abort(&self) {
        self.session.retire();
    }
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session.protocol_id.as_deref()
    }
    #[must_use]
    pub fn counters(&self) -> VlessXhttpH2AsyncStreamCounters {
        *self
            .session
            .stream_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[must_use]
    pub fn first_payload_submitted_at(&self) -> Option<Instant> {
        self.session.first_payload_submitted.get().copied()
    }
}

