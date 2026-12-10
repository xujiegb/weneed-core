// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncDownlinkFuture, AsyncDownlinkTasks, AsyncH1Pool, AsyncReliableDownlinkReader,
    AtomicBool,
    CancellationToken, CapturedNativeReadError, Future, H1AckQualificationEvent,
    H1AckQualificationEventKind, H1AckQualificationSession, H1EstablishmentContext,
    H2XmuxOperationError, H2XmuxPacketUpOperation, H2XmuxPacketUpSession, Instant, Mutex,
    NativeIoFailure, NativePacketMetrics, NativePacketSubmission, Notify, Ordering,
    PacketDelivery, Pin, SessionTasks, VlessPayloadProgress, VlessResponsePhase,
    VlessXhttpClientSessionError, XhttpRequestCancellation, drive_operation_observed, io,
    require_runtime,
};
use super::endpoint_ops::cancelled_io;
use super::endpoint_types::{NativeReadSlot, SessionCloseCompletion};

pub struct SessionShared {
    pub(super) diagnostic: Option<Arc<H1EstablishmentContext>>,
    pub(super) logical: H2XmuxPacketUpSession<AsyncH1Pool>,
    pub read: Mutex<NativeReadSlot>,
    pub read_changed: Notify,
    pub(super) write: Mutex<bool>,
    pub(super) write_changed: Notify,
    pub close_result: Mutex<Option<Result<(), NativeIoFailure>>>,
    pub close_changed: Notify,
    pub(super) qualification: Option<H1AckQualificationSession>,
    pub cancellation: XhttpRequestCancellation,
    pub(super) local: CancellationToken,
    pub(super) phase: Arc<VlessResponsePhase>,
    pub(super) identity: u64,
    pub(super) maximum: usize,
    pub(super) metrics: Arc<Mutex<NativePacketMetrics>>,
    pub(super) endpoint_metrics: Arc<Mutex<NativePacketMetrics>>,
    pub(super) metrics_retired: AtomicBool,
    pub(super) retirement_started: AtomicBool,
    pub closed: AtomicBool,
    pub(super) progress: Mutex<VlessPayloadProgress>,
    #[cfg(feature = "experimental-h1-async-socks")]
    pub(super) first_payload_submitted: std::sync::OnceLock<Instant>,
    pub tasks: Arc<SessionTasks>,
}

impl SessionShared {
    pub(super) fn retire(self: &Arc<Self>) {
        if self.retirement_started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.cancel_local();
        self.logical.close();
        let session = Arc::clone(self);
        let completion = SessionCloseCompletion {
            session: Arc::clone(&session),
            completed: false,
        };
        self.tasks.retire(Box::pin(async move {
            let mut completion = completion;
            let result = session
                .close_owned()
                .await
                .map_err(|error| NativeIoFailure::capture(&error));
            *session
                .close_result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
            completion.completed = true;
            session.close_changed.notify_waiters();
        }));
    }

    pub(super) fn cancel_local(&self) {
        let first = !self.local.is_cancelled();
        let invoked = Instant::now();
        self.local.cancel();
        let returned = Instant::now();
        if first && let Some(qualification) = &self.qualification {
            qualification.event(H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationInvoked,
                invoked,
            ));
            qualification.event(H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationReturned,
                returned,
            ));
        }
    }

    pub(super) fn retire_metrics(&self) {
        let mut endpoint = self
            .endpoint_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.metrics_retired.swap(true, Ordering::AcqRel) {
            return;
        }
        let session = *self
            .metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        add_packet_metrics(&mut endpoint, session);
    }

    pub(super) fn check_runtime(&self) -> io::Result<()> {
        require_runtime(&self.tasks.driver.handle)
    }
    pub(super) fn deadline(&self) -> Option<Instant> {
        (!self.phase.validated.load(Ordering::Acquire)).then_some(self.phase.deadline)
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

    pub(super) async fn wait_read(self: &Arc<Self>, output: Option<&mut [u8]>) -> io::Result<usize> {
        crate::vless_xhttp_client::native_common::wait_read(self, output).await
    }

    pub(super) async fn close(self: &Arc<Self>) -> io::Result<()> {
        self.check_runtime()?;
        self.retire();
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
        self.logical.close();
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
            let state = {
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
            if let Some(state) = state {
                break state;
            }
            changed.await;
        };
        let result = match state.as_mut() {
            Some(read) => read.reader.close().await,
            None => Ok(()),
        };
        drop(state);
        self.closed.store(true, Ordering::Release);
        self.read_changed.notify_waiters();
        self.retire_metrics();
        self.tasks.release();
        result
    }
}

impl crate::vless_xhttp_client::native_common::NativeReadSession for SessionShared {
    type Reader = AsyncReliableDownlinkReader;
    fn read_slot(&self) -> &Mutex<NativeReadSlot> {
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
    fn cancelled_io(&self) -> io::Error {
        cancelled_io()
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
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        self.local.cancel();
        self.logical.close();
        self.retire_metrics();
    }
}

/// Upload is committed through the common Packet ACK contract; reading remains
/// gated by the original VLESS response validator until it succeeds.
pub struct UploadReadyVlessXhttpH1AsyncSession {
    pub reader: VlessXhttpH1AsyncReadHalf,
    pub writer: VlessXhttpH1AsyncWriteHalf,
}

pub struct EstablishedVlessXhttpH1AsyncSession {
    pub reader: VlessXhttpH1AsyncReadHalf,
    pub writer: VlessXhttpH1AsyncWriteHalf,
}

pub struct VlessXhttpH1AsyncReadHalf {
    pub session: Arc<SessionShared>,
}
pub struct VlessXhttpH1AsyncWriteHalf {
    pub(super) session: Arc<SessionShared>,
}

impl Drop for VlessXhttpH1AsyncReadHalf {
    fn drop(&mut self) {
        self.session.retire();
    }
}

impl Drop for VlessXhttpH1AsyncWriteHalf {
    fn drop(&mut self) {
        self.session.retire();
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH1AsyncPacketCounters {
    pub attempts: u64,
    pub retries: u64,
    pub exact_acked: u64,
    pub unconfirmed_deliveries: u64,
    pub failed_operations: u64,
    pub active_operations: u64,
}

pub(super) fn add_packet_metrics(total: &mut NativePacketMetrics, value: NativePacketMetrics) {
    total.attempts += value.attempts;
    total.retries += value.retries;
    total.exact_acked += value.exact_acked;
    total.unconfirmed_deliveries += value.unconfirmed_deliveries;
    total.failed_operations += value.failed_operations;
    total.active_operations += value.active_operations;
}

impl crate::vless_xhttp_client::native_common::NativePacketWriteSession for SessionShared {
    type Operation = H2XmuxPacketUpOperation<AsyncH1Pool>;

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
        self.logical.reserve(payload).ok()
    }
    fn note_submitted(&self) {
        #[cfg(feature = "experimental-h1-async-socks")]
        self.first_payload_submitted.get_or_init(Instant::now);
    }
    fn cancel_local(&self) {
        SessionShared::cancel_local(self);
    }
    fn retire(self: &Arc<Self>) {
        SessionShared::retire(self);
    }
    fn schedule(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.tasks.retire(future);
    }
    async fn drive(
        self: Arc<Self>,
        operation: Self::Operation,
        submission: Option<Arc<dyn NativePacketSubmission>>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        std::pin::pin!(drive_operation_observed(
            operation,
            self.cancellation.clone(),
            self.deadline(),
            self.identity,
            Arc::clone(&self.metrics),
            submission,
            self.diagnostic.clone(),
        ))
        .await
    }
}

impl UploadReadyVlessXhttpH1AsyncSession {
    /// Waits for the VLESS response while preserving independently usable
    /// upload semantics through `into_parts`.
    ///
    /// # Errors
    /// Returns the same stable VLESS/transport/cancellation categories.
    pub async fn wait_response(
        self,
    ) -> Result<EstablishedVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.reader
            .session
            .check_runtime()
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        self.reader.session.wait_read(None).await.map_err(|error| {
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<VlessXhttpClientSessionError>())
                .copied()
                .or_else(|| {
                    error
                        .get_ref()
                        .and_then(|error| error.downcast_ref::<CapturedNativeReadError>())
                        .map(CapturedNativeReadError::category)
                })
                .unwrap_or_else(|| {
                    self.reader
                        .session
                        .error(VlessXhttpClientSessionError::Transport)
                })
        })?;
        Ok(EstablishedVlessXhttpH1AsyncSession {
            reader: self.reader,
            writer: self.writer,
        })
    }

    #[must_use]
    pub fn into_parts(self) -> (VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf) {
        (self.reader, self.writer)
    }
}

impl EstablishedVlessXhttpH1AsyncSession {
    #[must_use]
    pub fn into_parts(self) -> (VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf) {
        (self.reader, self.writer)
    }
}

impl VlessXhttpH1AsyncReadHalf {
    /// Cancellation-safe: prefix, frame and reconnect state belong to the
    /// reader, and every delivered byte is committed before returning Ready.
    ///
    /// # Errors
    /// Returns transport, validation, cancellation or recovery failure.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.session.check_runtime()?;
        if output.is_empty() {
            return Ok(0);
        }
        self.session.wait_read(Some(output)).await
    }

    /// # Errors
    /// Returns local reliable-downlink cleanup failure.
    pub async fn close(&mut self) -> io::Result<()> {
        self.session.close().await
    }
    pub fn abort(&self) {
        self.session.retire();
    }
}

impl VlessXhttpH1AsyncWriteHalf {
    #[cfg(feature = "experimental-h1-async-socks")]
    #[must_use]
    pub fn first_payload_submitted_at(&self) -> Option<Instant> {
        self.session.first_payload_submitted.get().copied()
    }

    #[must_use]
    pub fn packet_counters(&self) -> VlessXhttpH1AsyncPacketCounters {
        let value = *self
            .session
            .metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        VlessXhttpH1AsyncPacketCounters {
            attempts: value.attempts,
            retries: value.retries,
            exact_acked: value.exact_acked,
            unconfirmed_deliveries: value.unconfirmed_deliveries,
            failed_operations: value.failed_operations,
            active_operations: value.active_operations,
        }
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        self.session.logical.session_id()
    }

    #[must_use]
    pub fn progress(&self) -> VlessPayloadProgress {
        *self
            .session
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns after one bounded payload packet satisfies the common delivery
    /// contract. Dropping a pending write abandons its original operation and
    /// fails that logical session; an uncertain packet is never reconstructed.
    ///
    /// # Errors
    /// Returns `NotSubmitted` before reservation, or a terminal delivery failure.
    pub async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        crate::vless_xhttp_client::native_common::write_packet(&self.session, input).await
    }

    /// # Errors
    /// Returns the first exact packet delivery failure without replaying it.
    pub async fn write_all(&mut self, mut input: &[u8]) -> io::Result<()> {
        while !input.is_empty() {
            let count = self.write(input).await?;
            input = input.get(count..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// Every successful write already completed its packet; no queued flush.
    ///
    /// # Errors
    /// Returns an error when called on an unrelated runtime.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "Preserves the async write API; exact-ACK writes leave no buffered flush"
    )]
    pub async fn flush(&mut self) -> io::Result<()> {
        self.session.check_runtime()?;
        Ok(())
    }

    /// H1 packet-up's existing half-close ends the whole logical stream and
    /// performs the bounded best-effort reliable Close notification.
    ///
    /// # Errors
    /// Returns local reliable-downlink cleanup failure.
    pub async fn close_write(&mut self) -> io::Result<()> {
        self.session.close().await
    }
    pub fn abort(&self) {
        self.session.retire();
    }
}

