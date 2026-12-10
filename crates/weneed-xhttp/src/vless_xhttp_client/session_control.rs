// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicU64, BTreeMap, CancellationToken, Condvar, Duration, Error,
    H1PacketConnector, H1PacketParentPool, H1ReliableDownlinkReader, H2RequestCancellation,
    H2StreamingUpload, H2StreamingUploadAbort, H2XmuxError, H2XmuxOperationError,
    H2XmuxPacketUpOperation, H2XmuxPacketUpSession, Instant, Int32Range, Mutex, Ordering,
    PacketAckCapability, PacketDelivery, PacketDeliveryMode, PacketParentPool, Read,
    RealityH2PacketParentPool, RealityH2ReliableDownlinkReader, StreamingVlessTransport,
    SystemPacketRequestRandom, VlessTransport, Weak, Write, fmt, io, sample_post_interval,
};
use super::halves_and_transport::{
    PayloadWireEvidence, StreamingResponseControl, VlessResponsePhase,
};

/// Stable target-redacted establishment/runtime categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXhttpClientSessionError {
    Cancelled,
    DeadlineExceeded,
    Transport,
    Vless,
    Internal,
}

impl fmt::Display for VlessXhttpClientSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "VLESS XHTTP session was cancelled",
            Self::DeadlineExceeded => "VLESS XHTTP session deadline exceeded",
            Self::Transport => "VLESS XHTTP transport establishment failed",
            Self::Vless => "VLESS peer rejected the session",
            Self::Internal => "VLESS XHTTP endpoint state is inconsistent",
        })
    }
}

impl Error for VlessXhttpClientSessionError {}

/// Stable endpoint shutdown summary shared by every concurrent waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXhttpParentWorkerJoinError {
    /// The shutdown reporting threshold was exceeded. This never means a
    /// worker was detached: `parent_workers_remaining()` is measured only
    /// after the endpoint has joined every owned worker.
    TimedOut,
    /// At least one owned parent worker panicked before it was joined.
    Panicked,
}

/// Stable packet-up capability observation retained at endpoint shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXhttpPacketAckCapability {
    Unknown,
    Supported,
    LegacyOrMixed,
}

impl From<PacketAckCapability> for VlessXhttpPacketAckCapability {
    fn from(value: PacketAckCapability) -> Self {
        match value {
            PacketAckCapability::Unknown => Self::Unknown,
            PacketAckCapability::Supported => Self::Supported,
            PacketAckCapability::LegacyOrMixed => Self::LegacyOrMixed,
        }
    }
}

/// Stable endpoint shutdown summary shared by every concurrent waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpClientEndpointReport {
    pub(super) h2_control_frames: crate::H2ControlFrameReport,
    pub(super) h2_numeric: crate::H2NumericReport,
    pub(super) xmux_numeric: Option<Result<crate::H2XmuxNumericReport, H2XmuxError>>,
    pub(super) sessions_aborted: usize,
    pub(super) parent_workers_observed: usize,
    pub(super) parent_workers_remaining: usize,
    pub(super) worker_join_error: Option<VlessXhttpParentWorkerJoinError>,
    pub(super) packet_ack_capability: Option<VlessXhttpPacketAckCapability>,
}

impl VlessXhttpClientEndpointReport {
    #[must_use]
    pub const fn h2_numeric(self) -> crate::H2NumericReport {
        self.h2_numeric
    }
    /// None is N/A for streaming; Err preserves unavailable poisoned XMUX state.
    #[must_use]
    pub const fn xmux_numeric(self) -> Option<Result<crate::H2XmuxNumericReport, H2XmuxError>> {
        self.xmux_numeric
    }
    /// Structurally observed plaintext control frames, not h2 acceptance,
    /// peer receipt, or application success. Published after actual worker joins.
    #[must_use]
    pub const fn h2_control_frames(self) -> crate::H2ControlFrameReport {
        self.h2_control_frames
    }

    #[must_use]
    pub const fn sessions_aborted(self) -> usize {
        self.sessions_aborted
    }

    #[must_use]
    /// Return the cumulative number of parent workers admitted during the
    /// endpoint lifetime, including workers reaped before shutdown.
    pub const fn parent_workers_observed(self) -> usize {
        self.parent_workers_observed
    }

    #[must_use]
    /// Return workers left unjoined when the report was published. The current
    /// no-detach contract requires this to be zero even when `TimedOut` is
    /// reported as an overrun.
    pub const fn parent_workers_remaining(self) -> usize {
        self.parent_workers_remaining
    }

    #[must_use]
    pub const fn worker_join_error(self) -> Option<VlessXhttpParentWorkerJoinError> {
        self.worker_join_error
    }

    #[must_use]
    pub const fn packet_ack_capability(self) -> Option<VlessXhttpPacketAckCapability> {
        self.packet_ack_capability
    }
}

pub(super) enum EndpointLifecycle {
    Running,
    ShuttingDown,
    Stopped(Arc<VlessXhttpClientEndpointReport>),
}

pub(super) struct EndpointLifecycleCell {
    pub(super) state: Mutex<EndpointLifecycle>,
    pub(super) changed: Condvar,
}

impl EndpointLifecycleCell {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(EndpointLifecycle::Running),
            changed: Condvar::new(),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(
            &*self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            EndpointLifecycle::Running
        )
    }
}

pub(super) enum VlessXhttpSessionControlKind {
    Streaming {
        upload: H2StreamingUploadAbort,
        response: Arc<StreamingResponseControl>,
    },
    Packet {
        session: Arc<dyn PacketVlessSession>,
        reader: Arc<PacketVlessReaderOwner>,
        cancellation: CancellationToken,
    },
    #[cfg(test)]
    Test { cancellation: CancellationToken },
}

pub struct VlessXhttpSessionControl {
    pub(super) kind: VlessXhttpSessionControlKind,
    pub(super) aborted: AtomicBool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) h2_ack_qualification: Option<crate::H2AckQualificationSession>,
}

impl VlessXhttpSessionControl {
    pub(super) fn abort(&self) {
        self.finish(true);
    }

    pub(super) fn finish(&self, abort_upload: bool) {
        if !self.aborted.swap(true, Ordering::AcqRel) {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(qualification) = &self.h2_ack_qualification {
                qualification.event(crate::H2AckQualificationEvent::new(
                    crate::H2AckQualificationEventKind::CloseInvoked,
                    Instant::now(),
                ));
            }
            match &self.kind {
                VlessXhttpSessionControlKind::Streaming { upload, response } => {
                    response.retire_post();
                    if abort_upload {
                        upload.abort();
                    }
                    response.abort();
                }
                VlessXhttpSessionControlKind::Packet {
                    session,
                    reader,
                    cancellation,
                } => {
                    #[cfg(feature = "experimental-h1-async")]
                    crate::xhttp_h1_close_observation::record("session_cancel_begin");
                    cancellation.cancel();
                    #[cfg(feature = "experimental-h1-async")]
                    crate::xhttp_h1_close_observation::record("session_cancel_end");
                    session.close();
                    #[cfg(feature = "experimental-h1-async")]
                    crate::xhttp_h1_close_observation::record("session_closed");
                    reader.close();
                    #[cfg(feature = "experimental-h1-async")]
                    crate::xhttp_h1_close_observation::record("session_reader_closed");
                }
                #[cfg(test)]
                VlessXhttpSessionControlKind::Test { cancellation } => {
                    cancellation.cancel();
                }
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if let Some(qualification) = &self.h2_ack_qualification {
                qualification.event(crate::H2AckQualificationEvent::new(
                    crate::H2AckQualificationEventKind::SessionFinished,
                    Instant::now(),
                ));
            }
        }
    }
}

impl Drop for VlessXhttpSessionControl {
    fn drop(&mut self) {
        // The streaming writer owns a session lease. Its upload Drop already
        // aborts an unclosed write side; a successful close queued End instead.
        // Last-lease retirement must not overtake that queued End. Explicit
        // abort still takes the unconditional upload cancellation path above.
        self.finish(false);
    }
}

#[derive(Default)]
pub struct VlessXhttpSessionRegistry {
    pub(super) next_id: AtomicU64,
    pub entries: Mutex<BTreeMap<u64, Weak<VlessXhttpSessionControl>>>,
}

impl VlessXhttpSessionRegistry {
    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub fn register(
        self: &Arc<Self>,
        control: Arc<VlessXhttpSessionControl>,
    ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError> {
        let id = self
            .next_id
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Arc::downgrade(&control));
        Ok(Arc::new(VlessXhttpSessionLease {
            id,
            registry: Arc::downgrade(self),
            control,
        }))
    }

    pub(super) fn collect_live(&self) -> Vec<Arc<VlessXhttpSessionControl>> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut live = Vec::with_capacity(entries.len());
        entries.retain(|_, control| match control.upgrade() {
            Some(control) => {
                live.push(control);
                true
            }
            None => false,
        });
        live
    }
}

pub struct VlessXhttpSessionLease {
    pub(super) id: u64,
    pub(super) registry: Weak<VlessXhttpSessionRegistry>,
    pub(super) control: Arc<VlessXhttpSessionControl>,
}

impl Drop for VlessXhttpSessionLease {
    fn drop(&mut self) {
        if let VlessXhttpSessionControlKind::Streaming { response, .. } = &self.control.kind {
            response.retire_post();
        }
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let mut entries = registry
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove = entries
            .get(&self.id)
            .and_then(Weak::upgrade)
            .is_none_or(|registered| Arc::ptr_eq(&registered, &self.control));
        if remove {
            entries.remove(&self.id);
        }
    }
}

pub(super) struct PlainVlessXhttpClientReadHalf {
    pub(super) transport: Box<StreamingVlessTransport>,
    pub(super) _lease: Arc<VlessXhttpSessionLease>,
}

impl Read for PlainVlessXhttpClientReadHalf {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.transport.read(output)
    }
}

pub(super) struct PlainVlessXhttpClientWriteHalf {
    pub(super) upload: H2StreamingUpload,
    pub(super) lease: Arc<VlessXhttpSessionLease>,
    pub(super) evidence: Arc<PayloadWireEvidence>,
    pub(super) response_phase: Arc<VlessResponsePhase>,
}

impl PlainVlessXhttpClientWriteHalf {
    pub(super) fn abort(&self) {
        self.lease.control.abort();
    }
}

impl Write for PlainVlessXhttpClientWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let accepted = self
            .upload
            .write_with_deadline(input, self.response_phase.deadline())?;
        self.evidence
            .accepted
            .fetch_add(accepted, Ordering::Relaxed);
        self.evidence
            .unconfirmed
            .fetch_add(accepted, Ordering::Relaxed);
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.upload.flush()
    }
}

pub const PACKET_WRITE_CHUNK_BYTES: usize = 64 * 1024;

pub trait PacketVlessReader: Read + Send {
    fn finish_establishment(&self);
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn close(&mut self) -> io::Result<()>;
}

impl PacketVlessReader for RealityH2ReliableDownlinkReader {
    fn finish_establishment(&self) {
        RealityH2ReliableDownlinkReader::finish_establishment(self);
    }

    fn close(&mut self) -> io::Result<()> {
        RealityH2ReliableDownlinkReader::close(self)
    }
}

impl PacketVlessReader for H1ReliableDownlinkReader {
    fn finish_establishment(&self) {
        H1ReliableDownlinkReader::finish_establishment(self);
    }

    fn close(&mut self) -> io::Result<()> {
        H1ReliableDownlinkReader::close(self)
    }
}

pub(super) struct PacketVlessReaderOwner {
    pub(super) reader: Mutex<Option<Box<dyn PacketVlessReader>>>,
}

impl PacketVlessReaderOwner {
    pub(super) fn new(reader: Box<dyn PacketVlessReader>) -> Self {
        Self {
            reader: Mutex::new(Some(reader)),
        }
    }

    pub(super) fn read(&self, output: &mut [u8]) -> io::Result<usize> {
        self.reader
            .lock()
            .map_err(|_| io::Error::other("reliable downlink owner is poisoned"))?
            .as_mut()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "reliable downlink is closed")
            })?
            .read(output)
    }

    pub(super) fn close(&self) {
        let reader = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut reader) = reader {
            let _ = reader.close();
        }
    }

    pub(super) fn finish_establishment(&self) {
        if let Some(reader) = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            reader.finish_establishment();
        }
    }
}

pub trait PacketVlessSession: Send + Sync {
    #[cfg(any(
        feature = "experimental-h1-async",
        feature = "experimental-h1-async-client"
    ))]
    fn experimental_h1_session_id(&self) -> Option<&str> {
        None
    }

    fn is_open(&self) -> bool;

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn write_payload(
        &self,
        input: &[u8],
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit>;

    fn close(&self);
}

pub struct PacketPayloadCommit {
    pub accepted: usize,
    pub exact_ack: bool,
}

#[derive(Debug)]
pub struct PacketPayloadNotSubmitted;

impl fmt::Display for PacketPayloadNotSubmitted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("packet payload was not reserved")
    }
}

impl Error for PacketPayloadNotSubmitted {}

pub(super) struct RealityH2PacketVlessSession {
    pub(super) session: Arc<H2XmuxPacketUpSession<RealityH2PacketParentPool>>,
    pub(super) pacing: SyncPacketPacer,
}

impl PacketVlessSession for RealityH2PacketVlessSession {
    fn is_open(&self) -> bool {
        self.session.status().phase() == crate::xhttp_packet_session::PacketUpSessionPhase::Open
    }

    fn write_payload(
        &self,
        input: &[u8],
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit> {
        drive_packet_payload(
            self.session.as_ref(),
            Some(&self.pacing),
            input,
            request_cancellation,
            outer_deadline,
        )
    }

    fn close(&self) {
        self.session.close();
    }
}

pub(super) struct H1PacketVlessSession<C>
where
    C: H1PacketConnector,
{
    pub(super) session: Arc<H2XmuxPacketUpSession<H1PacketParentPool<C>>>,
    pub(super) pacing: SyncPacketPacer,
}

impl<C> PacketVlessSession for H1PacketVlessSession<C>
where
    C: H1PacketConnector,
{
    #[cfg(any(
        feature = "experimental-h1-async",
        feature = "experimental-h1-async-client"
    ))]
    fn experimental_h1_session_id(&self) -> Option<&str> {
        Some(self.session.session_id())
    }

    fn is_open(&self) -> bool {
        self.session.status().phase() == crate::xhttp_packet_session::PacketUpSessionPhase::Open
    }

    fn write_payload(
        &self,
        input: &[u8],
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit> {
        drive_packet_payload(
            self.session.as_ref(),
            Some(&self.pacing),
            input,
            request_cancellation,
            outer_deadline,
        )
    }

    fn close(&self) {
        self.session.close();
    }
}

pub(super) struct PacketVlessXhttpClientReadHalf {
    pub(super) reader: Arc<PacketVlessReaderOwner>,
    pub(super) lease: Arc<VlessXhttpSessionLease>,
}

impl Read for PacketVlessXhttpClientReadHalf {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader.read(output)
    }
}

impl Drop for PacketVlessXhttpClientReadHalf {
    fn drop(&mut self) {
        self.lease.control.abort();
    }
}

pub(super) struct PacketVlessXhttpClientWriteHalf {
    pub(super) session: Arc<dyn PacketVlessSession>,
    pub(super) cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
    pub(super) max_payload_bytes: usize,
    pub(super) lease: Arc<VlessXhttpSessionLease>,
    pub(super) closed: bool,
    pub(super) evidence: Arc<PayloadWireEvidence>,
    pub(super) response_phase: Arc<VlessResponsePhase>,
}

impl PacketVlessXhttpClientWriteHalf {
    pub(super) fn close_all(&mut self) {
        if !self.closed {
            self.closed = true;
            self.lease.control.abort();
        }
    }

    pub(super) fn abort(&self) {
        self.lease.control.abort();
    }

    pub(super) fn ensure_open(&self) -> io::Result<()> {
        ensure_packet_session_open(
            self.session.as_ref(),
            &self.cancellation,
            &self.request_cancellation,
            self.closed,
        )
    }
}

impl Write for PacketVlessXhttpClientWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.ensure_open()?;
        write_packet_payload(
            self.session.as_ref(),
            input,
            self.max_payload_bytes,
            H2RequestCancellation::from_tokens([
                self.cancellation.clone(),
                self.request_cancellation.clone(),
            ]),
            self.response_phase.deadline(),
            Some(&self.evidence),
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        // Packet writes synchronously transfer their accepted bytes; this
        // adapter has no buffered output to flush. The peer's normal EOF may
        // already have released the read owner and closed the session before
        // Encryption flushes during local half-close. That cleanup is still
        // successful; Encryption itself rejects pending or failed records.
        Ok(())
    }
}

pub(super) fn ensure_packet_session_open(
    session: &dyn PacketVlessSession,
    cancellation: &CancellationToken,
    request_cancellation: &CancellationToken,
    locally_closed: bool,
) -> io::Result<()> {
    if locally_closed
        || cancellation.is_cancelled()
        || request_cancellation.is_cancelled()
        || !session.is_open()
    {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "XHTTP packet-up session is closed",
        ))
    } else {
        Ok(())
    }
}

pub(super) fn write_packet_payload(
    session: &dyn PacketVlessSession,
    input: &[u8],
    max_payload_bytes: usize,
    request_cancellation: H2RequestCancellation,
    outer_deadline: Option<Instant>,
    evidence: Option<&PayloadWireEvidence>,
) -> io::Result<usize> {
    let accepted = packet_payload_write_len(input.len(), max_payload_bytes);
    let payload = input.get(..accepted).unwrap_or(input);
    match session.write_payload(payload, request_cancellation, outer_deadline) {
        Ok(commit) => {
            if let Some(evidence) = evidence {
                evidence
                    .accepted
                    .fetch_add(commit.accepted, Ordering::Relaxed);
                if !commit.exact_ack {
                    evidence
                        .unconfirmed
                        .fetch_add(commit.accepted, Ordering::Relaxed);
                }
            }
            Ok(commit.accepted)
        }
        Err(error) => {
            if let Some(evidence) = evidence
                && error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<PacketPayloadNotSubmitted>())
                    .is_none()
            {
                evidence.uncertain.store(true, Ordering::Relaxed);
            }
            Err(error)
        }
    }
}

pub(super) fn drive_packet_payload<P>(
    session: &H2XmuxPacketUpSession<P>,
    pacing: Option<&SyncPacketPacer>,
    input: &[u8],
    request_cancellation: H2RequestCancellation,
    outer_deadline: Option<Instant>,
) -> io::Result<PacketPayloadCommit>
where
    P: PacketParentPool + Send + 'static,
    H2XmuxPacketUpOperation<P>: PacketVlessOperation,
{
    let mut random = SystemPacketRequestRandom::new();
    let pacing = pacing
        .map(|pacer| pacer.reserve(&request_cancellation, outer_deadline, &mut random))
        .transpose()?.flatten();
    let operation = session
        .reserve(input.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted))?;
    let delivery = PacketVlessOperation::drive(
        operation,
        &mut random,
        request_cancellation,
        outer_deadline,
    )
    .map_err(|error| match error {
        H2XmuxOperationError::Xmux(_) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted)
        }
        H2XmuxOperationError::Drive(_) => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "XHTTP packet-up delivery failed",
        ),
    })?;
    if let Some((mut next, interval)) = pacing {
        *next = Some(Instant::now() + interval);
    }
    Ok(PacketPayloadCommit {
        accepted: input.len(),
        exact_ack: delivery.mode() == PacketDeliveryMode::ExactAck,
    })
}

pub(super) struct SyncPacketPacer {
    pub(super) interval: Int32Range,
    pub(super) next: Mutex<Option<Instant>>,
}

impl SyncPacketPacer {
    pub(super) fn new(interval: Int32Range) -> Self {
        Self { interval, next: Mutex::new(None) }
    }

    pub(super) fn reserve(
        &self,
        cancel: &H2RequestCancellation,
        deadline: Option<Instant>,
        random: &mut SystemPacketRequestRandom,
    ) -> io::Result<Option<(std::sync::MutexGuard<'_, Option<Instant>>, Duration)>> {
        if self.interval.to() == 0 {
            return Ok(None);
        }
        let next = self.next.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let now = Instant::now();
            if cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, PacketPayloadNotSubmitted));
            }
            if deadline.is_some_and(|deadline| now >= deadline) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, PacketPayloadNotSubmitted));
            }
            let Some(ready) = next.filter(|ready| *ready > now) else { break; };
            std::thread::sleep((ready - now).min(Duration::from_millis(10)));
        }
        let interval = sample_post_interval(self.interval, random)
            .map_err(|_| io::Error::other(PacketPayloadNotSubmitted))?;
        Ok(Some((next, interval)))
    }
}

pub(super) trait PacketVlessOperation {
    fn drive(
        self,
        random: &mut SystemPacketRequestRandom,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError>;
}

impl PacketVlessOperation for H2XmuxPacketUpOperation<RealityH2PacketParentPool> {
    fn drive(
        self,
        random: &mut SystemPacketRequestRandom,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        self.drive_planned_with_cancellations(random, request_cancellation, outer_deadline)
    }
}

impl<C> PacketVlessOperation for H2XmuxPacketUpOperation<H1PacketParentPool<C>>
where
    C: H1PacketConnector,
{
    fn drive(
        self,
        random: &mut SystemPacketRequestRandom,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        self.drive_planned_with_cancellations(random, request_cancellation, outer_deadline)
    }
}

pub(super) fn packet_payload_write_len(input_len: usize, max_payload_bytes: usize) -> usize {
    input_len.min(max_payload_bytes)
}

impl Drop for PacketVlessXhttpClientWriteHalf {
    fn drop(&mut self) {
        self.close_all();
    }
}

pub(super) enum VlessXhttpTransportReadHalf {
    Streaming(PlainVlessXhttpClientReadHalf),
    Packet(Box<PacketVlessXhttpClientReadHalf>),
}

impl crate::vision_direct::VisionDirectIo for VlessXhttpTransportReadHalf {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        weneed_vision_core::RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Vision cannot bypass the logical XHTTP read carrier",
        ))
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP read half cannot enter Direct write",
        ))
    }
}

impl VlessXhttpTransportReadHalf {
    pub(super) fn finish_establishment(&mut self) {
        match self {
            Self::Streaming(reader) => reader.transport.established = true,
            Self::Packet(reader) => reader.reader.finish_establishment(),
        }
    }
}

impl Read for VlessXhttpTransportReadHalf {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Streaming(reader) => reader.read(output),
            Self::Packet(reader) => reader.read(output),
        }
    }
}

pub(super) enum VlessXhttpTransportWriteHalf {
    Streaming(PlainVlessXhttpClientWriteHalf),
    Packet(PacketVlessXhttpClientWriteHalf),
}

impl crate::vision_direct::VisionDirectIo for VlessXhttpTransportWriteHalf {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        weneed_vision_core::RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP write half cannot enter Direct read",
        ))
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Vision cannot bypass the logical XHTTP write carrier",
        ))
    }
}

impl VlessTransport<VlessXhttpTransportWriteHalf> {
    pub(super) fn closes_whole_session(&self) -> bool {
        let writer = match self {
            Self::Plain(writer) => writer,
            Self::Encrypted(writer) => writer.get_ref(),
        };
        matches!(writer, VlessXhttpTransportWriteHalf::Packet(_))
    }

    pub(super) fn close_write(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(writer) => writer.close_write(),
            Self::Encrypted(writer) => {
                writer.flush()?;
                writer.get_mut().close_write()
            }
        }
    }

    pub(super) fn abort(&self) {
        match self {
            Self::Plain(writer) => writer.abort(),
            Self::Encrypted(writer) => writer.get_ref().abort(),
        }
    }
}

impl VlessXhttpTransportWriteHalf {
    pub(super) fn close_write(&mut self) -> io::Result<()> {
        match self {
            Self::Streaming(writer) => writer
                .upload
                .close_write_with_deadline(writer.response_phase.deadline()),
            Self::Packet(writer) => {
                // Packet-up has no upload-FIN vocabulary. Closing its write
                // side therefore closes this exact logical session instead
                // of inventing an independently half-closed state.
                writer.close_all();
                Ok(())
            }
        }
    }

    pub(super) fn abort(&self) {
        match self {
            Self::Streaming(writer) => writer.abort(),
            Self::Packet(writer) => writer.abort(),
        }
    }
}

impl Write for VlessXhttpTransportWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Streaming(writer) => writer.write(input),
            Self::Packet(writer) => writer.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Streaming(writer) => writer.flush(),
            Self::Packet(writer) => writer.flush(),
        }
    }
}

