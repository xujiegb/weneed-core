// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicUsize, CancellationToken, Error, H2PendingStreamingResponse,
    H2RequestCancellation, H2StreamUpPost, H2StreamingBody, H2StreamingBodyAbort,
    H2StreamingBodyReadCancelled, H2StreamingUpload, Instant, Mutex, Ordering,
    PacketVlessReader, PacketVlessSession, PendingPlainVlessOutbound, Read,
    VisionClientReadHalf, VisionClientWriteHalf, VlessBodyMode, VlessTransport,
    VlessXhttpClientSessionError, VlessXhttpSessionControl, Write, fmt, io, native_streaming,
};
use super::endpoint_h1_establishment::{contextual_vless_error, streaming_open_io_error};
use super::session_control::{
    VlessXhttpSessionControlKind, VlessXhttpTransportReadHalf, VlessXhttpTransportWriteHalf,
    ensure_packet_session_open, write_packet_payload,
};

#[derive(Debug)]
pub(super) struct H2VlessResponseReadCancelled {
    pub(super) original: crate::vless::VlessRuntimeError,
}

impl fmt::Display for H2VlessResponseReadCancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.original, formatter)
    }
}

impl Error for H2VlessResponseReadCancelled {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.original)
    }
}

pub(super) fn exact_vless_response_wire_io(error: &crate::vless::VlessRuntimeError) -> Option<&io::Error> {
    match error {
        crate::vless::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
            weneed_vless_wire::WireError::Io(inner),
        )) => Some(inner),
        _ => None,
    }
}

pub(super) fn bind_h2_vless_response_read_error(
    error: crate::vless::VlessRuntimeError,
    caller: &CancellationToken,
) -> io::Error {
    if exact_vless_response_wire_io(&error)
        .is_some_and(|inner| h2_response_wire_read_was_cancelled(inner, caller))
    {
        // This consuming gate transition is the only binding boundary. Keep
        // the entire typed error; never unwrap arbitrary sources or reobserve tokens.
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            H2VlessResponseReadCancelled { original: error },
        )
    } else {
        io::Error::new(io::ErrorKind::ConnectionAborted, error)
    }
}

pub(super) fn h2_streaming_body_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    H2StreamingBodyReadCancelled::from_error(error)
        .is_some_and(|cancelled| cancelled.was_cancelled_by(caller))
}

pub(super) fn h2_response_wire_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    h2_streaming_body_read_was_cancelled(error, caller)
        || crate::xhttp_reliable_downlink::h2_caller_read_was_cancelled(error, caller)
}

#[must_use]
pub fn h2_vless_response_caller_read_was_cancelled(
    error: &io::Error,
    caller: &CancellationToken,
) -> bool {
    h2_streaming_body_read_was_cancelled(error, caller)
        || error
            .get_ref()
            .and_then(|source| source.downcast_ref::<H2VlessResponseReadCancelled>())
            .and_then(|bound| exact_vless_response_wire_io(&bound.original))
            .is_some_and(|inner| h2_response_wire_read_was_cancelled(inner, caller))
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn bind_h2_vless_response_read_error_for_test(
    error: crate::vless::VlessRuntimeError,
    caller: &CancellationToken,
) -> io::Error {
    bind_h2_vless_response_read_error(error, caller)
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
pub(super) fn observe_h2_vless_response_branch(
    phase: &VlessResponsePhase,
    branch: &'static str,
    error: Option<&crate::vless::VlessRuntimeError>,
) {
    struct LimitedDebug(String);
    impl fmt::Write for LimitedDebug {
        fn write_str(&mut self, value: &str) -> fmt::Result {
            let remaining = 1024 - self.0.len();
            let mut end = remaining.min(value.len());
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            self.0.push_str(&value[..end]);
            if end < value.len() {
                Err(fmt::Error)
            } else {
                Ok(())
            }
        }
    }
    let Some(session) = &phase.h2_ack_qualification else {
        return;
    };
    let mut detail = LimitedDebug(String::new());
    let complete = fmt::write(&mut detail, format_args!("{error:?}")).is_ok();
    eprintln!(
        "H2_VLESS_RESPONSE_BRANCH|sequence={}|branch={branch}|typed_debug_complete={complete}|typed_debug={}",
        session.qualification_sequence(),
        detail.0
    );
}

pub(super) struct VlessResponseReadGate {
    pub(super) pending: Option<PendingPlainVlessOutbound<VlessXhttpTransportReadHalf>>,
    pub(super) reader: Option<VlessTransport<VlessXhttpTransportReadHalf>>,
    pub(super) abort: VlessXhttpClientSessionAbort,
    pub(super) deadline: Instant,
    pub(super) endpoint_cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
    pub(super) phase: Arc<VlessResponsePhase>,
}

impl crate::vision_direct::VisionDirectIo for VlessResponseReadGate {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if let Some(reader) = &self.reader {
            reader.direct_capability()
        } else if let Some(pending) = &self.pending {
            pending.direct_capability()
        } else {
            weneed_vision_core::RawBypassCapability::Unavailable
        }
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.reader
            .as_mut()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Vision Direct requires a validated VLESS response",
                )
            })?
            .enter_direct_read()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "VLESS response read gate cannot enter Direct write",
        ))
    }
}

pub(crate) struct VlessResponsePhase {
    pub(super) deadline: Instant,
    pub(super) validated: AtomicBool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) h2_ack_qualification: Option<crate::H2AckQualificationSession>,
}

impl VlessResponsePhase {
    pub(super) fn mark_validated(&self) {
        self.validated.store(true, Ordering::Release);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(qualification) = &self.h2_ack_qualification {
            let at = Instant::now();
            qualification.event(crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::VlessResponseReady,
                at,
            ));
            qualification.mark_ready(at);
        }
    }
    pub(super) fn deadline(&self) -> Option<Instant> {
        (!self.validated.load(Ordering::Acquire)).then_some(self.deadline)
    }
}

impl VlessResponseReadGate {
    pub(super) fn validate_response(&mut self) -> io::Result<()> {
        if self.reader.is_some() {
            return Ok(());
        }
        let Some(pending) = self.pending.take() else {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "VLESS response is terminal",
            ));
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(qualification) = &self.phase.h2_ack_qualification {
            qualification.test_note_vless_response_read_entered(Instant::now());
        }
        let result = pending.read_response();
        match result {
            Ok(established) => {
                if self.endpoint_cancellation.is_cancelled()
                    || self.request_cancellation.is_cancelled()
                    || self.abort.control.aborted.load(Ordering::Acquire)
                    || Instant::now() >= self.deadline
                {
                    self.abort.abort();
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    observe_h2_vless_response_branch(&self.phase, "success_context_expired", None);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "VLESS response context expired",
                    ));
                }
                if let VlessXhttpSessionControlKind::Streaming { response, .. } = &self.abort.control.kind
                    && response.stream_up_post.is_some()
                {
                    if let Err(error) = response.check_post() {
                        self.abort.abort();
                        return Err(error);
                    }
                    crate::h2_diag_observe::note_lifecycle_event("stream_up:get_vless_ready", || {
                        "response=validated".to_owned()
                    });
                }
                let mut reader = established.into_inner();
                reader.get_mut().finish_establishment();
                self.phase.mark_validated();
                self.reader = Some(reader);
                Ok(())
            }
            Err(error) => {
                self.abort.abort();
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                observe_h2_vless_response_branch(
                    &self.phase,
                    "pending_read_response_error",
                    Some(&error),
                );
                // Keep the typed wire/addons cause while presenting a terminal
                // I/O error: relay must not retry a consumed response prefix.
                Err(bind_h2_vless_response_read_error(
                    error,
                    &self.request_cancellation,
                ))
            }
        }
    }
}

impl Read for VlessResponseReadGate {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        self.validate_response()?;
        self.reader
            .as_mut()
            .ok_or_else(|| io::Error::other("validated VLESS response missing reader"))?
            .read(output)
    }
}

impl Drop for VlessResponseReadGate {
    fn drop(&mut self) {
        if self.reader.is_none() {
            self.abort.abort();
        }
    }
}

pub(super) enum VlessXhttpClientReadHalfKind {
    Plain(Box<VlessResponseReadGate>),
    Vision(Box<VisionClientReadHalf<VlessResponseReadGate>>),
}

/// Read direction of one established Plain or Vision VLESS/XHTTP session.
pub struct VlessXhttpClientReadHalf {
    pub(super) inner: VlessXhttpClientReadHalfKind,
}

impl VlessXhttpClientReadHalf {
    pub(super) fn validate_response(&mut self) -> io::Result<()> {
        match &mut self.inner {
            VlessXhttpClientReadHalfKind::Plain(reader) => reader.validate_response(),
            VlessXhttpClientReadHalfKind::Vision(reader) => reader.inner_mut().validate_response(),
        }
    }
}

impl Read for VlessXhttpClientReadHalf {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            VlessXhttpClientReadHalfKind::Plain(reader) => reader.read(output),
            VlessXhttpClientReadHalfKind::Vision(reader) => reader.read(output),
        }
    }
}

pub(super) enum VlessXhttpClientWriteHalfKind {
    Plain(VlessTransport<VlessXhttpTransportWriteHalf>),
    Vision(Box<VisionClientWriteHalf<VlessTransport<VlessXhttpTransportWriteHalf>>>),
}

/// Application-byte facts accumulated by one upload owner. Submitted bytes
/// were accepted by Write; acknowledged bytes have exact packet ACKs for all
/// their wire records. Uncertain bytes are terminal and must never be replayed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessPayloadProgress {
    pub(super) submitted: usize,
    pub(super) acknowledged: usize,
    pub(super) uncertain: usize,
}

impl VlessPayloadProgress {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn for_test(submitted: usize, acknowledged: usize, uncertain: usize) -> Self {
        Self {
            submitted,
            acknowledged,
            uncertain,
        }
    }

    #[must_use]
    pub const fn submitted(self) -> usize {
        self.submitted
    }
    #[must_use]
    pub const fn acknowledged(self) -> usize {
        self.acknowledged
    }
    #[must_use]
    pub const fn uncertain(self) -> usize {
        self.uncertain
    }
}

/// Ownership of the application bytes supplied to a failed Write call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessPayloadDisposition {
    /// This call handed no bytes or uncertain request to the transport.
    NotSubmitted,
    /// A wire prefix or packet attempt may have reached the peer.
    Uncertain,
}

/// Target-redacted terminal failure retained as the source of an I/O error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessPayloadWriteFailure {
    pub(super) kind: io::ErrorKind,
    pub(super) offered: usize,
    pub(super) unsubmitted: usize,
    pub(super) disposition: VlessPayloadDisposition,
    pub(super) progress: VlessPayloadProgress,
}

impl VlessPayloadWriteFailure {
    #[must_use]
    pub const fn kind(self) -> io::ErrorKind {
        self.kind
    }
    #[must_use]
    pub const fn offered(self) -> usize {
        self.offered
    }
    #[must_use]
    pub const fn unsubmitted(self) -> usize {
        self.unsubmitted
    }
    #[must_use]
    pub const fn disposition(self) -> VlessPayloadDisposition {
        self.disposition
    }
    #[must_use]
    pub const fn progress(self) -> VlessPayloadProgress {
        self.progress
    }
}

impl fmt::Display for VlessPayloadWriteFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "VLESS payload write failed: {:?}, {:?}, offered={}, submitted={}, acknowledged={}, uncertain={}",
            self.kind,
            self.disposition,
            self.offered,
            self.progress.submitted,
            self.progress.acknowledged,
            self.progress.uncertain
        )
    }
}

impl Error for VlessPayloadWriteFailure {}

#[derive(Default)]
pub(super) struct PayloadWireEvidence {
    pub(super) accepted: AtomicUsize,
    pub(super) unconfirmed: AtomicUsize,
    pub(super) uncertain: AtomicBool,
}

/// Write direction of one established Plain or Vision VLESS/XHTTP session.
pub struct VlessXhttpClientWriteHalf {
    pub(super) inner: VlessXhttpClientWriteHalfKind,
    pub(super) evidence: Arc<PayloadWireEvidence>,
    pub(super) progress: VlessPayloadProgress,
    pub(super) failed: bool,
}

impl VlessXhttpClientWriteHalf {
    #[must_use]
    pub fn closes_whole_session(&self) -> bool {
        match &self.inner {
            VlessXhttpClientWriteHalfKind::Plain(writer) => writer.closes_whole_session(),
            VlessXhttpClientWriteHalfKind::Vision(writer) => writer.inner().closes_whole_session(),
        }
    }

    /// Actual H1 packet-up identity; unavailable for other transport/body modes.
    #[cfg(any(
        feature = "experimental-h1-async",
        feature = "experimental-h1-async-client"
    ))]
    #[must_use]
    pub fn experimental_h1_session_id(&self) -> Option<&str> {
        match &self.inner {
            VlessXhttpClientWriteHalfKind::Plain(VlessTransport::Plain(
                VlessXhttpTransportWriteHalf::Packet(writer),
            )) => writer.session.experimental_h1_session_id(),
            _ => None,
        }
    }

    #[must_use]
    pub const fn payload_progress(&self) -> VlessPayloadProgress {
        self.progress
    }

    pub(super) fn attempted_plaintext_limit(&self, offered: usize) -> usize {
        match &self.inner {
            VlessXhttpClientWriteHalfKind::Plain(VlessTransport::Plain(
                VlessXhttpTransportWriteHalf::Packet(writer),
            )) => offered.min(writer.max_payload_bytes),
            VlessXhttpClientWriteHalfKind::Plain(VlessTransport::Encrypted(_)) => {
                offered.min(weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN)
            }
            // Vision may switch to transparent forwarding. Without exposing
            // its framing state, the entire offered range remains possible.
            VlessXhttpClientWriteHalfKind::Vision(_)
            | VlessXhttpClientWriteHalfKind::Plain(VlessTransport::Plain(
                VlessXhttpTransportWriteHalf::Streaming(_),
            )) => offered,
        }
    }

    /// Ends the streaming upload direction after committing all Vision
    /// frames. Packet-up closes the exact logical session because its frozen
    /// wire vocabulary has no independent upload-FIN.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when pending Vision output cannot commit or the
    /// streaming upload can no longer accept its terminal end marker.
    pub fn close_write(&mut self) -> io::Result<()> {
        match &mut self.inner {
            VlessXhttpClientWriteHalfKind::Plain(writer) => writer.close_write(),
            VlessXhttpClientWriteHalfKind::Vision(writer) => {
                writer.flush()?;
                writer.inner_mut().close_write()
            }
        }
    }

    /// Aborts both logical directions without cancelling unrelated sessions.
    pub fn abort(&self) {
        match &self.inner {
            VlessXhttpClientWriteHalfKind::Plain(writer) => writer.abort(),
            VlessXhttpClientWriteHalfKind::Vision(writer) => writer.inner().abort(),
        }
    }
}

impl Write for VlessXhttpClientWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let accepted_before = self.evidence.accepted.load(Ordering::Relaxed);
        let attempted = self.attempted_plaintext_limit(input.len());
        let unconfirmed_before = self.evidence.unconfirmed.load(Ordering::Relaxed);
        let result = if self.failed {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VLESS payload owner is terminal",
            ))
        } else {
            match &mut self.inner {
                VlessXhttpClientWriteHalfKind::Plain(writer) => writer.write(input),
                VlessXhttpClientWriteHalfKind::Vision(writer) => writer.write(input),
            }
        };
        match result {
            Ok(accepted) => {
                self.progress.submitted = self.progress.submitted.saturating_add(accepted);
                if self.evidence.accepted.load(Ordering::Relaxed) > accepted_before
                    && self.evidence.unconfirmed.load(Ordering::Relaxed) == unconfirmed_before
                {
                    self.progress.acknowledged =
                        self.progress.acknowledged.saturating_add(accepted);
                }
                Ok(accepted)
            }
            Err(error) => {
                let uncertain = !self.failed
                    && (self.evidence.accepted.load(Ordering::Relaxed) > accepted_before
                        || self.evidence.uncertain.load(Ordering::Relaxed));
                if uncertain {
                    self.progress.uncertain = self.progress.uncertain.saturating_add(attempted);
                }
                self.failed = true;
                self.abort();
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    VlessPayloadWriteFailure {
                        kind: error.kind(),
                        offered: input.len(),
                        unsubmitted: if uncertain {
                            input.len() - attempted
                        } else {
                            input.len()
                        },
                        progress: self.progress,
                        disposition: if uncertain {
                            VlessPayloadDisposition::Uncertain
                        } else {
                            VlessPayloadDisposition::NotSubmitted
                        },
                    },
                ))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            VlessXhttpClientWriteHalfKind::Plain(writer) => writer.flush(),
            VlessXhttpClientWriteHalfKind::Vision(writer) => writer.flush(),
        }
    }
}

/// Cloneable cancellation authority for exactly one established logical
/// VLESS/XHTTP session.
#[derive(Clone)]
pub struct VlessXhttpClientSessionAbort {
    pub(super) control: Arc<VlessXhttpSessionControl>,
}

impl VlessXhttpClientSessionAbort {
    /// Abort both directions of this logical session without cancelling a
    /// shared physical parent or any unrelated session.
    pub fn abort(&self) {
        self.control.abort();
    }
}

impl fmt::Debug for VlessXhttpClientSessionAbort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessXhttpClientSessionAbort")
            .finish_non_exhaustive()
    }
}

/// VLESS response-committed logical stream with independent transport
/// directions.
pub struct EstablishedVlessXhttpClientSession {
    pub(super) reader: VlessXhttpClientReadHalf,
    pub(super) writer: VlessXhttpClientWriteHalf,
    pub(super) abort: VlessXhttpClientSessionAbort,
    pub(super) body_mode: VlessBodyMode,
}

impl EstablishedVlessXhttpClientSession {
    #[must_use]
    pub const fn body_mode(&self) -> VlessBodyMode {
        self.body_mode
    }

    /// Return a cancellation authority scoped to this logical session.
    #[must_use]
    pub fn abort_handle(&self) -> VlessXhttpClientSessionAbort {
        self.abort.clone()
    }

    #[must_use]
    pub fn into_parts(self) -> (VlessXhttpClientReadHalf, VlessXhttpClientWriteHalf) {
        (self.reader, self.writer)
    }
}

impl fmt::Debug for EstablishedVlessXhttpClientSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EstablishedVlessXhttpClientSession")
            .field("body_mode", &self.body_mode)
            .finish_non_exhaustive()
    }
}

/// Request-committed logical session whose upload is usable immediately.
/// Its reader validates the VLESS response before exposing application bytes.
pub struct UploadReadyVlessXhttpClientSession {
    pub(super) reader: VlessXhttpClientReadHalf,
    pub(super) writer: VlessXhttpClientWriteHalf,
    pub(super) abort: VlessXhttpClientSessionAbort,
    pub(super) body_mode: VlessBodyMode,
    pub(super) deadline: Instant,
    pub(super) endpoint_cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
}

impl UploadReadyVlessXhttpClientSession {
    #[cfg(feature = "experimental-h1-async-client")]
    #[must_use]
    pub fn experimental_h1_session_id(&self) -> Option<&str> {
        self.writer.experimental_h1_session_id()
    }

    #[must_use]
    pub const fn body_mode(&self) -> VlessBodyMode {
        self.body_mode
    }

    #[must_use]
    pub fn abort_handle(&self) -> VlessXhttpClientSessionAbort {
        self.abort.clone()
    }

    #[must_use]
    pub fn into_parts(self) -> (VlessXhttpClientReadHalf, VlessXhttpClientWriteHalf) {
        (self.reader, self.writer)
    }

    /// Validates the sole response without sending or replaying any payload.
    ///
    /// # Errors
    ///
    /// Returns a terminal response, cancellation, or deadline failure. A caller
    /// that already replied SOCKS success must close, never send another reply.
    pub fn wait_response(
        mut self,
    ) -> Result<EstablishedVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.reader.validate_response().map_err(|_| {
            contextual_vless_error(
                &self.endpoint_cancellation,
                &self.request_cancellation,
                self.deadline,
            )
        })?;
        Ok(EstablishedVlessXhttpClientSession {
            reader: self.reader,
            writer: self.writer,
            abort: self.abort,
            body_mode: self.body_mode,
        })
    }
}

impl fmt::Debug for UploadReadyVlessXhttpClientSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UploadReadyVlessXhttpClientSession")
            .field("body_mode", &self.body_mode)
            .finish_non_exhaustive()
    }
}

pub(super) enum StreamingResponseState {
    Pending(Option<H2PendingStreamingResponse>),
    Body(H2StreamingBody),
    Failed,
}

#[derive(Default)]
pub(super) struct StreamingResponseControl {
    pub(super) _native_lease: Option<native_streaming::StreamLease>,
    pub(super) cancellation: CancellationToken,
    pub(super) body: Mutex<Option<H2StreamingBodyAbort>>,
    pub(super) stream_up_post: Option<Arc<H2StreamUpPost>>,
}

impl StreamingResponseControl {
    pub(super) fn abort(&self) {
        self.cancellation.cancel();
        if let Some(body) = self.body
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            body.abort();
        }
    }

    pub(super) fn retire_post(&self) {
        if let Some(post) = &self.stream_up_post {
            post.retire();
        }
    }

    pub(super) fn install(&self, body: H2StreamingBodyAbort) {
        let mut slot = self
            .body
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.cancellation.is_cancelled() {
            body.abort();
        }
        *slot = Some(body);
    }

    pub(super) fn check_post(&self) -> io::Result<()> {
        self.stream_up_post
            .as_deref()
            .map_or(Ok(()), H2StreamUpPost::check)
    }

    pub(super) fn new(
        cancellation: CancellationToken,
        stream_up_post: Option<Arc<H2StreamUpPost>>,
        native_lease: Option<native_streaming::StreamLease>,
    ) -> Self {
        Self {
            _native_lease: native_lease,
            cancellation,
            body: Mutex::new(None),
            stream_up_post,
        }
    }

    pub(super) fn post_failure_signal(&self) -> &CancellationToken {
        self.stream_up_post
            .as_deref()
            .map_or(&self.cancellation, H2StreamUpPost::failure_signal)
    }
}

pub struct StreamingVlessTransport {
    pub(super) upload: Option<H2StreamingUpload>,
    pub(super) response: StreamingResponseState,
    pub(super) endpoint_cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
    pub(super) establishment_deadline: Instant,
    pub(super) response_control: Arc<StreamingResponseControl>,
    pub(super) established: bool,
}

impl StreamingVlessTransport {
    pub(super) fn new(
        upload: H2StreamingUpload,
        response: H2PendingStreamingResponse,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        establishment_deadline: Instant,
        response_control: StreamingResponseControl,
    ) -> Box<Self> {
        Box::new(Self {
            upload: Some(upload),
            response: StreamingResponseState::Pending(Some(response)),
            endpoint_cancellation,
            request_cancellation,
            establishment_deadline,
            response_control: Arc::new(response_control),
            established: false,
        })
    }

    pub(super) fn into_parts(mut self: Box<Self>) -> Result<(Box<Self>, H2StreamingUpload), io::Error> {
        let upload = self
            .upload
            .take()
            .ok_or_else(|| io::Error::other("VLESS upload owner is unavailable"))?;
        Ok((self, upload))
    }

    pub(super) fn install_response(&mut self) -> io::Result<()> {
        let pending = match &mut self.response {
            StreamingResponseState::Pending(pending) => pending
                .take()
                .ok_or_else(|| io::Error::other("XHTTP response owner is unavailable"))?,
            StreamingResponseState::Body(_) => return Ok(()),
            StreamingResponseState::Failed => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "XHTTP response is terminal",
                ));
            }
        };
        let response = match pending.wait_with_context(
            self.establishment_deadline,
            &[
                &self.endpoint_cancellation,
                &self.request_cancellation,
                &self.response_control.cancellation,
                self.response_control.post_failure_signal(),
            ],
        ) {
            Ok(response) => response,
            Err(error) => {
                self.response = StreamingResponseState::Failed;
                return Err(streaming_open_io_error(error));
            }
        };
        if response.status() != 200 {
            self.response = StreamingResponseState::Failed;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "XHTTP peer returned a non-success status",
            ));
        }
        let body = response.into_body();
        self.response_control.install(body.abort_handle());
        self.response = StreamingResponseState::Body(body);
        Ok(())
    }
}

impl Read for StreamingVlessTransport {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.response_control.check_post()?;
        if let Err(error) = self.install_response() {
            self.response_control.check_post()?;
            return Err(error);
        }
        let StreamingResponseState::Body(body) = &mut self.response else {
            return Err(io::Error::other("XHTTP response state is inconsistent"));
        };
        let result = body.read_with_cancellations(
            output,
            (!self.established).then_some(self.establishment_deadline),
            &[
                &self.endpoint_cancellation,
                &self.request_cancellation,
                &self.response_control.cancellation,
                self.response_control.post_failure_signal(),
            ],
        );
        // A POST failure can wake a parked GET. Report its original cause
        // while preserving bytes already copied into the caller's buffer.
        if matches!(result, Ok(0) | Err(_)) {
            self.response_control.check_post()?;
        }
        result.map_err(|error| {
            if let Some(cancelled) = H2StreamingBodyReadCancelled::from_error(&error) {
                // This is terminal for the VLESS read. Keep the token selected
                // by the H2 body while changing the kind seen by retry logic.
                io::Error::new(io::ErrorKind::ConnectionAborted, cancelled.clone())
            } else {
                error
            }
        })
    }
}

impl Drop for StreamingVlessTransport {
    fn drop(&mut self) {
        self.response_control.abort();
        if self.upload.is_some() {
            self.response_control.retire_post();
        }
    }
}

impl Write for StreamingVlessTransport {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.upload
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload is absent"))?
            .write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.upload
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload is absent"))?
            .flush()
    }
}

pub struct PacketVlessTransport {
    pub reader: Option<Box<dyn PacketVlessReader>>,
    pub session: Arc<dyn PacketVlessSession>,
    pub cancellation: CancellationToken,
    pub request_cancellation: CancellationToken,
    pub max_payload_bytes: usize,
    pub establishment_deadline: Instant,
    pub transferred: bool,
}

impl PacketVlessTransport {
    pub(super) fn into_parts(mut self) -> Result<PacketVlessTransportParts, io::Error> {
        let reader = self
            .reader
            .take()
            .ok_or_else(|| io::Error::other("reliable downlink owner is unavailable"))?;
        self.transferred = true;
        Ok(PacketVlessTransportParts {
            reader,
            session: Arc::clone(&self.session),
            cancellation: self.cancellation.clone(),
            request_cancellation: self.request_cancellation.clone(),
            max_payload_bytes: self.max_payload_bytes,
        })
    }
}

impl Drop for PacketVlessTransport {
    fn drop(&mut self) {
        if self.transferred {
            return;
        }
        self.cancellation.cancel();
        self.session.close();
        if let Some(mut reader) = self.reader.take() {
            let _ = reader.close();
        }
    }
}

impl Read for PacketVlessTransport {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader
            .as_mut()
            .ok_or_else(|| io::Error::other("reliable downlink owner is unavailable"))?
            .read(output)
    }
}

impl Write for PacketVlessTransport {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        ensure_packet_session_open(
            self.session.as_ref(),
            &self.cancellation,
            &self.request_cancellation,
            false,
        )?;
        write_packet_payload(
            self.session.as_ref(),
            input,
            self.max_payload_bytes,
            H2RequestCancellation::from_tokens([
                self.cancellation.clone(),
                self.request_cancellation.clone(),
            ]),
            Some(self.establishment_deadline),
            None,
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        ensure_packet_session_open(
            self.session.as_ref(),
            &self.cancellation,
            &self.request_cancellation,
            false,
        )
    }
}

pub enum VlessXhttpTransport {
    Streaming(Box<StreamingVlessTransport>),
    Packet(Box<PacketVlessTransport>),
}

pub(super) struct PacketVlessTransportParts {
    pub(super) reader: Box<dyn PacketVlessReader>,
    pub(super) session: Arc<dyn PacketVlessSession>,
    pub(super) cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
    pub(super) max_payload_bytes: usize,
}

pub(super) enum VlessXhttpTransportParts {
    Streaming {
        reader: Box<StreamingVlessTransport>,
        upload: H2StreamingUpload,
    },
    Packet(Box<PacketVlessTransportParts>),
}

impl VlessXhttpTransport {
    pub(super) fn into_parts(self) -> Result<VlessXhttpTransportParts, io::Error> {
        match self {
            Self::Streaming(transport) => {
                let (reader, upload) = transport.into_parts()?;
                Ok(VlessXhttpTransportParts::Streaming { reader, upload })
            }
            Self::Packet(transport) => Ok(VlessXhttpTransportParts::Packet(Box::new(
                transport.into_parts()?,
            ))),
        }
    }
}

impl Read for VlessXhttpTransport {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Streaming(transport) => transport.read(output),
            Self::Packet(transport) => transport.read(output),
        }
    }
}

impl Write for VlessXhttpTransport {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Streaming(transport) => transport.write(input),
            Self::Packet(transport) => transport.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Streaming(transport) => transport.flush(),
            Self::Packet(transport) => transport.flush(),
        }
    }
}

