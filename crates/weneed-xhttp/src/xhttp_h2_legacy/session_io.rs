// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, Buf, Bytes, CancellationToken, H1ServerStreamEvent, Ordering, Read,
    SocketAddr, Write, XhttpH2UnifiedUploadReader, io, mpsc, std_mpsc, watch,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{OwnedFaultProof, remote_probe};
#[cfg(any(test, feature = "test-support"))]
use super::{FirstCancellation, PeerResetProof, XhttpSessionRegistry, bound_io};
use super::wire_and_close::{LegacyDownlinkReceiver, LegacyDownlinkSender, LegacyUploadSender};
#[cfg(any(test, feature = "test-support"))]
use super::wire_and_close::TestChannelClose;

#[derive(Clone, Debug)]
pub struct LegacySessionControl {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) window_probe: Option<Arc<crate::xhttp_h2_parent::window_probe::Probe>>,
    pub(super) cancellation: CancellationToken,
    pub(super) cancellation_signal: watch::Sender<bool>,
    pub(super) error_termination: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) test_first_cancel: Arc<FirstCancellation>,
}

impl Default for LegacySessionControl {
    fn default() -> Self {
        Self::new()
    }
}

impl LegacySessionControl {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    #[must_use]
    pub fn registry_close_source84(&self) -> Option<OwnedFaultProof> {
        remote_probe::current_cancel(self.test_identity())
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    #[must_use]
    pub fn registry_close_peer_source90(&self) -> Option<PeerResetProof> {
        crate::core_remote_remaining_probe::current_peer_close(self.test_identity())
    }
    // Called only immediately after the original cancelled().await returned.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn with_observed_registry_cancel84<T>(&self, action: impl FnOnce() -> T) -> T {
        let owner = self.test_identity();
        let cancellation_proof = self.owned_cancelled();
        let peer = self.test_first_cancel.at_cancelled_branch();
        crate::core_remote_remaining_probe::with_peer_close(owner, peer, || {
            remote_probe::with_local_cancel(owner, cancellation_proof, action)
        })
    }
    #[must_use]
    pub fn new() -> Self {
        let (cancellation_signal, _receiver) = watch::channel(false);
        Self {
            cancellation: CancellationToken::new(),
            cancellation_signal,
            error_termination: Arc::new(AtomicBool::new(false)),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            window_probe: None,
            #[cfg(any(test, feature = "test-support"))]
            test_first_cancel: Arc::default(),
        }
    }

    pub fn cancel(&self) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.test_cancel_from(None);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.cancellation.cancel();
            self.cancellation_signal.send_replace(true);
        }
    }

    /// Marks this legacy session as error-terminated: later cancellation- or
    /// channel-close-driven wire endings reset the affected streams instead
    /// of sending the graceful empty DATA + `END_STREAM` used for normal
    /// end-of-stream. Set only on direction failure observed before any
    /// shutdown; normal FIN, caller cancellation and shutdown teardown keep
    /// the graceful mapping.
    pub fn mark_error_termination(&self) {
        self.error_termination.store(true, Ordering::SeqCst);
    }

    pub fn cancel_with_error(&self) {
        self.mark_error_termination();
        self.cancel();
    }

    #[must_use]
    pub fn error_termination(&self) -> bool {
        self.error_termination.load(Ordering::SeqCst)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn test_cancel_from(&self, proof: Option<PeerResetProof>) {
        #[cfg(feature = "experimental-h2-async")]
        let owned = if proof.is_none() {
            remote_probe::current_cancel(self.test_identity())
        } else {
            None
        };
        #[cfg(feature = "experimental-h2-async")]
        let first = match owned {
            Some(owned) => self.test_first_cancel.begin_owned(owned),
            None => self.test_first_cancel.begin(proof),
        };
        #[cfg(not(feature = "experimental-h2-async"))]
        let first = self.test_first_cancel.begin(proof);
        // No test mutex is held during original cancellation or wake callbacks.
        self.cancellation.cancel();
        self.cancellation_signal.send_replace(true);
        self.test_first_cancel.end(first);
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn test_identity(&self) -> usize {
        Arc::as_ptr(&self.test_first_cancel) as usize
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn owned_cancelled(&self) -> Option<OwnedFaultProof> {
        self.test_first_cancel.owned_at_cancelled_branch()
    }
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut receiver = self.cancellation_signal.subscribe();
        while !*receiver.borrow_and_update() && receiver.changed().await.is_ok() {}
    }
}

pub(super) struct LegacyStreamOneGuard {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) owned: std::sync::Mutex<Option<OwnedFaultProof>>,
    pub(super) control: LegacySessionControl,
}

impl LegacyStreamOneGuard {
    pub(super) fn new(control: LegacySessionControl) -> Self {
        Self {
            control,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            owned: std::sync::Mutex::default(),
        }
    }
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) fn prepare_owned(&self, proof: Option<OwnedFaultProof>) {
        *self.owned.lock().unwrap() = proof;
    }
}

impl Drop for LegacyStreamOneGuard {
    fn drop(&mut self) {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        {
            let owned = self.owned.lock().unwrap().clone();
            remote_probe::with_local_cancel(self.control.test_identity(), owned, || {
                self.control.cancel();
            });
        }
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
        self.control.cancel();
    }
}

pub(super) struct CancelOnDropGuard {
    control: LegacySessionControl,
    disarmed: bool,
}

impl CancelOnDropGuard {
    fn new(control: LegacySessionControl) -> Self {
        Self {
            control,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }

    fn cancel_and_disarm(&mut self) {
        self.control.cancel();
        self.disarmed = true;
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.control.cancel();
        }
    }
}

pub struct XhttpH2LegacyApplication {
    pub(super) upload: XhttpH2LegacyApplicationUpload,
    pub(super) downlink: LegacyDownlinkWriter,
    pub(super) guard: CancelOnDropGuard,
}

impl XhttpH2LegacyApplication {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn registry_read_trace84(
        &self,
    ) -> Option<Arc<crate::core_remote_remaining_probe::ReaderTrace>> {
        match &self.upload {
            XhttpH2LegacyApplicationUpload::Unified(reader) => Some(reader.trace84()),
            XhttpH2LegacyApplicationUpload::Direct(_) => None,
        }
    }
    pub(super) fn new(
        upload: LegacyUploadReader,
        downlink: LegacyDownlinkWriter,
        control: LegacySessionControl,
    ) -> Self {
        Self {
            upload: XhttpH2LegacyApplicationUpload::Direct(upload),
            downlink,
            guard: CancelOnDropGuard::new(control),
        }
    }

    pub fn new_unified(
        upload: XhttpH2UnifiedUploadReader,
        downlink: LegacyDownlinkWriter,
        control: LegacySessionControl,
    ) -> Self {
        Self {
            upload: XhttpH2LegacyApplicationUpload::Unified(upload),
            downlink,
            guard: CancelOnDropGuard::new(control),
        }
    }

    pub fn control(&self) -> LegacySessionControl {
        self.guard.control.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.guard.control.is_cancelled()
    }

    pub fn into_duplex(mut self) -> XhttpH2LegacyDuplex {
        self.guard.disarm();
        let control = self.guard.control.clone();
        XhttpH2LegacyDuplex {
            upload: self.upload,
            downlink: self.downlink,
            guard: CancelOnDropGuard::new(control),
        }
    }

    pub fn close(mut self) {
        self.guard.cancel_and_disarm();
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn for_test(upload_bytes: Bytes) -> (Self, LegacySessionControl) {
        let control = LegacySessionControl::new();
        let (upload_sender, upload) = legacy_upload_channel(8, &control);
        upload_sender
            .try_send(LegacyUploadMessage::Data(upload_bytes))
            .expect("test upload must fit the private Legacy channel");
        upload_sender
            .try_send(LegacyUploadMessage::End)
            .expect("test upload EOF must fit the private Legacy channel");
        drop(upload_sender);
        let (downlink, mut downlink_receiver) = legacy_downlink_channel(8, &control);
        tokio::spawn(async move {
            while let Some(command) = downlink_receiver.recv().await {
                let _ = command.completed.send(Ok(()));
            }
        });
        (Self::new(upload, downlink, control.clone()), control)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn pending_unified_for_test(
        registry: &XhttpSessionRegistry,
        session_id: &str,
    ) -> (Self, LegacySessionControl) {
        let binding = registry
            .claim_legacy_application(session_id)
            .expect("test Legacy application must claim its unified session");
        let control = binding.control;
        let (downlink, mut downlink_receiver) = legacy_downlink_channel(8, &control);
        tokio::spawn(async move {
            while let Some(command) = downlink_receiver.recv().await {
                let _ = command.completed.send(Ok(()));
            }
        });
        (
            Self::new_unified(binding.upload, downlink, control.clone()),
            control,
        )
    }
}

pub struct XhttpH2LegacyDuplex {
    pub(super) upload: XhttpH2LegacyApplicationUpload,
    pub(super) downlink: LegacyDownlinkWriter,
    pub(super) guard: CancelOnDropGuard,
}

impl XhttpH2LegacyDuplex {
    pub fn into_parts(
        mut self,
    ) -> (
        XhttpH2LegacyApplicationUpload,
        LegacyDownlinkWriter,
        LegacySessionControl,
    ) {
        self.guard.disarm();
        let control = self.guard.control.clone();
        (self.upload, self.downlink, control)
    }
}

pub enum XhttpH2LegacyApplicationUpload {
    Direct(LegacyUploadReader),
    Unified(XhttpH2UnifiedUploadReader),
}

impl Read for XhttpH2LegacyApplicationUpload {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(reader) => reader.read(output),
            Self::Unified(reader) => reader.read(output),
        }
    }
}

impl Read for XhttpH2LegacyDuplex {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.upload.read(output)
    }
}

impl Write for XhttpH2LegacyDuplex {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.downlink.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.downlink.flush()
    }
}

pub(super) enum LegacyUploadMessage {
    Data(Bytes),
    End,
    Error {
        kind: io::ErrorKind,
        message: Box<str>,
        #[cfg(any(test, feature = "test-support"))]
        proof: Option<PeerResetProof>,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        owned: Option<OwnedFaultProof>,
    },
}

pub struct LegacyUploadReader {
    pub(super) source: LegacyUploadSource,
    pub(super) current: Bytes,
    pub(super) peer: Option<SocketAddr>,
    pub(super) control: LegacySessionControl,
    pub(super) terminal: Option<LegacyUploadTerminal>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub(super) owned_close: Arc<remote_probe::UploadClose>,
}

pub(super) enum LegacyUploadSource {
    Channel(mpsc::Receiver<LegacyUploadMessage>),
    #[cfg(feature = "transport-xhttp")]
    H1 {
        read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        finished: Arc<AtomicBool>,
    },
}

#[derive(Clone)]
pub(super) enum LegacyUploadTerminal {
    Eof,
    Error {
        kind: io::ErrorKind,
        message: Box<str>,
        #[cfg(any(test, feature = "test-support"))]
        proof: Option<PeerResetProof>,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        owned: Option<OwnedFaultProof>,
    },
}

pub(super) fn read_legacy_upload_terminal(terminal: &LegacyUploadTerminal) -> io::Result<usize> {
    match terminal {
        LegacyUploadTerminal::Eof => Ok(0),
        LegacyUploadTerminal::Error {
            kind,
            message,
            #[cfg(any(test, feature = "test-support"))]
            proof,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            owned,
        } => {
            #[cfg(any(test, feature = "test-support"))]
            {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if proof.is_none() {
                    return Err(remote_probe::bind_owned_io(
                        *kind,
                        message,
                        "upload_terminal_error",
                        owned.clone(),
                    ));
                }
                Err(bound_io(
                    *kind,
                    message,
                    "upload_terminal_error",
                    proof.clone(),
                ))
            }
            #[cfg(not(any(test, feature = "test-support")))]
            Err(io::Error::new(*kind, message.to_string()))
        }
    }
}

impl Read for LegacyUploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return read_legacy_upload_terminal(terminal);
        }
        loop {
            if self.current.has_remaining() {
                let length = output.len().min(self.current.remaining());
                if let Some(dst) = output.get_mut(..length) {
                    self.current.copy_to_slice(dst);
                }
                return Ok(length);
            }
            let message = match &mut self.source {
                LegacyUploadSource::Channel(receiver) => receiver.blocking_recv(),
                #[cfg(feature = "transport-xhttp")]
                LegacyUploadSource::H1 { .. } => return Err(io::ErrorKind::Unsupported.into()),
            };
            if let Some(result) = self.receive(message) {
                return result;
            }
        }
    }
}

impl LegacyUploadReader {
    #[cfg(feature = "transport-xhttp")]
    pub const fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    #[cfg(feature = "transport-xhttp")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_async(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return read_legacy_upload_terminal(terminal);
        }
        loop {
            if self.current.has_remaining() {
                let length = output.len().min(self.current.remaining());
                if let Some(dst) = output.get_mut(..length) {
                    self.current.copy_to_slice(dst);
                }
                return Ok(length);
            }
            let message = match &mut self.source {
                LegacyUploadSource::Channel(receiver) => receiver.recv().await,
                LegacyUploadSource::H1 { read, finished } => {
                    let count = tokio::select! {
                        biased;
                        () = self.control.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                        result = tokio::io::AsyncReadExt::read(read, output) => result?,
                    };
                    return if count == 0 && !finished.load(Ordering::Acquire) {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    } else {
                        Ok(count)
                    };
                }
            };
            if let Some(result) = self.receive(message) {
                return result;
            }
        }
    }

    pub(super) fn receive(&mut self, message: Option<LegacyUploadMessage>) -> Option<io::Result<usize>> {
        Some(match message {
            Some(LegacyUploadMessage::Data(bytes)) => {
                self.current = bytes;
                return None;
            }
            Some(LegacyUploadMessage::End) => {
                self.terminal = Some(LegacyUploadTerminal::Eof);
                Ok(0)
            }
            Some(LegacyUploadMessage::Error {
                kind,
                message,
                #[cfg(any(test, feature = "test-support"))]
                proof,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                owned,
            }) => {
                self.terminal = Some(LegacyUploadTerminal::Error {
                    kind,
                    message: message.clone(),
                    #[cfg(any(test, feature = "test-support"))]
                    proof: proof.clone(),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    owned: owned.clone(),
                });
                #[cfg(any(test, feature = "test-support"))]
                {
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    if proof.is_none() {
                        return Some(Err(remote_probe::bind_owned_io(
                            kind,
                            &message,
                            "upload_message_error",
                            owned,
                        )));
                    }
                    Err(bound_io(kind, &message, "upload_message_error", proof))
                }
                #[cfg(not(any(test, feature = "test-support")))]
                Err(io::Error::new(kind, message.into_string()))
            }
            None if self.control.is_cancelled() => self.cancelled_channel_read(),
            None => {
                let message: Box<str> = "Legacy XHTTP upload channel closed without EOF".into();
                self.terminal = Some(LegacyUploadTerminal::Error {
                    kind: io::ErrorKind::UnexpectedEof,
                    message: message.clone(),
                    #[cfg(any(test, feature = "test-support"))]
                    proof: None,
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    owned: self.owned_close.proof(),
                });
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                {
                    Err(remote_probe::bind_owned_io(
                        io::ErrorKind::UnexpectedEof,
                        &message,
                        "upload_channel_closed",
                        self.owned_close.proof(),
                    ))
                }
                #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    message.into_string(),
                ))
            }
        })
    }

    pub(super) fn cancelled_channel_read(&mut self) -> io::Result<usize> {
        let message: Box<str> = "Legacy XHTTP upload was cancelled".into();
        #[cfg(any(test, feature = "test-support"))]
        let proof = self.control.test_first_cancel.at_cancelled_branch();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let owned = self.control.owned_cancelled();
        self.terminal = Some(LegacyUploadTerminal::Error {
            kind: io::ErrorKind::ConnectionAborted,
            message: message.clone(),
            #[cfg(any(test, feature = "test-support"))]
            proof: proof.clone(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            owned: owned.clone(),
        });
        #[cfg(any(test, feature = "test-support"))]
        {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            if proof.is_none() {
                return Err(remote_probe::bind_owned_io(
                    io::ErrorKind::ConnectionAborted,
                    &message,
                    "upload_channel_cancelled",
                    owned,
                ));
            }
            Err(bound_io(
                io::ErrorKind::ConnectionAborted,
                &message,
                "upload_channel_cancelled",
                proof,
            ))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            message.into_string(),
        ))
    }

    pub fn rebind_control(&mut self, control: LegacySessionControl) {
        self.control = control;
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn from_test_bytes(bytes: Bytes) -> Self {
        let control = LegacySessionControl::new();
        let (sender, reader) = legacy_upload_channel(2, &control);
        sender
            .try_send(LegacyUploadMessage::Data(bytes))
            .expect("test upload data must fit the private Legacy channel");
        sender
            .try_send(LegacyUploadMessage::End)
            .expect("test upload EOF must fit the private Legacy channel");
        reader
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn from_test_error(kind: io::ErrorKind, message: &'static str) -> Self {
        let control = LegacySessionControl::new();
        let (sender, reader) = legacy_upload_channel(1, &control);
        sender
            .try_send(LegacyUploadMessage::Error {
                kind,
                message: message.into(),
                proof: None,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                owned: None,
            })
            .expect("test upload error must fit the private Legacy channel");
        reader
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LegacyWriteFailure {
    Cancelled,
    Reset,
    H2,
}

impl LegacyWriteFailure {
    pub(super) const fn error_kind(self) -> io::ErrorKind {
        match self {
            Self::Cancelled => io::ErrorKind::ConnectionAborted,
            Self::Reset | Self::H2 => io::ErrorKind::BrokenPipe,
        }
    }
}

pub(super) struct LegacyDownlinkCommand {
    pub(super) bytes: Bytes,
    pub(super) completed: tokio::sync::oneshot::Sender<Result<(), LegacyWriteFailure>>,
}

pub struct LegacyDownlinkWriter {
    pub(super) sink: LegacyDownlinkSink,
    pub(super) control: LegacySessionControl,
}

pub(super) enum LegacyDownlinkSink {
    H2(LegacyDownlinkSender),
    H1(mpsc::Sender<H1ServerStreamEvent>),
}

impl LegacyDownlinkWriter {
    #[must_use]
    pub fn for_h1(
        events: mpsc::Sender<H1ServerStreamEvent>,
        control: &LegacySessionControl,
    ) -> Self {
        Self {
            sink: LegacyDownlinkSink::H1(events),
            control: control.clone(),
        }
    }

    #[cfg(feature = "transport-xhttp")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn write_async(&self, bytes: Bytes) -> io::Result<()> {
        fn response_gone() -> io::Error {
            io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP response stream closed")
        }
        if self.control.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP response stream was cancelled",
            ));
        }
        match &self.sink {
            LegacyDownlinkSink::H2(sender) => {
                let (completed, completion) = tokio::sync::oneshot::channel();
                #[cfg(any(test, feature = "test-support"))]
                let sender = &sender.sender;
                sender
                    .send(LegacyDownlinkCommand { bytes, completed })
                    .await
                    .map_err(|_| response_gone())?;
                completion
                    .await
                    .map_err(|_| response_gone())?
                    .map_err(|failure| {
                        io::Error::new(failure.error_kind(), "XHTTP H2 downlink write failed")
                    })
            }
            LegacyDownlinkSink::H1(events) => {
                let (flushed, receipt) = tokio::sync::oneshot::channel();
                events
                    .send(H1ServerStreamEvent::Data(bytes))
                    .await
                    .map_err(|_| response_gone())?;
                events
                    .send(H1ServerStreamEvent::FlushBarrier(flushed))
                    .await
                    .map_err(|_| response_gone())?;
                receipt.await.map_err(|_| response_gone())
            }
        }
    }
}

pub(super) fn write_legacy_h2_downlink(sender: &LegacyDownlinkSender, input: &[u8]) -> io::Result<()> {
    let (completed, completion) = tokio::sync::oneshot::channel();
    sender
        .blocking_send(LegacyDownlinkCommand {
            bytes: Bytes::copy_from_slice(input),
            completed,
        })
        .map_err(|_| {
            #[cfg(any(test, feature = "test-support"))]
            {
                #[cfg(feature = "experimental-h2-async")]
                if sender.captured_close().is_none() {
                    return remote_probe::bind_owned_io(
                        io::ErrorKind::BrokenPipe,
                        "Legacy XHTTP downlink response is unavailable",
                        "downlink_channel_closed",
                        sender.close.owned(),
                    );
                }
                bound_io(
                    io::ErrorKind::BrokenPipe,
                    "Legacy XHTTP downlink response is unavailable",
                    "downlink_channel_closed",
                    sender.captured_close(),
                )
            }
            #[cfg(not(any(test, feature = "test-support")))]
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Legacy XHTTP downlink response is unavailable",
            )
        })?;
    completion
        .blocking_recv()
        .map_err(|_| {
            #[cfg(any(test, feature = "test-support"))]
            {
                #[cfg(feature = "experimental-h2-async")]
                if sender.captured_close().is_none() {
                    return remote_probe::bind_owned_io(
                        io::ErrorKind::BrokenPipe,
                        "Legacy XHTTP downlink completion was lost",
                        "downlink_completion_channel_closed",
                        sender.close.owned(),
                    );
                }
                bound_io(
                    io::ErrorKind::BrokenPipe,
                    "Legacy XHTTP downlink completion was lost",
                    "downlink_completion_channel_closed",
                    sender.captured_close(),
                )
            }
            #[cfg(not(any(test, feature = "test-support")))]
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Legacy XHTTP downlink completion was lost",
            )
        })?
        .map_err(|failure| {
            io::Error::new(failure.error_kind(), "Legacy XHTTP downlink write failed")
        })?;
    Ok(())
}

impl Write for LegacyDownlinkWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.control.is_cancelled() {
            #[cfg(any(test, feature = "test-support"))]
            if matches!(&self.sink, LegacyDownlinkSink::H2(_)) {
                #[cfg(feature = "experimental-h2-async")]
                if self
                    .control
                    .test_first_cancel
                    .at_cancelled_branch()
                    .is_none()
                {
                    return Err(remote_probe::bind_owned_io(
                        io::ErrorKind::ConnectionAborted,
                        "Legacy XHTTP downlink was cancelled",
                        "downlink_cancelled",
                        self.control.owned_cancelled(),
                    ));
                }
                return Err(bound_io(
                    io::ErrorKind::ConnectionAborted,
                    "Legacy XHTTP downlink was cancelled",
                    "downlink_cancelled",
                    self.control.test_first_cancel.at_cancelled_branch(),
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Legacy XHTTP downlink was cancelled",
            ));
        }
        match &self.sink {
            LegacyDownlinkSink::H2(sender) => write_legacy_h2_downlink(sender, input)?,
            LegacyDownlinkSink::H1(events) => {
                let (completed, completion) = std_mpsc::sync_channel(1);
                events
                    .blocking_send(H1ServerStreamEvent::ConfirmedData {
                        bytes: Bytes::copy_from_slice(input),
                        completed,
                    })
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "Legacy XHTTP H1 downlink response is unavailable",
                        )
                    })?;
                let flushed = completion.recv().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Legacy XHTTP H1 downlink completion was lost",
                    )
                })?;
                if !flushed {
                    let kind = if self.control.is_cancelled() {
                        io::ErrorKind::ConnectionAborted
                    } else {
                        io::ErrorKind::BrokenPipe
                    };
                    return Err(io::Error::new(
                        kind,
                        "Legacy XHTTP H1 downlink write failed",
                    ));
                }
            }
        }
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LegacyDownlinkWriter {
    fn drop(&mut self) {
        if let LegacyDownlinkSink::H1(events) = &self.sink {
            let _ = events.try_send(H1ServerStreamEvent::Finish);
        }
    }
}

pub(super) fn legacy_upload_channel(
    capacity: usize,
    control: &LegacySessionControl,
) -> (LegacyUploadSender, LegacyUploadReader) {
    let (sender, receiver) = mpsc::channel(capacity);
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let owned_close = Arc::new(remote_probe::UploadClose::default());
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    let sender = LegacyUploadSender {
        sender,
        close: Arc::clone(&owned_close),
    };
    (
        sender,
        LegacyUploadReader {
            source: LegacyUploadSource::Channel(receiver),
            current: Bytes::new(),
            peer: None,
            control: control.clone(),
            terminal: None,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            owned_close,
        },
    )
}

pub(super) fn legacy_downlink_channel(
    capacity: usize,
    control: &LegacySessionControl,
) -> (LegacyDownlinkWriter, LegacyDownlinkReceiver) {
    let (sender, receiver) = mpsc::channel(capacity);
    #[cfg(any(test, feature = "test-support"))]
    let (sender, receiver) = {
        let close = Arc::new(TestChannelClose::default());
        (
            LegacyDownlinkSender {
                sender,
                close: Arc::clone(&close),
            },
            LegacyDownlinkReceiver { receiver, close },
        )
    };
    (
        LegacyDownlinkWriter {
            sink: LegacyDownlinkSink::H2(sender),
            control: control.clone(),
        },
        receiver,
    )
}

