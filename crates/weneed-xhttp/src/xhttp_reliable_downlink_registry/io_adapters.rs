// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Bytes, Duration, Handle, LegacySessionControl, PacketInboxError, PacketUpServerError,
    Read, RealityH2ReliableDownlinkRegistryError, RealityH2ReliableDownlinkServer,
    ReliableDownlinkServerTermination, Weak, XhttpH2ApplicationDownlink,
    XhttpH2ApplicationSession, XhttpH2LegacySessionLease, XhttpH2UnifiedUploadReader, fmt, io,
    sleep, watch,
};
#[cfg(feature = "transport-xhttp")]
use super::SocketAddr;
use super::policy_types::{
    FinishApplicationAttach, PendingApplicationAttach, RegistryInner,
    RegistrySelectedUploadReader, RegistrySession, RegistrySessionState, RegistryUploadSource,
    RegistryUploadTerminal,
};

impl XhttpH2UnifiedUploadReader {
    #[cfg(feature = "transport-xhttp")]
    pub fn first_data_peer(&self) -> Option<SocketAddr> {
        match self.reader.as_ref()? {
            RegistrySelectedUploadReader::Packet(reader) => reader.first_data_peer(),
            RegistrySelectedUploadReader::Stream(reader) => reader.peer(),
        }
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn trace84(&self) -> Arc<crate::core_remote_remaining84::ReaderTrace> {
        self.trace84.clone()
    }
    pub(super) fn take_selected_reader(
        state: &mut RegistrySessionState,
    ) -> Result<RegistrySelectedUploadReader, RegistryUploadTerminal> {
        let reader = match state.upload.source {
            RegistryUploadSource::Packet => state
                .upload
                .packet_reader
                .take()
                .map(RegistrySelectedUploadReader::Packet),
            RegistryUploadSource::Stream => state
                .upload
                .stream_reader
                .take()
                .map(RegistrySelectedUploadReader::Stream),
            RegistryUploadSource::Closed => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(closed) = &state.closed84 {
                    return Err(RegistryUploadTerminal::ClosedEof84(closed.clone()));
                }
                return Err(RegistryUploadTerminal::Eof);
            }
            RegistryUploadSource::Unresolved => {
                unreachable!("source selection must complete before transferring its reader")
            }
        };
        reader.ok_or_else(|| RegistryUploadTerminal::Error {
            kind: io::ErrorKind::BrokenPipe,
            message: "XHTTP upload reader ownership was lost".into(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            preserved84: None,
        })
    }

    pub(super) fn install_reader(
        &mut self,
        selected: Result<RegistrySelectedUploadReader, RegistryUploadTerminal>,
    ) {
        match selected {
            Ok(reader) => self.reader = Some(reader),
            Err(terminal) => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let RegistryUploadTerminal::ClosedEof84(closed) = &terminal {
                    self.selected_closed84 = Some(closed.clone());
                }
                self.terminal = Some(terminal);
            }
        }
    }

    pub(super) fn finish_read(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Ok(0) => {
                self.terminal = Some(RegistryUploadTerminal::Eof);
                Ok(0)
            }
            Err(error) => {
                let kind = error.kind();
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                let preserved84 = crate::core_remote_remaining84::PreservedIo::from_error(&error);
                let message = error.to_string().into_boxed_str();
                self.terminal = Some(RegistryUploadTerminal::Error {
                    kind,
                    message: message.clone(),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    preserved84: preserved84.clone(),
                });
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(proof) = preserved84 {
                    return Err(proof.rebuild(kind));
                }
                Err(io::Error::new(kind, message.into_string()))
            }
            Ok(length) => Ok(length),
        }
    }

    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub(super) async fn read_packet_async(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.read_async(
            output,
            #[cfg(feature = "transport-xhttp")]
            false,
        )
        .await
    }

    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_async(
        &mut self,
        output: &mut [u8],
        #[cfg(feature = "transport-xhttp")] allow_stream: bool,
    ) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return terminal.read_result();
        }
        while self.reader.is_none() && self.terminal.is_none() {
            let transition = Arc::clone(&self.transition);
            let notified = transition.selected_async.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let selected = {
                let mut state = transition
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (state.upload.source != RegistryUploadSource::Unresolved)
                    .then(|| Self::take_selected_reader(&mut state))
            };
            if let Some(selected) = selected {
                // Transfer into the owning reader before any await. Dropping
                // this future cannot drop the unique packet reader with it.
                self.install_reader(selected);
                break;
            }
            tokio::select! {
                () = &mut notified => {}
                () = transition.cancellation.cancelled() => {
                    self.terminal = Some(RegistryUploadTerminal::Error {
                        kind: io::ErrorKind::ConnectionAborted,
                        message: "XHTTP packet-up application stream was cancelled".into(),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            preserved84:None,
                    });
                }
            }
        }
        let result = match self.reader.as_mut() {
            Some(RegistrySelectedUploadReader::Packet(reader)) => reader.read_async(output).await,
            #[cfg(feature = "transport-xhttp")]
            Some(RegistrySelectedUploadReader::Stream(reader)) if allow_stream => {
                reader.read_async(output).await
            }
            Some(RegistrySelectedUploadReader::Stream(_)) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "experimental H1 async application requires packet-up",
            )),
            None => self.terminal.as_ref().map_or_else(
                || Err(io::Error::other("resolved upload reader missing terminal state")),
                RegistryUploadTerminal::read_result,
            ),
        };
        self.finish_read(result)
    }
}

#[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
impl Read for XhttpH2UnifiedUploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return terminal.read_result();
        }
        if self.reader.is_none() {
            let selected = {
                let mut state = self
                    .transition
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while state.upload.source == RegistryUploadSource::Unresolved {
                    state = self
                        .transition
                        .selected
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Self::take_selected_reader(&mut state)
            };
            self.install_reader(selected);
        }
        let result = match self.reader.as_mut() {
            Some(RegistrySelectedUploadReader::Packet(reader)) => reader.read(output),
            Some(RegistrySelectedUploadReader::Stream(reader)) => reader.read(output),
            None => self.terminal.as_ref().map_or_else(
                || Err(io::Error::other("resolved upload reader missing terminal state")),
                RegistryUploadTerminal::read_result,
            ),
        };
        self.finish_read(result)
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
impl Read for XhttpH2UnifiedUploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let offered = output.len();
        let result = self.read_original84(output);
        self.trace84
            .observed(offered, &result, self.selected_closed84.clone());
        result
    }
}
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
impl XhttpH2UnifiedUploadReader {
    pub(super) fn read_original84(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return terminal.read_result();
        }
        if self.reader.is_none() {
            let selected = {
                let mut state = self
                    .transition
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while state.upload.source == RegistryUploadSource::Unresolved {
                    state = self
                        .transition
                        .selected
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Self::take_selected_reader(&mut state)
            };
            self.install_reader(selected);
        }
        let result = match self.reader.as_mut() {
            Some(RegistrySelectedUploadReader::Packet(reader)) => reader.read(output),
            Some(RegistrySelectedUploadReader::Stream(reader)) => reader.read(output),
            None => self.terminal.as_ref().map_or_else(
                || Err(io::Error::other("resolved upload reader missing terminal state")),
                RegistryUploadTerminal::read_result,
            ),
        };
        self.finish_read(result)
    }
}

impl XhttpH2LegacySessionLease {
    #[must_use]
    pub fn control(&self) -> &LegacySessionControl {
        &self.session.legacy_control
    }

    pub fn mark_stream_up_payload(&self) {
        self.session.mark_stream_up_anchored();
    }

    pub fn cancel(&self) {
        self.session.close_application();
        if let Some(registry) = self.registry.upgrade() {
            registry.remove_if_same(&self.session_id, &self.session);
        }
        if let Some(server) = self.session.server() {
            server.abort();
        }
    }
}

impl PendingApplicationAttach {
    pub(super) fn complete(mut self, streaming: bool) {
        self.finish(streaming);
    }

    pub(super) fn finish(&mut self, streaming: bool) {
        if !self.active {
            return;
        }
        self.active = false;
        match self.session.finish_pending_application_attach(streaming) {
            FinishApplicationAttach::None => {}
            FinishApplicationAttach::Ready => schedule_ready_application_expiry(
                &self.runtime,
                &self.registry,
                &self.session_id,
                &self.session,
                self.handoff_timeout,
            ),
            FinishApplicationAttach::Retire => schedule_session_retirement(
                &self.runtime,
                &self.registry,
                &self.session_id,
                &self.session,
            ),
        }
    }
}

impl Drop for PendingApplicationAttach {
    fn drop(&mut self) {
        self.finish(false);
    }
}

impl XhttpH2ApplicationSession {
    #[cfg(feature = "transport-xhttp")]
    pub fn first_data_peer(&self) -> Option<SocketAddr> {
        self.reader.as_ref()?.first_data_peer()
    }

    #[cfg(feature = "experimental-h1-async")]
    pub fn experimental_ready_wait(&self) -> Option<Duration> {
        let state = self.session.lock_transition();
        state
            .application
            .ready_at
            .zip(state.application.claimed_at)
            .map(|(ready, claimed)| claimed.saturating_duration_since(ready))
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async"))]
    pub fn generation_for_test(&self) -> usize {
        Arc::as_ptr(&self.session) as usize
    }

    /// Reads this generation's ordered packet upload without a blocking
    /// worker. Stream-up is explicitly unsupported; no sync fallback occurs.
    /// Cancelling a pending read retains both reader ownership and payload.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub async fn read_packet_async(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let reader = self.reader.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "XHTTP application session is closed",
            )
        })?;
        reader.read_packet_async(output).await
    }

    /// Returns a generation-bound writer that may be used concurrently with
    /// this session's blocking packet-up reader.
    #[must_use]
    pub fn downlink(&self) -> XhttpH2ApplicationDownlink {
        XhttpH2ApplicationDownlink {
            registry: self.registry.clone(),
            session_id: self.session_id.clone(),
            session: Arc::clone(&self.session),
            server: self.server.clone(),
        }
    }

    /// Retains application bytes in the reliable downlink and forwards them to
    /// the currently attached physical stream when possible.
    ///
    /// # Errors
    ///
    /// Returns the exact reliable-downlink actor failure.
    pub async fn write_downlink(
        &self,
        bytes: Bytes,
    ) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        write_application_downlink(
            &self.registry,
            &self.session_id,
            &self.session,
            &self.server,
            bytes,
        )
        .await
    }

    /// Explicitly closes this logical application generation.
    ///
    /// # Errors
    ///
    /// Returns a reliable-downlink actor close failure after local ownership
    /// has already been retired safely.
    pub async fn close(mut self) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        if self.detach() {
            self.server.close().await?;
        }
        Ok(())
    }

    pub(super) fn detach(&mut self) -> bool {
        if self.closed {
            return false;
        }
        self.closed = true;
        drop(self.reader.take());
        self.session.close_application();
        if let Some(registry) = self.registry.upgrade() {
            registry.remove_if_same(&self.session_id, &self.session);
        }
        true
    }
}

impl XhttpH2ApplicationDownlink {
    #[cfg(all(
        any(test, feature = "test-support"),
        any(feature = "experimental-h3", feature = "experimental-h1-async")
    ))]
    #[must_use]
    pub fn server_for_test(&self) -> RealityH2ReliableDownlinkServer {
        self.server.clone()
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Retains application bytes in the reliable downlink and forwards them to
    /// the currently attached physical stream when possible.
    ///
    /// # Errors
    ///
    /// Returns `ApplicationClosed` after the owning application session has
    /// been retired, or the exact reliable-downlink actor failure.
    pub async fn write(&self, bytes: Bytes) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        write_application_downlink(
            &self.registry,
            &self.session_id,
            &self.session,
            &self.server,
            bytes,
        )
        .await
    }

    /// Retires this exact logical application generation and asks the
    /// reliable-downlink actor to emit its bounded best-effort Close frame.
    ///
    /// This is the cross-direction termination hook used when the application
    /// downlink reaches EOF before the blocking packet-up reader. Identity
    /// comparison prevents a stale handle from removing a replacement that
    /// reused the same textual session ID.
    ///
    /// # Errors
    ///
    /// Returns an actor close failure after local application ownership has
    /// already been retired safely.
    pub async fn close_application(&self) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
        self.session.close_application();
        if let Some(registry) = self.registry.upgrade() {
            registry.remove_if_same(&self.session_id, &self.session);
        }
        self.server.close().await?;
        Ok(())
    }

    /// Synchronously retires this exact application generation.
    ///
    /// This is reserved for cancellation-safe Drop guards, where awaiting the
    /// orderly actor close is impossible. It wakes the blocking packet-up
    /// reader before removing the identity-safe registry entry, then aborts
    /// only this generation's downlink actor.
    pub fn abort_application(&self) {
        self.session.close_application();
        if let Some(registry) = self.registry.upgrade() {
            registry.remove_if_same(&self.session_id, &self.session);
        }
        self.server.abort();
    }
}

impl fmt::Debug for XhttpH2ApplicationDownlink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2ApplicationDownlink")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl Read for XhttpH2ApplicationSession {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader.as_mut().map_or_else(
            || {
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "XHTTP application session is closed",
                ))
            },
            |reader| reader.read(output),
        )
    }
}

impl fmt::Debug for XhttpH2ApplicationSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2ApplicationSession")
            .field("session_id", &self.session_id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for XhttpH2ApplicationSession {
    fn drop(&mut self) {
        if !self.detach() {
            return;
        }
        let server = self.server.clone();
        self.runtime.spawn(async move {
            let _ = server.close().await;
        });
    }
}

pub(super) async fn write_application_downlink(
    registry: &Weak<RegistryInner>,
    session_id: &str,
    session: &Arc<RegistrySession>,
    server: &RealityH2ReliableDownlinkServer,
    bytes: Bytes,
) -> Result<(), RealityH2ReliableDownlinkRegistryError> {
    if !session.reliable_application_is_taken() {
        return Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed);
    }
    if let Err(error) = server.write(bytes).await {
        if server.termination().is_some() {
            session.close_application();
            if let Some(registry) = registry.upgrade() {
                registry.remove_if_same(session_id, session);
            }
        }
        return Err(error.into());
    }
    Ok(())
}

pub(super) fn schedule_session_retirement(
    runtime: &Handle,
    registry: &Weak<RegistryInner>,
    session_id: &str,
    session: &Arc<RegistrySession>,
) {
    session.close_application();
    if let Some(registry) = registry.upgrade() {
        registry.remove_if_same(session_id, session);
    }
    if let Some(server) = session.server() {
        runtime.spawn(async move {
            let _ = server.close().await;
        });
    }
}

pub(super) fn schedule_ready_application_expiry(
    runtime: &Handle,
    registry: &Weak<RegistryInner>,
    session_id: &str,
    session: &Arc<RegistrySession>,
    handoff_timeout: Duration,
) {
    let registry = registry.clone();
    let session_id = session_id.to_owned();
    let session = Arc::clone(session);
    runtime.spawn(async move {
        sleep(handoff_timeout).await;
        if !session.expire_ready_application() {
            return;
        }
        if let Some(registry) = registry.upgrade() {
            registry.remove_if_same(&session_id, &session);
        }
        if let Some(server) = session.server() {
            let _ = server.close().await;
        }
    });
}

pub(super) const fn packet_up_error_is_terminal(error: &PacketUpServerError) -> bool {
    matches!(
        error,
        PacketUpServerError::Cancelled
            | PacketUpServerError::Closed
            | PacketUpServerError::Inbox(
                PacketInboxError::Closed | PacketInboxError::InvariantViolation
            )
    )
}

pub(super) async fn wait_for_termination(
    termination: &mut watch::Receiver<Option<ReliableDownlinkServerTermination>>,
) {
    loop {
        if termination.borrow_and_update().is_some() {
            return;
        }
        if termination.changed().await.is_err() {
            return;
        }
    }
}

