// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native wrappers for the same H2 request, queue, stream and cancellation owners.
use super::commands_streaming::{
    PacketCommand, ParentCommand, ParentHandle, StreamingCommand, StreamingPairCommand,
    StreamingUploadCommand, StreamingUploadControl, StreamingUploadEvent, StreamingUploadReply,
    wait_optional_deadline,
};
#[cfg(test)]
use super::commands_streaming::{LongGetAdmission, ParentRetirement};
use super::driver_loop::run_parent_driver_owned;
#[cfg(test)]
use super::driver_loop::drive_h2_with_opening;
use super::pool::{normalize_streaming_request, normalize_streaming_upload_request};
use super::receipts_registry::{
    ParentCancellation, ParentCompletion, ParentDriverCounters, ParentJoinRescue, ParentReply,
    ParentWaitPolicy,
};
use super::request_prep::{H2ParentDriverReport, ParentTaskOwnership, bounded_header_deadline};
#[cfg(test)]
use super::streaming_execution::forward_streaming_upload;
use super::{
    AmbiguousPacketFailure, Arc, AsyncRead, AsyncWrite, AtomicBool, AtomicU64, CancellationToken,
    Context, DEFAULT_COMMAND_CAPACITY, Duration, EstablishedRealityAsyncStream, Future,
    H2ControlFrameReport, H2RequestCancellation, H2RequestJoinReceipt, H2StreamingBody,
    H2StreamingOpenError, H2StreamingResponse, H2StreamingUpload, Instant, IpAddr, Mutex, Notify,
    Ordering, PacketCommittedOutcome, PacketHttpRequest, PacketParent, PacketPreflightFailure,
    PacketTerminalFailure, Poll, PreparedRequest, RealityClientConnector, Request,
    STREAM_BODY_CAPACITY, SocketAddr, Waker, io, mpsc, oneshot, prepare_request,
    reality_h2_alpn_is_compatible,
};
#[cfg(any(test, feature = "test-support"))]
use super::H2StreamingBodyAbort;
use crate::reality_client::NativeRealityEstablished;
use crate::xhttp_native_packet::{NativePacketExchange, NativePacketLease, NativePacketPool};
use crate::xhttp_native_response::{NativeHttpResponse, NativeResponseBody};
#[cfg(test)]
use super::{
    Bytes, H2RequestJoinOutcome, HeaderName, HeaderValue, JoinSet, Method,
    PACKET_ACK_HEADER_NAME, PacketHttpAck, RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, SendRequest,
};
use std::pin::Pin;

pub use super::H2RequestJoinReceipt as NativeH2RequestReceipt;

/// Owner tasks are not TCP connection counts. Stream counts are successful
/// local `send_request` allocations, including the library's pending-open state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeH2RegistryReport {
    pub numeric: crate::H2NumericReport,
    /// Read-only framing facts at the authenticated plaintext IO boundary.
    /// Received is not h2 acceptance; `io_accepted` is not peer receipt.
    pub control_frames: H2ControlFrameReport,
    pub parent_tasks_started: u64,
    pub parent_tasks_finished: u64,
    pub parent_tasks_joined: u64,
    pub active_parent_tasks: u64,
    pub request_tasks_started: u64,
    pub request_slots_started: u64,
    pub request_tasks_returned: u64,
    pub request_tasks_joined: u64,
    pub request_tasks_cancelled_joined: u64,
    pub request_tasks_panicked_joined: u64,
    pub request_owners_created: u64,
    pub request_owners_dropped: u64,
    pub active_request_owners: u64,
    pub connection_tasks_started: u64,
    pub connection_tasks_joined: u64,
    pub reality_authenticated_connections: u64,
    pub h2_connections: u64,
    pub streams_opened: u64,
    pub send_capacity_waits: u64,
    pub connection_errors: u64,
    pub request_panics: u64,
    pub parent_panics: u64,
    pub parent_tasks_cancelled_joined: u64,
    pub expected_connection_aborts: u64,
}

impl NativeH2RegistryReport {
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.active_parent_tasks == 0
            && self.parent_tasks_started == self.parent_tasks_finished
            && self.parent_tasks_started == self.parent_tasks_joined
            && self.request_tasks_started == self.request_tasks_joined
            && self.active_request_owners == 0
            && self.request_owners_created == self.request_owners_dropped
            && self.connection_tasks_started == self.connection_tasks_joined
    }

    fn add_counters(&mut self, counters: &ParentDriverCounters) {
        self.control_frames
            .merge(counters.control_frames.snapshot());
        macro_rules! add { ($($field:ident),+ $(,)?) => { $(self.$field += counters.$field.load(Ordering::Relaxed);)+ }; }
        add!(
            request_tasks_started,
            request_slots_started,
            request_tasks_returned,
            request_tasks_joined,
            request_tasks_cancelled_joined,
            request_tasks_panicked_joined,
            request_owners_created,
            request_owners_dropped,
            connection_tasks_started,
            connection_tasks_joined,
            h2_connections,
            streams_opened,
            send_capacity_waits
        );
        self.request_panics += counters
            .request_tasks_panicked_joined
            .load(Ordering::Relaxed);
    }
    fn refresh_active(&mut self) {
        self.active_parent_tasks = self
            .parent_tasks_started
            .saturating_sub(self.parent_tasks_finished);
        self.active_request_owners = self
            .request_owners_created
            .saturating_sub(self.request_owners_dropped);
    }
}

#[derive(Default)]
struct RegistryCounters {
    finished: AtomicU64,
    authenticated: AtomicU64,
}

struct ParentFinished {
    counters: Arc<RegistryCounters>,
    completion: Arc<ParentCompletion>,
    changed: Arc<Notify>,
}
impl Drop for ParentFinished {
    fn drop(&mut self) {
        self.counters.finished.fetch_add(1, Ordering::Relaxed);
        self.completion.finished.store(true, Ordering::Release);
        self.completion.changed.notify_waiters();
        self.changed.notify_waiters();
    }
}

enum RegistryTask {
    Running(tokio::task::JoinHandle<()>),
    Cleanup(Pin<Box<dyn Future<Output = H2ParentDriverReport> + Send>>),
}
struct RegistryEntry {
    id: u64,
    task: RegistryTask,
    stop: CancellationToken,
    ownership: Arc<ParentTaskOwnership>,
}
struct RegistryState {
    accepting: bool,
    next_id: u64,
    entries: Vec<RegistryEntry>,
    totals: NativeH2RegistryReport,
}
struct RegistryInner {
    numeric: Arc<crate::h2_numeric::H2NumericCounters>,
    runtime: tokio::runtime::Handle,
    state: Mutex<RegistryState>,
    counters: Arc<RegistryCounters>,
    changed: Arc<Notify>,
}

impl RegistryInner {
    fn poll_reap(&self, cx: &mut Context<'_>, finished_only: bool) {
        let mut completed = Vec::new();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let state = &mut *state;
            let mut index = 0;
            while let Some(entry) = state.entries.get_mut(index) {
                if let RegistryTask::Running(task) = &mut entry.task {
                    if finished_only && !task.is_finished() {
                        index += 1;
                        continue;
                    }
                    let Poll::Ready(result) = Pin::new(task).poll(cx) else {
                        index += 1;
                        continue;
                    };
                    state.totals.parent_tasks_joined += 1;
                    if let Err(error) = result {
                        if error.is_panic() {
                            state.totals.parent_panics += 1;
                            entry
                                .ownership
                                .completion
                                .panicked
                                .store(true, Ordering::Release);
                        } else {
                            state.totals.parent_tasks_cancelled_joined += 1;
                        }
                    }
                    let ownership = Arc::clone(&entry.ownership);
                    entry.task = RegistryTask::Cleanup(Box::pin(async move {
                        // Even a parent panic leaves these original handles owned here.
                        ownership.cleanup().await;
                        ownership.take_report()
                    }));
                }
                let RegistryTask::Cleanup(cleanup) = &mut entry.task else {
                    index += 1;
                    continue;
                };
                let Poll::Ready(report) = cleanup.as_mut().poll(cx) else {
                    index += 1;
                    continue;
                };
                let entry = state.entries.swap_remove(index);
                state.totals.add_counters(&entry.ownership.counters);
                state.totals.connection_errors += u64::from(report.handshake_failed())
                    + u64::from(matches!(report.connection_result, Some(Err(_))));
                if let Some(error) = report.connection_join_error {
                    if error.is_cancelled() && report.connection_aborted {
                        state.totals.expected_connection_aborts += 1;
                    } else {
                        state.totals.connection_errors += 1;
                    }
                }
                completed.push(entry.ownership);
            }
        }
        if !completed.is_empty() {
            for ownership in completed {
                ownership.parent_joined();
            }
            self.changed.notify_waiters();
        }
    }
    fn snapshot(&self) -> NativeH2RegistryReport {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut report = state.totals;
        report.numeric = self.numeric.snapshot();
        for entry in &state.entries {
            report.add_counters(&entry.ownership.counters);
        }
        report.parent_tasks_finished = self.counters.finished.load(Ordering::Relaxed);
        report.reality_authenticated_connections =
            self.counters.authenticated.load(Ordering::Relaxed);
        report.refresh_active();
        report
    }
}

impl ParentJoinRescue for RegistryInner {
    fn poll_parent_join(&self, id: u64, cx: &mut Context<'_>) -> Poll<()> {
        self.poll_reap(cx, false);
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.iter().any(|entry| entry.id == id) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

#[derive(Clone)]
pub struct NativeH2ParentRegistry {
    inner: Arc<RegistryInner>,
}

impl NativeH2ParentRegistry {
    #[must_use]
    pub fn new(runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                numeric: Arc::default(),
                runtime,
                state: Mutex::new(RegistryState {
                    accepting: true,
                    next_id: 0,
                    entries: Vec::new(),
                    totals: NativeH2RegistryReport::default(),
                }),
                counters: Arc::default(),
                changed: Arc::default(),
            }),
        }
    }
    #[must_use]
    pub fn numeric(&self) -> Arc<crate::h2_numeric::H2NumericCounters> {
        Arc::clone(&self.inner.numeric)
    }
    pub fn close_admission(&self) {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accepting = false;
    }
    #[must_use]
    pub fn snapshot(&self) -> NativeH2RegistryReport {
        self.inner.snapshot()
    }
    fn start<F>(
        &self,
        future: F,
        stop: CancellationToken,
        ownership: Arc<ParentTaskOwnership>,
    ) -> Result<(), PacketPreflightFailure>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.inner
            .poll_reap(&mut Context::from_waker(Waker::noop()), true);
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.accepting {
            return Err(PacketPreflightFailure::Unavailable);
        }
        let id = state.next_id;
        state.next_id += 1;
        // Associate every future's plaintext IO with this original held owner.
        // Store before runtime.spawn can poll the future or perform its dial.
        ownership
            .counters
            .control_owner_id
            .store(id, Ordering::Relaxed);
        let rescue: Arc<dyn ParentJoinRescue> = self.inner.clone();
        *ownership
            .completion
            .rescue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Arc::downgrade(&rescue), id));
        let finished = ParentFinished {
            counters: Arc::clone(&self.inner.counters),
            completion: Arc::clone(&ownership.completion),
            changed: Arc::clone(&self.inner.changed),
        };
        let task = self.inner.runtime.spawn(async move {
            let _finished = finished;
            future.await;
        });
        state.totals.parent_tasks_started += 1;
        state.entries.push(RegistryEntry {
            id,
            task: RegistryTask::Running(task),
            stop,
            ownership,
        });
        Ok(())
    }
    pub async fn shutdown(&self) -> NativeH2RegistryReport {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.accepting = false;
            for entry in &state.entries {
                entry.stop.cancel();
            }
        }
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let joined = std::future::poll_fn(|cx| {
                self.inner.poll_reap(cx, false);
                if self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entries
                    .is_empty()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            tokio::select! { () = changed => {}, () = joined => return self.snapshot() }
        }
    }
}

#[derive(Clone)]
enum NativeConnector {
    Reality {
        connector: Arc<RealityClientConnector>,
        address: SocketAddr,
        source: Option<IpAddr>,
    },
    Tls {
        connector: Arc<crate::ordinary_tls_h2::OrdinaryTlsH2Connector>,
        address: SocketAddr,
        source: Option<IpAddr>,
    },
    #[cfg(test)]
    Duplex(mpsc::UnboundedSender<tokio::io::DuplexStream>),
}
enum Connected {
    Tls(Box<crate::reality_async::RustlsAsyncStream<rustls::ClientConnection>>),
    AntiDpiTls(
        Box<
            crate::reality_async::RustlsAsyncStream<
                rustls::ClientConnection,
                crate::anti_dpi::AntiDpiTcpStream,
            >,
        >,
    ),
    TfoTls(
        Box<
            crate::reality_async::RustlsAsyncStream<
                rustls::ClientConnection,
                weneed_platform_net::PlatformTcpStream,
            >,
        >,
    ),
    Reality(Box<EstablishedRealityAsyncStream>),
    AntiDpiReality(
        Box<
            EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                crate::anti_dpi::AntiDpiTcpStream,
            >,
        >,
    ),
    TfoReality(
        Box<
            EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                weneed_platform_net::PlatformTcpStream,
            >,
        >,
    ),
    #[cfg(test)]
    Duplex(tokio::io::DuplexStream),
}
impl Connected {
    fn from_reality(stream: EstablishedRealityAsyncStream) -> Self {
        Self::Reality(Box::new(stream))
    }
}
impl AsyncRead for Connected {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buffer),
            Self::AntiDpiTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buffer),
            Self::TfoTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buffer),
            Self::Reality(stream) => stream.poll_read_native_h2(cx, buffer),
            Self::AntiDpiReality(stream) => stream.poll_read_native_h2(cx, buffer),
            Self::TfoReality(stream) => stream.poll_read_native_h2(cx, buffer),
            #[cfg(test)]
            Self::Duplex(stream) => Pin::new(stream).poll_read(cx, buffer),
        }
    }
}
impl AsyncWrite for Connected {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::AntiDpiTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::TfoTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::AntiDpiReality(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            Self::TfoReality(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
            #[cfg(test)]
            Self::Duplex(stream) => Pin::new(stream).poll_write(cx, bytes),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::AntiDpiTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::TfoTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::AntiDpiReality(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::TfoReality(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(test)]
            Self::Duplex(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::AntiDpiTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::TfoTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Reality(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::AntiDpiReality(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::TfoReality(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            #[cfg(test)]
            Self::Duplex(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}
/// E3 v3 observation-only label for one parent establishment failure: maps the
/// original typed error to a bounded stage label. Pure read; the error mapping
/// to `PacketPreflightFailure` is unchanged.
fn diag_label_of_reality_establishment(error: &crate::error::RealityClientRuntimeError) -> String {
    use crate::error::{
        RealityClientDeadlineError as Deadline, RealityClientRuntimeError as Runtime,
    };
    match error {
        Runtime::Deadline(Deadline::Cancelled { phase }) => {
            format!("establish:deadline_cancelled:{phase:?}")
        }
        Runtime::Deadline(Deadline::Expired { phase }) => {
            format!("establish:deadline_expired:{phase:?}")
        }
        Runtime::Deadline(Deadline::DeadlineOverflow { phase }) => {
            format!("establish:deadline_overflow:{phase:?}")
        }
        Runtime::Io { operation, source } => {
            format!("establish:io:{operation}:{:?}", source.kind())
        }
        Runtime::Platform(_) => "establish:platform".to_string(),
        Runtime::Authentication(_) => "establish:reality_auth".to_string(),
        Runtime::Connection(_) => "establish:rustls_connection".to_string(),
        Runtime::Tls(_) => "establish:tls".to_string(),
        Runtime::UnexpectedHandshakeEof => "establish:handshake_eof".to_string(),
        Runtime::HandshakeStalled => "establish:handshake_stalled".to_string(),
        Runtime::UnsupportedProtocolVersion { .. } => "establish:protocol_version".to_string(),
        Runtime::VerificationPending => "establish:verification_pending".to_string(),
    }
}

impl NativeConnector {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep REALITY, ordinary TLS, anti-DPI, and ECH fallback connection paths together in one connect method"
    )]
    async fn connect(
        &self,
        deadline: Option<Instant>,
        cancellation: H2RequestCancellation,
        counters: &RegistryCounters,
    ) -> Result<Connected, PacketPreflightFailure> {
        if cancellation.is_cancelled() {
            return Err(PacketPreflightFailure::Cancelled);
        }
        match self {
            Self::Tls {
                connector,
                address,
                source,
            } => {
                if let Some(anti_dpi) = connector
                    .platform()
                    .effective_tcp_anti_dpi(false, None, None)
                {
                    let stream = connector
                        .connect_native_anti_dpi(
                            *address,
                            *source,
                            deadline,
                            cancellation.clone(),
                            anti_dpi,
                        )
                        .await
                        .map_err(|_| {
                            if cancellation.is_cancelled() {
                                PacketPreflightFailure::Cancelled
                            } else {
                                PacketPreflightFailure::Unavailable
                            }
                        })?;
                    return Ok(Connected::AntiDpiTls(Box::new(stream)));
                }
                if connector.platform().should_use_deferred_tfo(false, false) {
                    let stream = connector
                        .connect_native_platform(*address, *source, deadline, cancellation.clone())
                        .await
                        .map_err(|_| {
                            if cancellation.is_cancelled() {
                                PacketPreflightFailure::Cancelled
                            } else {
                                PacketPreflightFailure::Unavailable
                            }
                        })?;
                    return Ok(Connected::TfoTls(Box::new(stream)));
                }
                let stream = connector
                    .connect_native(*address, *source, deadline, cancellation.clone())
                    .await
                    .map_err(|_| {
                        if cancellation.is_cancelled() {
                            PacketPreflightFailure::Cancelled
                        } else {
                            PacketPreflightFailure::Unavailable
                        }
                    })?;
                // This counts a real certificate/name-verified physical TLS
                // connection. It does not relabel it as REALITY authentication.
                Ok(Connected::Tls(Box::new(stream)))
            }
            Self::Reality {
                connector,
                address,
                source,
            } => {
                if let Some(anti_dpi) = connector
                    .platform()
                    .effective_tcp_anti_dpi(false, None, None)
                {
                    let established = connector
                        .connect_native_anti_dpi(
                            *address,
                            *source,
                            deadline,
                            cancellation.clone(),
                            anti_dpi,
                        )
                        .await
                        .map_err(|error| {
                            #[cfg(any(test, feature = "test-support"))]
                            crate::native_security_gate78::connector_error(*address, &error);
                            if crate::h2_diag_observe::enabled() {
                                crate::h2_diag_observe::note_session_error(
                                    diag_label_of_reality_establishment(&error),
                                );
                            }
                            if cancellation.is_cancelled() {
                                PacketPreflightFailure::Cancelled
                            } else {
                                PacketPreflightFailure::Unavailable
                            }
                        })?;
                    return match established {
                        NativeRealityEstablished::RealityAuthenticated(stream) => {
                            counters.authenticated.fetch_add(1, Ordering::Relaxed);
                            if !reality_h2_alpn_is_compatible(stream.negotiated_alpn()) {
                                return Err(PacketPreflightFailure::Unavailable);
                            }
                            Ok(Connected::AntiDpiReality(Box::new(stream)))
                        }
                        NativeRealityEstablished::WebPkiFallback(stream) => {
                            connector.crawl_webpki_fallback_async(stream).await;
                            Err(PacketPreflightFailure::Unavailable)
                        }
                    };
                }
                if connector.platform().should_use_deferred_tfo(false, false) {
                    let established = connector
                        .connect_native_platform(*address, *source, deadline, cancellation.clone())
                        .await
                        .map_err(|error| {
                            #[cfg(any(test, feature = "test-support"))]
                            crate::native_security_gate78::connector_error(*address, &error);
                            if crate::h2_diag_observe::enabled() {
                                crate::h2_diag_observe::note_session_error(
                                    diag_label_of_reality_establishment(&error),
                                );
                            }
                            if cancellation.is_cancelled() {
                                PacketPreflightFailure::Cancelled
                            } else {
                                PacketPreflightFailure::Unavailable
                            }
                        })?;
                    return match established {
                        NativeRealityEstablished::RealityAuthenticated(stream) => {
                            counters.authenticated.fetch_add(1, Ordering::Relaxed);
                            if !reality_h2_alpn_is_compatible(stream.negotiated_alpn()) {
                                return Err(PacketPreflightFailure::Unavailable);
                            }
                            Ok(Connected::TfoReality(Box::new(stream)))
                        }
                        NativeRealityEstablished::WebPkiFallback(stream) => {
                            connector.crawl_webpki_fallback_async(stream).await;
                            Err(PacketPreflightFailure::Unavailable)
                        }
                    };
                }
                let established = connector
                    .connect_native(*address, *source, deadline, cancellation.clone())
                    .await
                    .map_err(|error| {
                        #[cfg(any(test, feature = "test-support"))]
                        crate::native_security_gate78::connector_error(*address, &error);
                        if crate::h2_diag_observe::enabled() {
                            crate::h2_diag_observe::note_session_error(
                                diag_label_of_reality_establishment(&error),
                            );
                        }
                        if cancellation.is_cancelled() {
                            PacketPreflightFailure::Cancelled
                        } else {
                            PacketPreflightFailure::Unavailable
                        }
                    })?;
                match established {
                    NativeRealityEstablished::RealityAuthenticated(stream) => {
                        counters.authenticated.fetch_add(1, Ordering::Relaxed);
                        if !reality_h2_alpn_is_compatible(stream.negotiated_alpn()) {
                            #[cfg(any(test, feature = "test-support"))]
                            crate::native_security_gate78::stream_gate(
                                *address,
                                crate::native_security_gate78::Branch::AuthenticatedAlpnRejected,
                                &stream,
                            );
                            return Err(PacketPreflightFailure::Unavailable);
                        }
                        #[cfg(any(test, feature = "test-support"))]
                        crate::native_security_gate78::stream_gate(
                            *address,
                            crate::native_security_gate78::Branch::AuthenticatedAccepted,
                            &stream,
                        );
                        Ok(Connected::from_reality(stream))
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    NativeRealityEstablished::WebPkiFallback(stream) => {
                        crate::native_security_gate78::stream_gate(
                            *address,
                            crate::native_security_gate78::Branch::FallbackRejected,
                            &stream,
                        );
                        if crate::native_security_gate78::find(*address).is_none() {
                            connector.crawl_webpki_fallback_async(stream).await;
                        }
                        Err(PacketPreflightFailure::Unavailable)
                    }
                    #[cfg(not(any(test, feature = "test-support")))]
                    NativeRealityEstablished::WebPkiFallback(stream) => {
                        connector.crawl_webpki_fallback_async(stream).await;
                        Err(PacketPreflightFailure::Unavailable)
                    }
                }
            }
            #[cfg(test)]
            Self::Duplex(servers) => {
                let (client, server) = tokio::io::duplex(64 * 1024);
                servers
                    .send(server)
                    .map_err(|_| PacketPreflightFailure::Unavailable)?;
                Ok(Connected::Duplex(client))
            }
        }
    }
}

#[derive(Clone)]
struct NativeParent {
    handle: ParentHandle,
    ownership: Arc<ParentTaskOwnership>,
    /// Live stream sessions admitted onto this parent (Go `XmuxManager`
    /// `TryReserveRequest` parallel). Accounted only in stream-xmux mode;
    /// stays zero in legacy/packet use.
    leases: Arc<std::sync::atomic::AtomicUsize>,
}
#[derive(Default)]
struct NativeSelection {
    current: Option<NativeParent>,
    creating: bool,
    /// Stream-xmux mode: bounded healthy parent set (capacity
    /// `max_connections`). Unused in legacy mode.
    parents: Vec<NativeParent>,
    /// Round-robin cursor rotating among equally loaded parents.
    cursor: usize,
}
struct PoolInner {
    connector: NativeConnector,
    cancellation: CancellationToken,
    registry: NativeH2ParentRegistry,
    selection: Mutex<NativeSelection>,
    changed: Arc<Notify>,
    /// Stream-xmux topology when the pool serves stream-one/stream-up with
    /// Go-parity parent spreading; `None` keeps legacy single-current
    /// behavior (packet path and historical tests).
    stream_xmux: Option<StreamXmuxTopology>,
}
struct CreationGuard(Arc<PoolInner>);
impl Drop for CreationGuard {
    fn drop(&mut self) {
        self.0
            .selection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .creating = false;
        self.0.changed.notify_waiters();
    }
}

/// Resolved stream-mode xmux topology (legacy Xray H2 automatic policy:
/// maxConcurrency rand(32,64) / maxConnections 3 when omitted or zero).
/// `max_concurrency` is the soft expansion threshold; `max_connections` is the
/// healthy selectable parent cap; retiring owners can still be draining in
/// the registry. Saturation at the cap soft-overflows onto the least
/// loaded parent (legacy Xray mux.go:760-766). No queueing, no rejection.
///
/// parity/robustness alignment, saturation
/// semantics A (Go soft overflow); the cap-aware bounded-wait variant is
/// registered as a boundary-line follow-up candidate, not this batch.
///
/// Saturation handling at the parent cap for stream pools.
/// semantics A (Go soft overflow) is the parity
/// default; semantics B (cap-aware bounded wait) is a boundary-line
/// experiment gated by WENEED_H2_STREAM_SATURATION=bounded-wait at the
/// client wiring (diagnostic only; formal cohorts never set it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamSaturation {
    /// A: pile onto the least loaded parent (Go mux.go:760-766 parity).
    SoftOverflow,
    /// B: bounded wait for a lease slot; the caller's original deadline
    /// bounds the wait, expiry fails on the original path (no new grace).
    BoundedWait,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamXmuxTopology {
    pub max_concurrency: i32,
    pub max_connections: i32,
    pub saturation: StreamSaturation,
}

/// One admitted stream session's hold on its parent: acquired under the
/// selection lock at admission, released exactly once when the last clone
/// drops at session teardown (the packet manager running-request
/// accounting parallel). Legacy pools never issue these.
#[derive(Clone)]
pub struct StreamParentLease {
    // Ownership, including clones, controls release; no direct field read is needed.
    _inner: Arc<StreamParentLeaseInner>,
}
struct StreamParentLeaseInner {
    leases: Arc<std::sync::atomic::AtomicUsize>,
    changed: Arc<Notify>,
}
impl Drop for StreamParentLeaseInner {
    fn drop(&mut self) {
        self.leases.fetch_sub(1, Ordering::AcqRel);
        // Semantics B: wake bounded-wait admissions to recheck capacity.
        self.changed.notify_waiters();
    }
}
impl StreamParentLease {
    fn acquire(parent: &NativeParent, changed: &Arc<Notify>) -> Self {
        parent.leases.fetch_add(1, Ordering::AcqRel);
        Self {
            _inner: Arc::new(StreamParentLeaseInner {
                leases: Arc::clone(&parent.leases),
                changed: Arc::clone(changed),
            }),
        }
    }
}

/// One stream-xmux selection round's decision over the healthy-parent
/// snapshot, extracted for deterministic tests; the lock-holding caller
/// applies it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamPick {
    /// Lease the parent at this index of the snapshot.
    Lease(usize),
    /// Expand the set: every healthy parent reached the concurrency
    /// threshold and the hard cap is not full.
    Create,
    /// No healthy parent and a creation is already in flight.
    Wait,
}

fn least_loaded_index(leases: &[usize], candidates: &[usize], cursor: usize) -> Option<usize> {
    let mut minimum = usize::MAX;
    let mut least = Vec::with_capacity(candidates.len());
    for &index in candidates {
        let Some(&running) = leases.get(index) else {
            continue;
        };
        if running < minimum {
            minimum = running;
            least.clear();
        }
        if running == minimum {
            least.push(index);
        }
    }
    if least.is_empty() {
        return None;
    }
    least.get(cursor % least.len()).copied()
}

fn stream_pick(
    leases: &[usize],
    topology: StreamXmuxTopology,
    creating: bool,
    cursor: usize,
) -> StreamPick {
    let threshold = usize::try_from(topology.max_concurrency)
        .ok()
        .filter(|limit| *limit > 0);
    let under: Vec<usize> = leases
        .iter()
        .enumerate()
        .filter_map(|(index, &running)| {
            threshold.is_none_or(|limit| running < limit).then_some(index)
        })
        .collect();
    if let Some(chosen) = least_loaded_index(leases, &under, cursor) {
        return StreamPick::Lease(chosen);
    }
    let cap_full =
        usize::try_from(topology.max_connections).is_ok_and(|cap| cap > 0 && leases.len() >= cap);
    if !cap_full && !creating {
        return StreamPick::Create;
    }
    if leases.is_empty() {
        return StreamPick::Wait;
    }
    if topology.saturation == StreamSaturation::BoundedWait {
        // Semantics B: at the
        // hard cap with every parent saturated, wait for a lease slot; the
        // caller's original deadline bounds the wait, expiry fails on the
        // original path (no new grace).
        return StreamPick::Wait;
    }
    // Saturation semantics A: Go soft overflow,
    // pile onto the least loaded existing parent; no queueing, no rejection.
    let all: Vec<usize> = (0..leases.len()).collect();
    least_loaded_index(leases, &all, cursor).map_or(StreamPick::Wait, StreamPick::Lease)
}

#[derive(Clone)]
pub struct NativeH2ParentPool {
    inner: Arc<PoolInner>,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeH2RequestIdentity {
    pub sequence: u64,
    pub attempt: u8,
}

impl NativeH2ParentPool {
    #[must_use]
    pub fn new_lazy_tls(
        connector: Arc<crate::ordinary_tls_h2::OrdinaryTlsH2Connector>,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        registry: NativeH2ParentRegistry,
        topology: Option<StreamXmuxTopology>,
    ) -> Self {
        Self::with_connector(
            NativeConnector::Tls {
                connector,
                address,
                source,
            },
            cancellation,
            registry,
            topology,
        )
    }

    #[must_use]
    pub fn new_lazy(
        connector: Arc<RealityClientConnector>,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        registry: NativeH2ParentRegistry,
    ) -> Self {
        Self::with_connector(
            NativeConnector::Reality {
                connector,
                address,
                source,
            },
            cancellation,
            registry,
            None,
        )
    }

    /// Stream-one/stream-up pool with Go-parity xmux topology (user
    /// manager via `H2XmuxPolicy::resolve` at the client wiring).
    #[must_use]
    pub fn new_lazy_streaming_xmux(
        connector: Arc<RealityClientConnector>,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        registry: NativeH2ParentRegistry,
        topology: StreamXmuxTopology,
    ) -> Self {
        Self::with_connector(
            NativeConnector::Reality {
                connector,
                address,
                source,
            },
            cancellation,
            registry,
            Some(topology),
        )
    }
    fn with_connector(
        connector: NativeConnector,
        cancellation: CancellationToken,
        registry: NativeH2ParentRegistry,
        stream_xmux: Option<StreamXmuxTopology>,
    ) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                connector,
                cancellation,
                registry,
                selection: Mutex::default(),
                changed: Arc::new(Notify::new()),
                stream_xmux,
            }),
        }
    }
    fn check(
        &self,
        cancellation: &H2RequestCancellation,
        deadline: Option<Instant>,
    ) -> Result<(), PacketPreflightFailure> {
        if self.inner.cancellation.is_cancelled() || cancellation.is_cancelled() {
            Err(PacketPreflightFailure::Cancelled)
        } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            Err(PacketPreflightFailure::Unavailable)
        } else {
            Ok(())
        }
    }
    async fn fresh(
        &self,
        request_cancellation: H2RequestCancellation,
        deadline: Option<Instant>,
    ) -> Result<NativeParent, PacketPreflightFailure> {
        self.check(&request_cancellation, deadline)?;
        let stop = CancellationToken::new();
        let context = ParentCancellation {
            token: stop.clone(),
            policy: ParentWaitPolicy::NativeEvent,
            counters: Arc::new(ParentDriverCounters::with_numeric(
                self.inner.registry.numeric(),
            )),
        };
        let ownership = Arc::new(ParentTaskOwnership::with_progress(
            Arc::clone(&context.counters),
            Arc::clone(&self.inner.registry.inner.changed),
        ));
        let (commands, receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
        let healthy = Arc::new(AtomicBool::new(true));
        let parent = NativeParent {
            handle: ParentHandle {
                commands,
                healthy: Arc::clone(&healthy),
                cancellation: stop.clone(),
                tls_guard: Arc::new(std::sync::OnceLock::new()),
            },
            ownership: Arc::clone(&ownership),
            leases: Arc::default(),
        };
        let connector = self.inner.connector.clone();
        let creating_cancellation =
            request_cancellation.with_authorities([self.inner.cancellation.clone(), stop.clone()]);
        let counters = Arc::clone(&self.inner.registry.inner.counters);
        let (mut publish, result) = oneshot::channel();
        let task_ownership = Arc::clone(&ownership);
        let future = async move {
            let connected = tokio::select! {
                biased;
                () = publish.closed() => return,
                result = connector.connect(deadline, creating_cancellation.clone(), &counters) => result,
            };
            let connected = match connected {
                Ok(stream)
                    if !creating_cancellation.is_cancelled()
                        && deadline.is_none_or(|deadline| Instant::now() < deadline) =>
                {
                    stream
                }
                Ok(_) | Err(_) if creating_cancellation.is_cancelled() => {
                    healthy.store(false, Ordering::Release);
                    let _ = publish.send(Err(PacketPreflightFailure::Cancelled));
                    return;
                }
                Ok(_) | Err(_) => {
                    healthy.store(false, Ordering::Release);
                    let _ = publish.send(Err(PacketPreflightFailure::Unavailable));
                    return;
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            if let Connected::Reality(stream) = &connected {
                *context.counters.soak62_tcp.lock().unwrap() =
                    stream.test_soak62_tcp().ok().map(|(local, peer)| {
                        crate::h2_legacy_reset_test_proof::TcpTuple {
                            client: local,
                            server: peer,
                        }
                    });
            }
            if let NativeConnector::Tls { connector, .. } = &connector {
                let peer_certs = match &connected {
                    Connected::Tls(stream) => stream.peer_certificates(),
                    Connected::AntiDpiTls(stream) => stream.peer_certificates(),
                    _ => None,
                };
                if let Some(guard) = connector.capture_guard(peer_certs) {
                    let _ = parent.handle.tls_guard.set(guard);
                }
            }
            if publish.send(Ok(parent)).is_err() {
                healthy.store(false, Ordering::Release);
                return;
            }
            // Only the physical stop authority survives publication. The
            // request which created this healthy parent cannot poison siblings.
            drop(creating_cancellation);
            run_parent_driver_owned(connected, receiver, healthy, context, task_ownership).await;
        };
        self.inner.registry.start(future, stop, ownership)?;
        tokio::select! {
            biased;
            () = request_cancellation.cancelled() => Err(PacketPreflightFailure::Cancelled),
            () = self.inner.cancellation.cancelled() => Err(PacketPreflightFailure::Cancelled),
            () = wait_optional_deadline(deadline) => Err(PacketPreflightFailure::Unavailable),
            result = result => result.unwrap_or(Err(PacketPreflightFailure::Unavailable)),
        }
    }
    async fn select(
        &self,
        requirement: PacketParent,
        cancellation: &H2RequestCancellation,
        deadline: Option<Instant>,
    ) -> Result<NativeParent, PacketPreflightFailure> {
        if requirement == PacketParent::Fresh {
            let parent = self.fresh(cancellation.clone(), deadline).await?;
            self.inner
                .selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current = Some(parent.clone());
            self.inner.changed.notify_waiters();
            return Ok(parent);
        }
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            self.check(cancellation, deadline)?;
            let create = {
                let mut state = self
                    .inner
                    .selection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(parent) = &state.current
                    && parent.handle.is_healthy()
                {
                    return Ok(parent.clone());
                }
                state.current = None;
                if state.creating {
                    false
                } else {
                    state.creating = true;
                    true
                }
            };
            if create {
                let guard = CreationGuard(Arc::clone(&self.inner));
                let result = self.fresh(cancellation.clone(), deadline).await;
                if let Ok(parent) = &result {
                    self.inner
                        .selection
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .current = Some(parent.clone());
                }
                drop(guard);
                return result;
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
                () = self.inner.cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
                () = wait_optional_deadline(deadline) => return Err(PacketPreflightFailure::Unavailable),
                () = changed => {},
            }
        }
    }
    /// Selection entry for the streaming entry points. Stream-xmux mode
    /// accounts the admitted session on its parent via the returned lease
    /// (held by session handles until teardown); legacy pools return
    /// `None` and behave exactly as before.
    async fn select_leased(
        &self,
        requirement: PacketParent,
        cancellation: &H2RequestCancellation,
        deadline: Option<Instant>,
    ) -> Result<(NativeParent, Option<StreamParentLease>), PacketPreflightFailure> {
        if self.inner.stream_xmux.is_some() {
            return self
                .select_stream_xmux(requirement, cancellation, deadline)
                .await;
        }
        Ok((
            self.select(requirement, cancellation, deadline).await?,
            None,
        ))
    }

    /// Go `XmuxManager` selection semantics ported for stream sessions:
    /// expand when every healthy parent reached the sampled concurrency
    /// threshold, hard-cap at `max_connections`, soft-overflow onto the
    /// least loaded parent at the cap. No queueing, no rejection.
    async fn select_stream_xmux(
        &self,
        requirement: PacketParent,
        cancellation: &H2RequestCancellation,
        deadline: Option<Instant>,
    ) -> Result<(NativeParent, Option<StreamParentLease>), PacketPreflightFailure> {
        let Some(topology) = self.inner.stream_xmux else {
            return Err(PacketPreflightFailure::Unavailable);
        };
        if requirement == PacketParent::Fresh {
            // No production caller uses Fresh on stream pools; the
            // directive keeps its meaning (force a new parent) by
            // appending to the set, bypassing the threshold gate but not
            // health pruning.
            let parent = self.fresh(cancellation.clone(), deadline).await?;
            let lease = StreamParentLease::acquire(&parent, &self.inner.changed);
            self.inner
                .selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .parents
                .push(parent.clone());
            self.inner.changed.notify_waiters();
            return Ok((parent, Some(lease)));
        }
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let progress = self.inner.registry.inner.changed.notified();
            tokio::pin!(progress);
            if topology.saturation == StreamSaturation::BoundedWait {
                // Register before checking health so retirement cannot be lost.
                progress.as_mut().enable();
            }
            self.check(cancellation, deadline)?;
            let decision = {
                let mut state = self
                    .inner
                    .selection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.parents.retain(|parent| parent.handle.is_healthy());
                let leases: Vec<usize> = state
                    .parents
                    .iter()
                    .map(|parent| parent.leases.load(Ordering::Acquire))
                    .collect();
                let decision = stream_pick(&leases, topology, state.creating, state.cursor);
                if let StreamPick::Lease(index) = decision
                    && let Some(parent) = state.parents.get(index).cloned()
                {
                    state.cursor = state.cursor.wrapping_add(1);
                    let lease = StreamParentLease::acquire(&parent, &self.inner.changed);
                    return Ok((parent, Some(lease)));
                }
                if matches!(decision, StreamPick::Create) {
                    state.creating = true;
                }
                decision
            };
            match decision {
                StreamPick::Lease(_) => unreachable!("lease decision returns inside the lock"),
                StreamPick::Create => {
                    let guard = CreationGuard(Arc::clone(&self.inner));
                    let result = self.fresh(cancellation.clone(), deadline).await;
                    match result {
                        Ok(parent) => {
                            let lease = StreamParentLease::acquire(&parent, &self.inner.changed);
                            self.inner
                                .selection
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .parents
                                .push(parent.clone());
                            self.inner.changed.notify_waiters();
                            drop(guard);
                            return Ok((parent, Some(lease)));
                        }
                        Err(error) => {
                            drop(guard);
                            return Err(error);
                        }
                    }
                }
                StreamPick::Wait => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
                        () = self.inner.cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
                        () = wait_optional_deadline(deadline) => return Err(PacketPreflightFailure::Unavailable),
                        () = changed => {},
                        () = progress, if topology.saturation == StreamSaturation::BoundedWait => {},
                    }
                }
            }
        }
    }

    fn authorities(
        &self,
        cancellation: H2RequestCancellation,
        parent: &NativeParent,
    ) -> H2RequestCancellation {
        let combined = cancellation.with_authorities([
            self.inner.cancellation.clone(),
            parent.handle.cancellation.clone(),
        ]);
        // Consuming this input is part of the original call boundary: a borrow
        // would keep a caller's shadowed Arc authority set alive for longer.
        drop(cancellation);
        combined
    }
}

#[cfg(test)]
#[path = "native_close119_grace_tests.rs"]
mod native_close119_grace_tests;

#[cfg(test)]
#[path = "../unit_tests/inline/xhttp_h2_parent_asynchronous_tests.rs"]
mod tests;

pub struct NativeH2PacketLease {
    parent: NativeParent,
    cancellation: H2RequestCancellation,
    deadline: Option<Instant>,
    #[cfg(not(any(test, feature = "test-support")))]
    _identity: NativeH2RequestIdentity,
    #[cfg(any(test, feature = "test-support"))]
    identity: NativeH2RequestIdentity,
}
pub struct NativeH2PacketExchange {
    #[cfg(any(test, feature = "test-support"))]
    test_packet: Option<crate::h2_packet_submission_test_probe::Attempt>,
    permit: mpsc::OwnedPermit<ParentCommand>,
    prepared: PreparedRequest,
    cancellation: H2RequestCancellation,
    deadline: Option<Instant>,
    receipt: NativeH2RequestReceipt,
}
impl NativePacketPool for NativeH2ParentPool {
    type Identity = NativeH2RequestIdentity;
    type Lease = NativeH2PacketLease;
    async fn acquire(
        &self,
        requirement: PacketParent,
        cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
        identity: Self::Identity,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let parent = self
            .select(requirement, &cancellation, outer_deadline)
            .await?;
        let cancellation = self.authorities(cancellation, &parent);
        Ok(NativeH2PacketLease {
            parent,
            cancellation,
            deadline: outer_deadline,
            #[cfg(not(any(test, feature = "test-support")))]
            _identity: identity,
            #[cfg(any(test, feature = "test-support"))]
            identity,
        })
    }
}
impl NativePacketLease for NativeH2PacketLease {
    type Exchange = NativeH2PacketExchange;
    fn stage_packet(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure> {
        #[cfg(any(test, feature = "test-support"))]
        let test_packet = crate::h2_packet_submission_test_probe::staged_identity(
            &request,
            self.identity.sequence,
            self.identity.attempt,
        );
        if self.cancellation.is_cancelled()
            || self
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if !self.parent.handle.is_healthy() {
            return Err(PacketPreflightFailure::Unavailable);
        }
        let prepared = prepare_request(&request)?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(test) = &test_packet {
            let counters = &self.parent.ownership.counters;
            test.stage_parent(crate::h2_packet_submission_test_probe::StageParentFact {
                owner: counters.control_owner_id.load(Ordering::Relaxed),
                connection: counters.control_connection_id.load(Ordering::Relaxed),
                tcp: *counters.soak62_tcp.lock().unwrap(),
            });
        }
        #[cfg(any(test, feature = "test-support"))]
        let _stage_capacity = test_packet
            .as_ref()
            .and_then(|test| test.hold_stage_capacity(&self.parent.handle.commands));
        let reserved = self.parent.handle.commands.clone().try_reserve_owned();
        #[cfg(any(test, feature = "test-support"))]
        if let (Some(test), Err(error)) = (&test_packet, &reserved) {
            test.reserve_failed(
                matches!(error, mpsc::error::TrySendError::Full(_)),
                self.parent.handle.commands.is_closed(),
            );
        }
        // The actual reserve result still uses the original classification.
        // On Full, ? returns and the local test permit guard drops immediately.
        let permit = reserved.map_err(|_| {
            if self.cancellation.is_cancelled() {
                PacketPreflightFailure::Cancelled
            } else {
                PacketPreflightFailure::Unavailable
            }
        })?;
        let receipt = H2RequestJoinReceipt::new(Arc::clone(&self.parent.ownership.completion));
        #[cfg(any(test, feature = "test-support"))]
        if let Some(test) = &test_packet {
            test.receipt_created(&receipt);
        }
        Ok(NativeH2PacketExchange {
            #[cfg(any(test, feature = "test-support"))]
            test_packet,
            permit,
            prepared,
            cancellation: self.cancellation,
            deadline: self.deadline,
            receipt,
        })
    }
}
impl NativePacketExchange for NativeH2PacketExchange {
    async fn commit(self) -> PacketCommittedOutcome {
        if self.cancellation.is_cancelled() {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let Some(mut write_deadline) = Instant::now().checked_add(self.prepared.write_timeout)
        else {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction);
        };
        if let Some(deadline) = self.deadline {
            write_deadline = write_deadline.min(deadline);
        }
        if Instant::now() >= write_deadline {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let (sender, response) = oneshot::channel();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(test) = &self.test_packet {
            test.enqueue_started();
        }
        self.permit.send(ParentCommand::Packet(PacketCommand {
            #[cfg(any(test, feature = "test-support"))]
            test_packet: self.test_packet.clone(),
            prepared: self.prepared,
            write_deadline,
            outer_deadline: self.deadline,
            request_cancellation: Some(self.cancellation.clone()),
            reply: ParentReply::Native {
                sender,
                receipt: self.receipt.clone(),
            },
        }));
        #[cfg(any(test, feature = "test-support"))]
        if let Some(test) = &self.test_packet {
            test.enqueue_returned();
        }
        let outcome = response.await.unwrap_or_else(|_| {
            if self.cancellation.is_cancelled() {
                PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
            } else {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
            }
        });
        let joined = self.receipt.wait_joined().await;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(test) = &self.test_packet {
            test.joined(joined);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = joined;
        // Cleanup never rewrites already-observed ACK/commit evidence.
        outcome
    }
}

fn check_command(
    parent: &NativeParent,
    cancellation: &H2RequestCancellation,
    deadline: Instant,
) -> Result<(), PacketPreflightFailure> {
    if cancellation.is_cancelled() {
        Err(PacketPreflightFailure::Cancelled)
    } else if !parent.handle.is_healthy() || Instant::now() >= deadline {
        Err(PacketPreflightFailure::Unavailable)
    } else {
        Ok(())
    }
}
async fn reserve_command(
    parent: &NativeParent,
    cancellation: &H2RequestCancellation,
    deadline: Instant,
) -> Result<mpsc::OwnedPermit<ParentCommand>, PacketPreflightFailure> {
    check_command(parent, cancellation, deadline)?;
    let permit = tokio::select! {
        biased;
        () = cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
        () = wait_optional_deadline(Some(deadline)) => return Err(PacketPreflightFailure::Unavailable),
        permit = parent.handle.commands.clone().reserve_owned() => permit.map_err(|_| PacketPreflightFailure::Unavailable)?,
    };
    check_command(parent, cancellation, deadline)?;
    Ok(permit)
}

pub struct NativeH2PendingResponse {
    response: oneshot::Receiver<Result<H2StreamingResponse, H2StreamingOpenError>>,
    receipt: NativeH2RequestReceipt,
    cancellation: H2RequestCancellation,
    establishment_deadline: Option<Instant>,
    /// Stream-xmux admission lease (None in legacy/packet pools). Moved
    /// into the response body by wait, which the read state then holds
    /// for the rest of the session.
    lease: Option<StreamParentLease>,
}
impl NativeH2PendingResponse {
    #[must_use]
    pub fn request_receipt(&self) -> NativeH2RequestReceipt {
        self.receipt.clone()
    }
    /// # Errors
    ///
    /// Returns `H2StreamingOpenError` if validation, state transition, or transport execution fails.
    pub async fn wait(
        self,
    ) -> Result<NativeHttpResponse<AsyncH2Body>, H2StreamingOpenError> {
        let response = self.response.await.unwrap_or_else(|_| {
            Err(if self.cancellation.is_cancelled() {
                H2StreamingOpenError::Cancelled
            } else {
                H2StreamingOpenError::ConnectionLost
            })
        })?;
        Ok(NativeHttpResponse {
            status: response.status,
            headers: response.headers,
            body: AsyncH2Body {
                inner: response.body,
                #[cfg(any(test, feature = "test-support"))]
                receipt: self.receipt,
                #[cfg(not(any(test, feature = "test-support")))]
                _receipt: self.receipt,
                cancellation: self.cancellation,
                establishment_deadline: self.establishment_deadline,
                _lease: self.lease,
            },
        })
    }
}

pub struct AsyncH2Body {
    inner: H2StreamingBody,
    // Retain the original completion state through the body's lifetime.
    #[cfg(any(test, feature = "test-support"))]
    receipt: NativeH2RequestReceipt,
    #[cfg(not(any(test, feature = "test-support")))]
    _receipt: NativeH2RequestReceipt,
    cancellation: H2RequestCancellation,
    establishment_deadline: Option<Instant>,
    /// Stream-xmux admission lease carried through wait; released when
    /// the last session handle drops.
    _lease: Option<StreamParentLease>,
}
impl AsyncH2Body {
    #[cfg(any(test, feature = "test-support"))]
    pub fn request_receipt(&self) -> NativeH2RequestReceipt {
        self.receipt.clone()
    }
    pub fn finish_establishment(&mut self) {
        self.establishment_deadline = None;
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ensure_read_ready(&mut self) -> io::Result<()> {
        self.inner
            .ensure_native(self.establishment_deadline, &self.cancellation)
            .await
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        self.inner.consume_native(output)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(read) = self.consume_ready(output)? {
                return Ok(read);
            }
            self.ensure_read_ready().await?;
        }
    }
    pub fn discard_payload(&mut self) {
        self.inner.discard_payload();
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn abort_handle(&self) -> H2StreamingBodyAbort {
        self.inner.abort_handle()
    }
}
impl NativeResponseBody for AsyncH2Body {
    fn finish_establishment(&mut self) {
        Self::finish_establishment(self);
    }
    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        Self::ensure_read_ready(self).await
    }
    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        Self::consume_ready(self, output)
    }
    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        Self::read(self, output).await
    }
}

pub struct AsyncH2Upload {
    inner: H2StreamingUpload,
    receipt: NativeH2RequestReceipt,
    /// Stream-xmux admission lease (None in legacy/packet pools); the
    /// client session stores the upload handle for the whole session.
    _lease: Option<StreamParentLease>,
}
impl AsyncH2Upload {
    #[must_use]
    pub fn request_receipt(&self) -> NativeH2RequestReceipt {
        self.receipt.clone()
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn write_with_deadline(
        &mut self,
        input: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<usize> {
        self.inner.write_native(input, deadline).await
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn close_write_with_deadline(
        &mut self,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        self.inner.close_write_native(deadline).await
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn abort(&self) {
        self.inner.control.abort();
    }
}

fn response_channel(
    receipt: NativeH2RequestReceipt,
    cancellation: H2RequestCancellation,
    establishment_deadline: Option<Instant>,
) -> (
    ParentReply<Result<H2StreamingResponse, H2StreamingOpenError>>,
    NativeH2PendingResponse,
) {
    #[cfg(any(test, feature = "test-support"))]
    receipt.test_expect_response();
    let (sender, response) = oneshot::channel();
    (
        ParentReply::Native {
            sender,
            receipt: receipt.clone(),
        },
        NativeH2PendingResponse {
            response,
            receipt,
            cancellation,
            establishment_deadline,
            lease: None,
        },
    )
}
fn upload_channel(
    parent: &NativeParent,
    cancellation: H2RequestCancellation,
    receipt: NativeH2RequestReceipt,
    lease: Option<StreamParentLease>,
) -> (
    AsyncH2Upload,
    mpsc::Receiver<StreamingUploadEvent>,
    oneshot::Receiver<()>,
) {
    let (body, receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
    let (abort, aborted) = oneshot::channel();
    let control = Arc::new(StreamingUploadControl {
        body,
        abort_changed: Notify::new(),
        abort: Mutex::new(Some(abort)),
        aborted: AtomicBool::new(false),
        parent_cancellation: parent.handle.cancellation.clone(),
        request_cancellation: cancellation,
        stream_up_post: None,
    });
    (
        AsyncH2Upload {
            inner: H2StreamingUpload {
                control,
                write_closed: false,
            },
            receipt,
            _lease: lease,
        },
        receiver,
        aborted,
    )
}

pub struct H2AsyncStreamingPairRequest {
    pub upload_request: Request<()>,
    pub download_request: Request<()>,
    pub header_timeout: Duration,
    pub upload_cancellation: H2RequestCancellation,
    pub download_cancellation: H2RequestCancellation,
    pub outer_deadline: Option<Instant>,
}

impl NativeH2ParentPool {
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub async fn stage_streaming_request(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<NativeH2PendingResponse, PacketPreflightFailure> {
        let request = normalize_streaming_request(request)?;
        let header_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let (parent, lease) = self
            .select_leased(requirement, &request_cancellation, Some(header_deadline))
            .await?;
        let cancellation = self.authorities(request_cancellation, &parent);
        let permit = reserve_command(&parent, &cancellation, header_deadline).await?;
        let receipt = H2RequestJoinReceipt::new(Arc::clone(&parent.ownership.completion));
        let (reply, mut pending) = response_channel(receipt, cancellation.clone(), outer_deadline);
        pending.lease = lease;
        check_command(&parent, &cancellation, header_deadline)?;
        permit.send(ParentCommand::Streaming(StreamingCommand {
            request,
            header_deadline,
            request_cancellation: Some(cancellation),
            reply,
            preserve_packet_upload_slot: true,
        }));
        Ok(pending)
    }
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub async fn open_streaming_upload_request(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<(AsyncH2Upload, NativeH2PendingResponse), PacketPreflightFailure> {
        let request = normalize_streaming_upload_request(request)?;
        let header_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let (parent, lease) = self
            .select_leased(requirement, &request_cancellation, Some(header_deadline))
            .await?;
        let cancellation = self.authorities(request_cancellation, &parent);
        let permit = reserve_command(&parent, &cancellation, header_deadline).await?;
        let receipt = H2RequestJoinReceipt::new(Arc::clone(&parent.ownership.completion));
        let (upload, body, aborted) = upload_channel(
            &parent,
            cancellation.clone(),
            receipt.clone(),
            lease.clone(),
        );
        let (reply, mut pending) = response_channel(receipt, cancellation.clone(), outer_deadline);
        pending.lease = lease;
        check_command(&parent, &cancellation, header_deadline)?;
        permit.send(ParentCommand::StreamingUpload(StreamingUploadCommand {
            request,
            header_deadline,
            body,
            aborted,
            request_cancellation: cancellation,
            reply: StreamingUploadReply::Response(reply),
        }));
        Ok((upload, pending))
    }
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn open_streaming_pair(
        &self,
        requirement: PacketParent,
        pair: H2AsyncStreamingPairRequest,
    ) -> Result<
        (
            AsyncH2Upload,
            NativeH2PendingResponse,
            NativeH2PendingResponse,
        ),
        PacketPreflightFailure,
    > {
        let H2AsyncStreamingPairRequest {
            upload_request,
            download_request,
            header_timeout,
            upload_cancellation,
            download_cancellation,
            outer_deadline,
        } = pair;
        if !upload_cancellation
            .first()
            .same_authority(download_cancellation.first())
        {
            return Err(PacketPreflightFailure::LocalConstruction);
        }
        let upload_request = normalize_streaming_upload_request(upload_request)?;
        let download_request = normalize_streaming_request(download_request)?;
        let upload_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let (parent, lease) = self
            .select_leased(requirement, &download_cancellation, Some(upload_deadline))
            .await?;
        let upload_cancellation = self.authorities(upload_cancellation, &parent);
        let download_cancellation = self.authorities(download_cancellation, &parent);
        check_command(&parent, &download_cancellation, upload_deadline)?;
        let mut permits = tokio::select! {
            biased;
            () = download_cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
            () = upload_cancellation.cancelled() => return Err(PacketPreflightFailure::Cancelled),
            () = wait_optional_deadline(Some(upload_deadline)) => return Err(PacketPreflightFailure::Unavailable),
            permits = parent.handle.commands.reserve_many(2) => permits.map_err(|_| PacketPreflightFailure::Unavailable)?,
        };
        check_command(&parent, &upload_cancellation, upload_deadline)?;
        check_command(&parent, &download_cancellation, upload_deadline)?;
        let download_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let receipt = H2RequestJoinReceipt::new(Arc::clone(&parent.ownership.completion));
        let (upload, body, aborted) = upload_channel(
            &parent,
            upload_cancellation.clone(),
            receipt.clone(),
            lease.clone(),
        );
        let (upload_reply, mut upload_pending) =
            response_channel(receipt.clone(), upload_cancellation.clone(), outer_deadline);
        upload_pending.lease.clone_from(&lease);
        let (download_reply, mut download_pending) =
            response_channel(receipt, download_cancellation.clone(), outer_deadline);
        download_pending.lease = lease;
        check_command(&parent, &upload_cancellation, upload_deadline)?;
        check_command(&parent, &download_cancellation, download_deadline)?;
        let first = permits
            .next()
            .ok_or(PacketPreflightFailure::LocalConstruction)?;
        let second = permits
            .next()
            .ok_or(PacketPreflightFailure::LocalConstruction)?;
        first.send(ParentCommand::StreamingPair(Box::new(
            StreamingPairCommand {
                upload: StreamingUploadCommand {
                    request: upload_request,
                    header_deadline: upload_deadline,
                    body,
                    aborted,
                    request_cancellation: upload_cancellation,
                    reply: StreamingUploadReply::Response(upload_reply),
                },
                download: StreamingCommand {
                    request: download_request,
                    header_deadline: download_deadline,
                    request_cancellation: Some(download_cancellation),
                    reply: download_reply,
                    preserve_packet_upload_slot: false,
                },
            },
        )));
        second.send(ParentCommand::StreamingPairRequestSlot {
            deadline: download_deadline,
        });
        Ok((upload, upload_pending, download_pending))
    }
}

#[cfg(test)]
#[path = "native_cancelled_ack_tests.rs"]
mod native_cancelled_ack_tests;

#[cfg(test)]
#[path = "native_control_cancel_classification_tests.rs"]
mod native_control_cancel_classification_tests;

#[cfg(test)]
#[path = "response_complete60_controls.rs"]
mod response_complete60_controls;

#[cfg(test)]
#[path = "native_admission86_tests.rs"]
mod admission86;

#[cfg(test)]
#[path = "stream_xmux_selection_tests.rs"]
mod stream_xmux_selection_tests;

#[cfg(test)]
#[path = "stream_header_deadline_tests.rs"]
mod stream_header_deadline_tests;
