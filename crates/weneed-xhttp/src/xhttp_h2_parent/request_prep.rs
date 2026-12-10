// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACCEPT_ENCODING, Arc, AsyncRead, AsyncWrite, AtomicBool, Bytes, CONNECTION, CONTENT_LENGTH,
    COOKIE, CancellationToken, Duration, EstablishedRealityAsyncStream, Future,
    GO_H2_DEFAULT_USER_AGENT, H2ParentWorkerRegistry, H2RequestCancellation,
    H2RequestJoinOutcome, H2RequestJoinReceipt, HOST, HashMap, HeaderName, HeaderValue, Instant,
    JoinSet, Method, Mutex, NEXT_WORKER_ID, Notify, Ordering, PacketHttpRequest,
    PacketMaterializedHeader, PacketPreflightFailure, Poll, RANGE, Request, RuntimeBuilder,
    SendRequest, TRANSFER_ENCODING, UPGRADE, USER_AGENT, Uri, Version, io, mpsc, std_mpsc,
    thread,
};
use super::commands_streaming::{ParentCommand, ParentHandle, ParentRetirement};
use super::driver_loop::{run_parent_driver_owned, spawn_request};
use super::receipts_registry::{
    H2ParentSocketPermits, NotifyOwnerDrop, ParentCancellation, ParentCompletion,
    ParentDriverCounters, ParentWaitPolicy, RequestOwnerDrop,
};
use super::streaming_execution::wait_cancelled;

/// Locally staged request: concrete HTTP request plus body and the packet
/// plan's per-attempt deadlines. Shared with the phase-3 H3 sink binding,
/// which stages the identical request shape at HTTP/3.
pub struct PreparedRequest {
    pub request: Request<()>,
    pub body: Option<Arc<[u8]>>,
    pub write_timeout: Duration,
    pub response_timeout: Duration,
    pub inspect_exact_ack: bool,
}

/// # Errors
///
/// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
pub fn prepare_request(
    request: &PacketHttpRequest,
) -> Result<PreparedRequest, PacketPreflightFailure> {
    prepare_request_with_version(request, Version::HTTP_2)
}

/// [`prepare_request`] 的显式版本形态：H3 sink 绑定以 `Version::HTTP_3`
/// 复用同一构造与头归一化语义。
///
/// # Errors
///
/// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
pub fn prepare_request_with_version(
    request: &PacketHttpRequest,
    version: Version,
) -> Result<PreparedRequest, PacketPreflightFailure> {
    let parts = request.parts();
    let concrete = prepare_request_head(parts, version)?;
    Ok(PreparedRequest {
        request: concrete,
        body: parts.body().cloned(),
        write_timeout: request.write_timeout(),
        response_timeout: request.response_timeout(),
        inspect_exact_ack: request.inspect_exact_ack(),
    })
}

/// # Errors
///
/// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
pub fn prepare_native_packet(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    version: Version,
    payload_bytes: usize,
) -> Result<PreparedRequest, PacketPreflightFailure> {
    let policy = weneed_transport_core::PacketRetryPolicy::v9d();
    Ok(PreparedRequest {
        request: prepare_request_head(parts, version)?,
        body: parts.body().cloned(),
        write_timeout: policy.write_timeout(payload_bytes),
        response_timeout: policy.response_timeout(),
        inspect_exact_ack: false,
    })
}

pub(super) fn prepare_request_head(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    version: Version,
) -> Result<Request<()>, PacketPreflightFailure> {
    let method = Method::from_bytes(parts.method().as_bytes())
        .map_err(|_| PacketPreflightFailure::LocalConstruction)?;
    let uri = parts
        .absolute_uri()
        .parse::<Uri>()
        .map_err(|_| PacketPreflightFailure::LocalConstruction)?;
    let mut concrete = Request::builder()
        .method(method.clone())
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|_| PacketPreflightFailure::LocalConstruction)?;
    normalize_headers(
        concrete.headers_mut(),
        &method,
        parts.headers(),
        parts.content_length(),
    )?;

    Ok(concrete)
}

pub fn request_fits_header_budget(
    request: &Request<()>,
    configured: weneed_config_adapter::NativeXhttpHeaderLimits,
    peer: Option<u64>,
) -> bool {
    if !crate::xhttp_h2_request_envelope::request_head_within_limit(
        request, configured.application as usize, None,
    ) {
        return false;
    }
    let size = |name: &str, value_bytes: usize| name.len() as u64 + value_bytes as u64 + 32;
    let uri = request.uri();
    let pseudo_fields = [
        (":method", Some(request.method().as_str())),
        (":scheme", uri.scheme_str()),
        (":authority", uri.authority().map(http::uri::Authority::as_str)),
        (":path", uri.path_and_query().map(http::uri::PathAndQuery::as_str)),
    ];
    let pseudo_bytes = pseudo_fields.into_iter()
        .filter_map(|(name, value)| value.map(|value| size(name, value.len())))
        .fold(0u64, u64::saturating_add);
    let total = request.headers().iter().fold(pseudo_bytes, |total, (name, value)| {
        total.saturating_add(size(name.as_str(), value.as_bytes().len()))
    });
    total <= peer.unwrap_or(u64::MAX).min(u64::from(configured.protocol))
}

pub(super) fn normalize_headers(
    target: &mut http::HeaderMap,
    method: &Method,
    fields: &[PacketMaterializedHeader],
    content_length: u64,
) -> Result<(), PacketPreflightFailure> {
    let mut state = HeaderNormalizationState::default();
    for field in fields {
        append_normalized_header(target, &mut state, field.name(), field.values())?;
    }
    finish_normalized_headers(target, method, content_length, &state)
}

#[derive(Default)]
pub(super) struct HeaderNormalizationState {
    pub(super) saw_user_agent: bool,
    pub(super) saw_accept_encoding: bool,
    pub(super) saw_range: bool,
}

pub(super) fn append_normalized_header(
    target: &mut http::HeaderMap,
    state: &mut HeaderNormalizationState,
    name: &str,
    values: &[Vec<u8>],
) -> Result<(), PacketPreflightFailure> {
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| PacketPreflightFailure::LocalConstruction)?;
    if header_name == HOST || header_name == CONTENT_LENGTH {
        return Ok(());
    }
    if header_name == CONNECTION {
        validate_single_folded_optional_token(values, &[b"close", b"keep-alive"])?;
        return Ok(());
    }
    if header_name == TRANSFER_ENCODING {
        validate_single_exact_optional_token(values, b"chunked")?;
        return Ok(());
    }
    if header_name == UPGRADE {
        validate_first_exact_optional_token(values, b"chunked")?;
        return Ok(());
    }
    if header_name
        .as_str()
        .eq_ignore_ascii_case("proxy-connection")
        || header_name.as_str().eq_ignore_ascii_case("keep-alive")
    {
        return Ok(());
    }
    if header_name == USER_AGENT {
        state.saw_user_agent = true;
        if let Some(value) = values.first().filter(|value| !value.is_empty()) {
            target.insert(header_name, header_value(value)?);
        }
        return Ok(());
    }
    if header_name == COOKIE {
        for value in values {
            append_cookie_fields(target, &header_name, value)?;
        }
        return Ok(());
    }
    state.saw_accept_encoding |= header_name == ACCEPT_ENCODING;
    state.saw_range |= header_name == RANGE;
    for value in values {
        target.append(header_name.clone(), header_value(value)?);
    }
    Ok(())
}

pub(super) fn finish_normalized_headers(
    target: &mut http::HeaderMap,
    method: &Method,
    content_length: u64,
    state: &HeaderNormalizationState,
) -> Result<(), PacketPreflightFailure> {
    if should_send_content_length(method, content_length) {
        target.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&content_length.to_string())
                .map_err(|_| PacketPreflightFailure::LocalConstruction)?,
        );
    }
    if !state.saw_accept_encoding && !state.saw_range && method != Method::HEAD {
        target.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if !state.saw_user_agent {
        target.insert(
            USER_AGENT,
            HeaderValue::from_static(GO_H2_DEFAULT_USER_AGENT),
        );
    }
    Ok(())
}

pub(super) fn validate_single_folded_optional_token(
    values: &[Vec<u8>],
    allowed: &[&[u8]],
) -> Result<(), PacketPreflightFailure> {
    if values.len() > 1 {
        return Err(PacketPreflightFailure::LocalConstruction);
    }
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty()
        || allowed
            .iter()
            .any(|allowed| value.as_slice().eq_ignore_ascii_case(allowed))
    {
        return Ok(());
    }
    Err(PacketPreflightFailure::LocalConstruction)
}

pub(super) fn validate_single_exact_optional_token(
    values: &[Vec<u8>],
    allowed: &[u8],
) -> Result<(), PacketPreflightFailure> {
    if values.len() > 1 {
        return Err(PacketPreflightFailure::LocalConstruction);
    }
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty() || value.as_slice() == allowed {
        return Ok(());
    }
    Err(PacketPreflightFailure::LocalConstruction)
}

pub(super) fn validate_first_exact_optional_token(
    values: &[Vec<u8>],
    allowed: &[u8],
) -> Result<(), PacketPreflightFailure> {
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty() || value.as_slice() == allowed {
        return Ok(());
    }
    Err(PacketPreflightFailure::LocalConstruction)
}

pub(super) fn header_value(value: &[u8]) -> Result<HeaderValue, PacketPreflightFailure> {
    HeaderValue::from_bytes(value).map_err(|_| PacketPreflightFailure::LocalConstruction)
}

pub(super) fn append_cookie_fields(
    target: &mut http::HeaderMap,
    name: &HeaderName,
    mut value: &[u8],
) -> Result<(), PacketPreflightFailure> {
    while let Some(index) = value.iter().position(|byte| *byte == b';') {
        let Some((field, rest)) = value.split_at_checked(index) else {
            break;
        };
        target.append(name.clone(), header_value(field)?);
        value = rest.get(1..).unwrap_or(&[]);
        while let Some(stripped) = value.strip_prefix(b" ") {
            value = stripped;
        }
    }
    if !value.is_empty() {
        target.append(name.clone(), header_value(value)?);
    }
    Ok(())
}

pub(super) fn should_send_content_length(method: &Method, content_length: u64) -> bool {
    content_length > 0
        || (content_length == 0 && matches!(method.as_str(), "POST" | "PUT" | "PATCH"))
}

pub(super) fn preflight_for(cancellation: &CancellationToken) -> PacketPreflightFailure {
    if cancellation.is_cancelled() {
        PacketPreflightFailure::Cancelled
    } else {
        PacketPreflightFailure::Unavailable
    }
}

pub(super) fn context_is_cancelled(
    cancellation: &CancellationToken,
    request_cancellation: Option<&H2RequestCancellation>,
) -> bool {
    cancellation.is_cancelled()
        || request_cancellation.is_some_and(H2RequestCancellation::is_cancelled)
}

pub(super) fn preflight_for_context(
    cancellation: &CancellationToken,
    request_cancellation: Option<&H2RequestCancellation>,
) -> PacketPreflightFailure {
    if context_is_cancelled(cancellation, request_cancellation) {
        PacketPreflightFailure::Cancelled
    } else {
        PacketPreflightFailure::Unavailable
    }
}

pub(super) fn bounded_header_deadline(
    header_timeout: Duration,
    outer_deadline: Option<Instant>,
) -> Result<Instant, PacketPreflightFailure> {
    let now = Instant::now();
    if outer_deadline.is_some_and(|deadline| now >= deadline) {
        return Err(PacketPreflightFailure::Unavailable);
    }
    let header_deadline = now
        .checked_add(header_timeout)
        .ok_or(PacketPreflightFailure::LocalConstruction)?;
    let deadline = outer_deadline.map_or(header_deadline, |outer| header_deadline.min(outer));
    if now >= deadline {
        Err(PacketPreflightFailure::Unavailable)
    } else {
        Ok(deadline)
    }
}

pub(super) fn spawn_parent_worker(
    stream: crate::RealityClientStream,
    cancellation: CancellationToken,
    command_capacity: usize,
    workers: &H2ParentWorkerRegistry,
    physical: H2ParentSocketPermits,
) -> io::Result<ParentHandle> {
    spawn_parent_worker_with_stream(
        move || EstablishedRealityAsyncStream::from_established(stream),
        cancellation,
        command_capacity,
        workers,
        physical,
    )
}

pub(super) fn spawn_parent_worker_with_stream<F, IO>(
    make_stream: F,
    cancellation: CancellationToken,
    command_capacity: usize,
    workers: &H2ParentWorkerRegistry,
    physical: H2ParentSocketPermits,
) -> io::Result<ParentHandle>
where
    F: FnOnce() -> io::Result<IO> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (commands, receiver) = mpsc::channel(command_capacity);
    let healthy = Arc::new(AtomicBool::new(true));
    let worker_healthy = Arc::clone(&healthy);
    let worker_cancellation = cancellation.clone();
    let (started_tx, started_rx) = std_mpsc::sync_channel(1);
    let worker_id = NEXT_WORKER_ID.fetch_add(1, Ordering::Relaxed);
    let control_frames = workers.control_frames.clone();
    let numeric = Arc::clone(&workers.numeric);
    let pending = (make_stream, physical);

    let worker = thread::Builder::new()
        .name(format!("weneed-h2-parent-{worker_id}"))
        .spawn(move || {
            let pending = pending;
            let runtime_healthy = Arc::clone(&worker_healthy);
            let runtime_started = started_tx.clone();
            let result = RuntimeBuilder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .and_then(|runtime| {
                    let (make_stream, _physical) = pending;
                    let runtime = runtime;
                    runtime.block_on(async move {
                        let stream = make_stream()?;
                        let _ = runtime_started.send(Ok(()));
                        let context = ParentCancellation {
                            token: worker_cancellation,
                            policy: ParentWaitPolicy::SyncPoll,
                            counters: Arc::new(ParentDriverCounters::with_control_observer(
                                control_frames,
                                worker_id,
                                numeric,
                            )),
                        };
                        let _ = std::pin::pin!(run_parent_driver(
                            stream,
                            receiver,
                            runtime_healthy,
                            context
                        ))
                        .await;
                        Ok(())
                    })
                });
            worker_healthy.store(false, Ordering::Release);
            if let Err(error) = result {
                let _ = started_tx.send(Err(error));
            }
        })?;
    if let Err(worker) = workers.register(worker) {
        cancellation.cancel();
        let _ = worker.join();
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Reality H2 parent worker admission is closed",
        ));
    }

    match started_rx.recv() {
        Ok(Ok(())) => Ok(ParentHandle {
            commands,
            healthy,
            cancellation,
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        }),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::other(
            "Reality H2 parent worker exited before startup",
        )),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) async fn run_parent_worker<IO>(
    stream: IO,
    receiver: mpsc::Receiver<ParentCommand>,
    healthy: Arc<AtomicBool>,
    cancellation: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _ = run_parent_driver(stream, receiver, healthy, cancellation.into()).await;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum HandshakeOutcome {
    #[default]
    Pending,
    Completed,
    Failed,
}

#[derive(Default)]
pub(super) struct H2ParentDriverReport {
    pub(super) handshake: HandshakeOutcome,
    pub(super) connection_result: Option<Result<(), h2::Error>>,
    pub(super) connection_join_error: Option<tokio::task::JoinError>,
    pub(super) connection_aborted: bool,
    pub(super) parent_cancelled: bool,
    pub(super) requests_joined: usize,
    pub(super) request_join_errors: Vec<tokio::task::JoinError>,
    pub(super) streams_opened: u64,
    pub(super) send_capacity_waits: u64,
}

impl H2ParentDriverReport {
    pub(super) fn handshake_failed(&self) -> bool {
        self.handshake == HandshakeOutcome::Failed
    }
}
impl std::fmt::Debug for H2ParentDriverReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2ParentDriverReport")
            .field(
                "handshake_completed",
                &(self.handshake == HandshakeOutcome::Completed),
            )
            .field("handshake_failed", &self.handshake_failed())
            .field("connection_result", &self.connection_result)
            .field("connection_join_error", &self.connection_join_error)
            .field("connection_aborted", &self.connection_aborted)
            .field("parent_cancelled", &self.parent_cancelled)
            .field("requests_joined", &self.requests_joined)
            .field("request_join_errors", &self.request_join_errors)
            .field("streams_opened", &self.streams_opened)
            .field("send_capacity_waits", &self.send_capacity_waits)
            .finish()
    }
}

#[derive(Default)]
pub(super) struct ParentTaskState {
    pub(super) requests: JoinSet<bool>,
    pub(super) connection: Option<tokio::task::JoinHandle<Result<(), h2::Error>>>,
    pub(super) receipts: HashMap<tokio::task::Id, H2RequestJoinReceipt>,
    pub(super) report: H2ParentDriverReport,
}

pub(super) struct ParentTaskOwnership {
    pub(super) state: Mutex<ParentTaskState>,
    pub(super) counters: Arc<ParentDriverCounters>,
    #[cfg(feature = "experimental-h2-async")]
    pub(super) completion: Arc<ParentCompletion>,
    #[cfg(not(feature = "experimental-h2-async"))]
    pub(super) _completion_owner: Arc<ParentCompletion>,
    pub(super) progress: Arc<Notify>,
}

impl ParentTaskOwnership {
    pub(super) fn new(counters: Arc<ParentDriverCounters>) -> Self {
        Self::with_progress(counters, Arc::default())
    }
    pub(super) fn with_progress(counters: Arc<ParentDriverCounters>, progress: Arc<Notify>) -> Self {
        let completion = Arc::new(ParentCompletion {
            #[cfg(feature = "experimental-h2-async")]
            progress: Arc::clone(&progress),
            #[cfg(not(feature = "experimental-h2-async"))]
            _progress_owner: Arc::clone(&progress),
            ..Default::default()
        });
        Self {
            state: Mutex::default(),
            counters,
            #[cfg(feature = "experimental-h2-async")]
            completion,
            #[cfg(not(feature = "experimental-h2-async"))]
            _completion_owner: completion,
            progress,
        }
    }
    pub(super) fn start_connection<F>(&self, future: F)
    where
        F: Future<Output = Result<(), h2::Error>> + Send + 'static,
    {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let completion = NotifyOwnerDrop(Arc::clone(&self.progress));
        state.connection = Some(tokio::spawn(async move {
            let _completion = completion;
            future.await
        }));
        self.counters
            .connection_tasks_started
            .fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn spawn<F>(&self, future: F, slots: u64, receipt: Option<H2RequestJoinReceipt>)
    where
        F: Future<Output = bool> + Send + 'static,
    {
        self.counters
            .request_owners_created
            .fetch_add(1, Ordering::Relaxed);
        let owner = RequestOwnerDrop(Arc::clone(&self.counters), Arc::clone(&self.progress));
        let counters = Arc::clone(&self.counters);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let task = state.requests.spawn(async move {
            let _owner = owner;
            let result = future.await;
            counters
                .request_tasks_returned
                .fetch_add(1, Ordering::Relaxed);
            counters.requests_inflight.fetch_sub(1, Ordering::Relaxed);
            result
        });
        self.counters
            .request_tasks_started
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .requests_inflight
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .request_slots_started
            .fetch_add(slots, Ordering::Relaxed);
        if let Some(receipt) = receipt {
            state.receipts.insert(task.id(), receipt);
        }
    }
    pub(super) fn requests_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requests
            .is_empty()
    }
    pub(super) fn connection_completed_cleanly(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.connection.is_none()
            && state.report.connection_join_error.is_none()
            && matches!(state.report.connection_result, Some(Ok(())))
    }
    pub(super) fn abort_requests(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requests
            .abort_all();
    }
    pub(super) fn abort_connection(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(connection) = &state.connection {
            connection.abort();
            state.report.connection_aborted = true;
        }
    }
    pub(super) async fn join_next(&self) -> Option<bool> {
        std::future::poll_fn(|cx| {
            let (retire, receipt, outcome) = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let next = match state.requests.poll_join_next_with_id(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => return Poll::Ready(None),
                    Poll::Ready(Some(next)) => next,
                };
                state.report.requests_joined += 1;
                self.counters
                    .request_tasks_joined
                    .fetch_add(1, Ordering::Relaxed);
                match next {
                    Ok((id, retire)) => (
                        retire,
                        state.receipts.remove(&id),
                        H2RequestJoinOutcome::Joined,
                    ),
                    Err(error) => {
                        let receipt = state.receipts.remove(&error.id());
                        let outcome = if error.is_panic() {
                            self.counters
                                .request_tasks_panicked_joined
                                .fetch_add(1, Ordering::Relaxed);
                            H2RequestJoinOutcome::Panicked
                        } else {
                            self.counters
                                .request_tasks_cancelled_joined
                                .fetch_add(1, Ordering::Relaxed);
                            H2RequestJoinOutcome::Cancelled
                        };
                        state.report.request_join_errors.push(error);
                        (true, receipt, outcome)
                    }
                }
            };
            // Notify outside the owner lock, only after this actual join.
            if let Some(receipt) = receipt {
                receipt.publish(outcome);
            }
            Poll::Ready(Some(retire))
        })
        .await
    }
    pub(super) async fn join_connection(&self) {
        std::future::poll_fn(|cx| {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(connection) = state.connection.as_mut() else {
                return Poll::Ready(());
            };
            let result = match std::pin::Pin::new(connection).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            };
            state.connection = None;
            self.counters
                .connection_tasks_joined
                .fetch_add(1, Ordering::Relaxed);
            match result {
                Ok(result) => state.report.connection_result = Some(result),
                Err(error) => state.report.connection_join_error = Some(error),
            }
            Poll::Ready(())
        })
        .await;
    }
    pub(super) async fn cleanup(&self) {
        self.abort_requests();
        self.abort_connection();
        while self.join_next().await.is_some() {}
        self.join_connection().await;
    }

    /// B2-c-lite graceful retire close: the caller already drained in-flight
    /// requests and released its sender, so the h2 connection can complete on
    /// its own and the peer sees an orderly close (FIN) instead of an abortive
    /// one. Bounded by `grace`; on timeout it falls back to the original abort
    /// path. Already-aborted connections (cancellation path) keep their exact
    /// original behavior. Never hangs.
    pub(super) async fn cleanup_graceful(&self, grace: Duration) {
        self.abort_requests();
        let already_aborted = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report
            .connection_aborted;
        if already_aborted {
            while self.join_next().await.is_some() {}
            self.join_connection().await;
            return;
        }
        let join = self.join_connection();
        tokio::pin!(join);
        let completed = tokio::select! {
            biased;
            () = &mut join => true,
            () = tokio::time::sleep(grace) => false,
        };
        if !completed {
            self.abort_connection();
            self.join_connection().await;
        }
        while self.join_next().await.is_some() {}
    }
    pub(super) fn take_report(&self) -> H2ParentDriverReport {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut report = std::mem::take(&mut state.report);
        report.streams_opened = self.counters.streams_opened.load(Ordering::Relaxed);
        report.send_capacity_waits = self.counters.send_capacity_waits.load(Ordering::Relaxed);
        report
    }
    #[cfg(feature = "experimental-h2-async")]
    pub(super) fn parent_joined(&self) {
        self.completion.joined.store(true, Ordering::Release);
        self.completion.changed.notify_waiters();
    }
}

pub(super) fn reject_queued(receiver: &mut mpsc::Receiver<ParentCommand>) {
    receiver.close();
    let mut wiped = 0u64;
    while let Ok(command) = receiver.try_recv() {
        wiped += 1;
        command.reject_unstarted();
    }
    crate::h2_diag_observe::note_wiped(wiped);
}

pub(super) async fn run_parent_driver<IO>(
    stream: IO,
    receiver: mpsc::Receiver<ParentCommand>,
    healthy: Arc<AtomicBool>,
    cancellation: ParentCancellation,
) -> H2ParentDriverReport
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ownership = Arc::new(ParentTaskOwnership::new(Arc::clone(&cancellation.counters)));
    run_parent_driver_owned(
        stream,
        receiver,
        healthy,
        cancellation,
        Arc::clone(&ownership),
    )
    .await;
    ownership.take_report()
}

pub(super) async fn drive_parent_commands(
    receiver: &mut mpsc::Receiver<ParentCommand>,
    context: (&ParentCancellation, &ParentRetirement),
    ownership: &Arc<ParentTaskOwnership>,
    sender: &SendRequest<Bytes>,
    accepting: &mut bool,
) -> bool {
    let (cancellation, retirement) = context;
    let mut connection_pending = true;
    loop {
        if !*accepting && ownership.requests_empty() {
            return true;
        }
        tokio::select! {
            biased;
            () = ownership.join_connection(), if connection_pending => {
                retirement.retire();
                receiver.close();
                if !cancellation.policy.is_native() || !ownership.connection_completed_cleanly() {
                    ownership.abort_requests();
                    return false;
                }
                // H2 can finish after receiving END while an admitted body
                // owner still holds DATA behind the bounded application queue.
                // Keep its original backpressure/cancellation lifetime. The
                // existing parent close grace starts after these owners join.
                reject_queued(receiver);
                *accepting = false;
                connection_pending = false;
            }
            () = wait_cancelled(ParentCancellation::clone(cancellation)) => {
                ownership.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).report.parent_cancelled = true;
                retirement.retire();
                receiver.close();
                ownership.abort_requests();
                ownership.abort_connection();
                return false;
            }
            () = retirement.changed.notified(), if *accepting => {
                reject_queued(&mut *receiver);
                *accepting = false;
            }
            // A continuously ready command queue must not starve real joins
            // or accumulate completed request/receipt owners indefinitely.
            completed = ownership.join_next(), if !ownership.requests_empty() => {
                if completed == Some(true) {
                    retirement.retire();
                    reject_queued(&mut *receiver);
                    *accepting = false;
                }
            }
            command = receiver.recv(), if *accepting => {
                match command {
                    Some(command) => {
                        spawn_request(
                            ownership,
                            sender.clone(),
                            command,
                            ParentCancellation::clone(cancellation),
                            ParentRetirement::clone(retirement),
                        );
                    }
                    None => *accepting = false,
                }
            }
        }
    }
}

pub(super) fn observe_parent_exit(retirement: &ParentRetirement, ownership: &ParentTaskOwnership) {
    let diag_peer_max = retirement
        .long_gets
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .peer_max;
    crate::h2_diag_observe::note_lifecycle_event("parent:exit", || {
        format!(
            "streams_opened={};requests_inflight={};send_capacity_waits={};peer_max_send_streams={}",
            ownership.counters.streams_opened.load(Ordering::Relaxed),
            ownership.counters.requests_inflight.load(Ordering::Relaxed),
            ownership
                .counters
                .send_capacity_waits
                .load(Ordering::Relaxed),
            diag_peer_max.map_or_else(|| "unknown".to_string(), |maximum| maximum.to_string())
        )
    });
}

