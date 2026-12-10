// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AmbiguousPacketFailure, Arc, AtomicBool, CANCELLATION_POLL_INTERVAL, CONTENT_LENGTH,
    CancellationToken, ClientConnectionLifetime, Condvar, DEFAULT_COMMAND_CAPACITY, Duration,
    EstablishedRealityClient, H2ParentWorkerRegistry, H2PendingStreamingResponse,
    H2RequestCancellation, H2StreamUpPost, H2StreamingUpload, Instant, IpAddr, Mutex,
    PacketCommittedOutcome, PacketHttpRequest, PacketParent, PacketParentLease, PacketParentPool,
    PacketPreflightFailure, PacketTerminalFailure, PacketUncommittedExchange, PlatformNetwork,
    PlatformNetworkPurpose, PreparedRequest, RealityClientConnector, RealityClientDeadlinePolicy,
    RealityClientPhase, Request, STREAM_BODY_CAPACITY, SocketAddr, Version, io, mpsc, oneshot,
    prepare_request, reality_h2_alpn_is_compatible, std_mpsc, with_linked_cancellation,
};
#[cfg(feature = "experimental-h2-async")]
use super::Notify;
#[cfg(any(test, feature = "test-support"))]
use super::Ordering;
use super::commands_streaming::{
    PacketCommand, ParentCommand, ParentHandle, StreamingCommand, StreamingPairCommand,
    StreamingPairPermits, StreamingUploadCommand, StreamingUploadControl, StreamingUploadReply,
    check_streaming_command_context, reserve_streaming_command, wait_streaming_reservation,
};
use super::request_prep::{
    HeaderNormalizationState, append_normalized_header, bounded_header_deadline,
    context_is_cancelled, finish_normalized_headers, preflight_for, preflight_for_context,
    spawn_parent_worker, spawn_parent_worker_with_stream,
};
#[cfg(any(test, feature = "test-support"))]
use super::request_prep::run_parent_worker;

/// One reusable Reality-over-H2 physical parent for packet-up POST requests.
///
/// The pool is intentionally synchronous at its public boundary because the
/// R6R packet driver is synchronous. Each physical parent owns a bounded Tokio
/// worker; no request enters that worker until [`RealityH2PacketParentExchange::commit`].
pub struct RealityH2PacketParentPool {
    pub(super) spawner: Arc<dyn ParentSpawner>,
    pub(super) cancellation: CancellationToken,
    pub(super) command_capacity: usize,
    pub(super) selection: ParentSelection,
    pub(super) _workers: H2ParentWorkerRegistry,
}

pub(super) struct ParentSelection {
    pub(super) state: Mutex<ParentSelectionState>,
    pub(super) changed: Condvar,
}

#[derive(Default)]
pub(super) struct ParentSelectionState {
    pub(super) current: Option<ParentHandle>,
    pub(super) creating: bool,
}

impl ParentSelection {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(ParentSelectionState::default()),
            changed: Condvar::new(),
        }
    }

    pub(super) fn publish(&self, parent: ParentHandle) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current = Some(parent);
        self.changed.notify_all();
    }
}

pub(super) struct ParentCreationGuard<'a> {
    pub(super) selection: &'a ParentSelection,
    pub(super) completed: bool,
}

impl ParentCreationGuard<'_> {
    pub(super) fn finish(&mut self, parent: Option<&ParentHandle>) {
        let mut state = self
            .selection
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(parent) = parent {
            state.current = Some(parent.clone());
        }
        state.creating = false;
        self.completed = true;
        self.selection.changed.notify_all();
    }
}

impl Drop for ParentCreationGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.selection
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .creating = false;
        self.selection.changed.notify_all();
    }
}

pub struct H2SyncStreamingPairRequest {
    pub upload_request: Request<()>,
    pub download_request: Request<()>,
    pub header_timeout: Duration,
    pub upload_cancellation: CancellationToken,
    pub download_cancellation: H2RequestCancellation,
    pub outer_deadline: Option<Instant>,
}

impl RealityH2PacketParentPool {
    #[must_use]
    pub fn new(
        connector: Arc<RealityClientConnector>,
        address: SocketAddr,
        cancellation: CancellationToken,
    ) -> Self {
        Self::new_with_context(
            connector,
            address,
            None,
            cancellation,
            H2ParentWorkerRegistry::new(),
        )
    }

    #[must_use]
    pub fn new_with_context(
        connector: Arc<RealityClientConnector>,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        workers: H2ParentWorkerRegistry,
    ) -> Self {
        Self {
            spawner: Arc::new(RealityParentSpawner {
                connector,
                address,
                source,
                workers: workers.clone(),
            }),
            cancellation,
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            selection: ParentSelection::new(),
            _workers: workers,
        }
    }

    #[must_use]
    pub fn new_with_tls_context(
        connector: Arc<crate::ordinary_tls_h2::OrdinaryTlsH2Connector>,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        workers: H2ParentWorkerRegistry,
    ) -> Self {
        Self {
            spawner: Arc::new(TlsParentSpawner {
                connector,
                address,
                source,
                workers: workers.clone(),
            }),
            cancellation,
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            selection: ParentSelection::new(),
            _workers: workers,
        }
    }

    #[must_use]
    pub fn new_plain_with_context(
        platform: PlatformNetwork,
        deadlines: RealityClientDeadlinePolicy,
        address: SocketAddr,
        source: Option<IpAddr>,
        cancellation: CancellationToken,
        workers: H2ParentWorkerRegistry,
    ) -> Self {
        Self {
            spawner: Arc::new(PlainParentSpawner {
                platform,
                deadlines,
                address,
                source,
                workers: workers.clone(),
            }),
            cancellation,
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            selection: ParentSelection::new(),
            _workers: workers,
        }
    }

    pub(super) fn fresh_parent(
        &self,
        outer_deadline: Option<Instant>,
        request_cancellation: Option<&H2RequestCancellation>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(&self.cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        self.spawner.spawn(
            &self.cancellation,
            request_cancellation,
            self.command_capacity,
            outer_deadline,
        )
    }

    pub(super) fn select_parent(
        &self,
        requirement: PacketParent,
        outer_deadline: Option<Instant>,
        request_cancellation: Option<&H2RequestCancellation>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(&self.cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }

        match requirement {
            PacketParent::Existing => loop {
                if context_is_cancelled(&self.cancellation, request_cancellation) {
                    return Err(PacketPreflightFailure::Cancelled);
                }
                if outer_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Err(PacketPreflightFailure::Unavailable);
                }

                let mut state = self
                    .selection
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(current) = state.current.as_ref()
                    && current.is_healthy()
                {
                    return Ok(current.clone());
                }
                state.current = None;
                if !state.creating {
                    state.creating = true;
                    drop(state);
                    let mut creation = ParentCreationGuard {
                        selection: &self.selection,
                        completed: false,
                    };
                    let result = self.fresh_parent(outer_deadline, request_cancellation);
                    creation.finish(result.as_ref().ok());
                    return result;
                }

                let wait = outer_deadline.map_or(CANCELLATION_POLL_INTERVAL, |deadline| {
                    CANCELLATION_POLL_INTERVAL
                        .min(deadline.saturating_duration_since(Instant::now()))
                });
                let (next, _) = self
                    .selection
                    .changed
                    .wait_timeout(state, wait.max(Duration::from_millis(1)))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(next);
            },
            PacketParent::Fresh => {
                let parent = self.fresh_parent(outer_deadline, request_cancellation)?;
                self.selection.publish(parent.clone());
                Ok(parent)
            }
        }
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_streaming_request(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<H2PendingStreamingResponse, PacketPreflightFailure> {
        self.stage_streaming_request_with_deadline(requirement, request, header_timeout, None)
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn acquire_packet_with_cancellations(
        &self,
        requirement: PacketParent,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<RealityH2PacketParentLease, PacketPreflightFailure> {
        if request_cancellation.is_cancelled()
            || outer_deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let handle =
            self.select_parent(requirement, outer_deadline, Some(&request_cancellation))?;
        Ok(RealityH2PacketParentLease {
            handle,
            request_cancellation: Some(request_cancellation),
            outer_deadline,
        })
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_streaming_request_with_deadline(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        outer_deadline: Option<Instant>,
    ) -> Result<H2PendingStreamingResponse, PacketPreflightFailure> {
        self.stage_streaming_request_inner(
            requirement,
            request,
            header_timeout,
            None,
            outer_deadline,
        )
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn stage_streaming_request_with_cancellations(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<H2PendingStreamingResponse, PacketPreflightFailure> {
        self.stage_streaming_request_inner(
            requirement,
            request,
            header_timeout,
            Some(request_cancellation),
            outer_deadline,
        )
    }

    pub(super) fn stage_streaming_request_inner(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: Option<H2RequestCancellation>,
        outer_deadline: Option<Instant>,
    ) -> Result<H2PendingStreamingResponse, PacketPreflightFailure> {
        let request = normalize_streaming_request(request)?;
        let deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let handle =
            self.select_parent(requirement, outer_deadline, request_cancellation.as_ref())?;
        if context_is_cancelled(&self.cancellation, request_cancellation.as_ref()) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let permit = reserve_streaming_command(&handle, deadline, request_cancellation.as_ref())?;
        let (reply, response) = std_mpsc::sync_channel(1);
        check_streaming_command_context(&handle, deadline, request_cancellation.as_ref())?;
        permit.send(ParentCommand::Streaming(StreamingCommand {
            request,
            header_deadline: deadline,
            request_cancellation,
            reply: reply.into(),
            preserve_packet_upload_slot: true,
        }));
        Ok(H2PendingStreamingResponse { response })
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn open_streaming_upload_request(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: CancellationToken,
    ) -> Result<(H2StreamingUpload, H2PendingStreamingResponse), PacketPreflightFailure> {
        self.open_streaming_upload_request_with_deadline(
            requirement,
            request,
            header_timeout,
            request_cancellation,
            None,
        )
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn open_streaming_upload_request_with_deadline(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
        request_cancellation: CancellationToken,
        outer_deadline: Option<Instant>,
    ) -> Result<(H2StreamingUpload, H2PendingStreamingResponse), PacketPreflightFailure> {
        let request_cancellation = H2RequestCancellation::single(request_cancellation);
        if request_cancellation.is_cancelled() {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let request = normalize_streaming_upload_request(request)?;
        let deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let handle =
            self.select_parent(requirement, outer_deadline, Some(&request_cancellation))?;
        if context_is_cancelled(&self.cancellation, Some(&request_cancellation)) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let permit = reserve_streaming_command(&handle, deadline, Some(&request_cancellation))?;
        let (body, body_receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
        let (abort, aborted) = oneshot::channel();
        let control = Arc::new(StreamingUploadControl {
            body,
            #[cfg(feature = "experimental-h2-async")]
            abort_changed: Notify::new(),
            abort: Mutex::new(Some(abort)),
            aborted: AtomicBool::new(false),
            parent_cancellation: handle.cancellation.clone(),
            request_cancellation: request_cancellation.clone(),
            stream_up_post: None,
        });
        let (reply, response) = std_mpsc::sync_channel(1);
        check_streaming_command_context(&handle, deadline, Some(&request_cancellation))?;
        permit.send(ParentCommand::StreamingUpload(StreamingUploadCommand {
            request,
            header_deadline: deadline,
            body: body_receiver,
            aborted,
            request_cancellation,
            reply: StreamingUploadReply::Response(reply.into()),
        }));
        Ok((
            H2StreamingUpload {
                control,
                write_closed: false,
            },
            H2PendingStreamingResponse { response },
        ))
    }

    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    pub fn open_stream_up_with_deadline(
        &self,
        requirement: PacketParent,
        download_pool: Option<&Self>,
        pair: H2SyncStreamingPairRequest,
        post: Arc<H2StreamUpPost>,
    ) -> Result<(H2StreamingUpload, H2PendingStreamingResponse), PacketPreflightFailure> {
        self.stage_streaming_pair(
            requirement,
            download_pool,
            pair,
            StreamingUploadReply::StreamUp(post),
        )
    }

    #[cfg(test)]
    pub(super) fn open_streaming_pair_with_deadline(
        &self,
        requirement: PacketParent,
        pair: H2SyncStreamingPairRequest,
    ) -> Result<
        (
            H2StreamingUpload,
            H2PendingStreamingResponse,
            H2PendingStreamingResponse,
        ),
        PacketPreflightFailure,
    > {
        let (reply, post) = std_mpsc::sync_channel(1);
        let (upload, get) = self.stage_streaming_pair(
            requirement,
            None,
            pair,
            StreamingUploadReply::Response(reply.into()),
        )?;
        Ok((upload, H2PendingStreamingResponse { response: post }, get))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Streaming pair atomically consumes and rolls back the two original slots together"
    )]
    pub(super) fn stage_streaming_pair(
        &self,
        requirement: PacketParent,
        download_pool: Option<&Self>,
        pair: H2SyncStreamingPairRequest,
        upload_reply: StreamingUploadReply,
    ) -> Result<(H2StreamingUpload, H2PendingStreamingResponse), PacketPreflightFailure> {
        let H2SyncStreamingPairRequest {
            upload_request,
            download_request,
            header_timeout,
            upload_cancellation,
            download_cancellation,
            outer_deadline,
        } = pair;
        // The existing stream-up caller supplies [request, local] for GET and
        // the same request authority for POST. Parent acquisition observes all.
        if !download_cancellation
            .first()
            .same_authority(&upload_cancellation)
        {
            return Err(PacketPreflightFailure::LocalConstruction);
        }
        let upload_request = normalize_streaming_upload_request(upload_request)?;
        let download_request = normalize_streaming_request(download_request)?;
        let upload_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let handle =
            self.select_parent(requirement, outer_deadline, Some(&download_cancellation))?;
        let download_handle = download_pool.map(|pool| {
            pool.select_parent(requirement, outer_deadline, Some(&download_cancellation))
        }).transpose()?;
        let check = || {
            check_streaming_command_context(&handle, upload_deadline, Some(&download_cancellation))
        };
        check()?;
        let permits = if let Some(download_handle) = &download_handle {
            let cancellation = Some(&download_cancellation);
            StreamingPairPermits::Separate {
                upload: reserve_streaming_command(&handle, upload_deadline, cancellation)?,
                download: reserve_streaming_command(download_handle, upload_deadline, cancellation)?,
            }
        } else {
            StreamingPairPermits::Shared(match handle.commands.try_reserve_many(2) {
                Ok(permits) => permits,
                Err(mpsc::error::TrySendError::Full(())) => {
                    wait_streaming_reservation(handle.commands.reserve_many(2), upload_deadline, check)?
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Err(preflight_for_context(
                        &handle.cancellation,
                        Some(&download_cancellation),
                    ));
                }
            })
        };
        check()?;
        // GET's header budget starts after POST command admission. POST
        // retains its earlier deadline for admission and opening the stream.
        let download_deadline = bounded_header_deadline(header_timeout, outer_deadline)?;
        let upload_cancellation = H2RequestCancellation::single(upload_cancellation);
        let (body, body_receiver) = mpsc::channel(STREAM_BODY_CAPACITY);
        let (abort, aborted) = oneshot::channel();
        let control = Arc::new(StreamingUploadControl {
            body,
            #[cfg(feature = "experimental-h2-async")]
            abort_changed: Notify::new(),
            abort: Mutex::new(Some(abort)),
            aborted: AtomicBool::new(false),
            parent_cancellation: handle.cancellation.clone(),
            request_cancellation: upload_cancellation.clone(),
            stream_up_post: upload_reply.stream_up_post().cloned(),
        });
        let (download_reply, download_response) = std_mpsc::sync_channel(1);
        let pair = StreamingPairCommand {
            upload: StreamingUploadCommand {
                request: upload_request,
                header_deadline: upload_deadline,
                body: body_receiver,
                aborted,
                request_cancellation: upload_cancellation,
                reply: upload_reply,
            },
            download: StreamingCommand {
                request: download_request,
                header_deadline: download_deadline,
                request_cancellation: Some(download_cancellation),
                reply: download_reply.into(),
                preserve_packet_upload_slot: false,
            },
        };
        check_streaming_command_context(
            &handle,
            upload_deadline,
            pair.download.request_cancellation.as_ref(),
        )?;
        check_streaming_command_context(
            download_handle.as_ref().unwrap_or(&handle),
            download_deadline,
            pair.download.request_cancellation.as_ref(),
        )?;
        match permits {
            StreamingPairPermits::Shared(mut permits) => {
                let first = permits.next().ok_or(PacketPreflightFailure::LocalConstruction)?;
                let second = permits.next().ok_or(PacketPreflightFailure::LocalConstruction)?;
                // Both streams share one command. The second slot accounts for GET.
                first.send(ParentCommand::StreamingPair(Box::new(pair)));
                second.send(ParentCommand::StreamingPairRequestSlot { deadline: download_deadline });
            }
            StreamingPairPermits::Separate { upload, download } => {
                upload.send(ParentCommand::StreamingUpload(pair.upload));
                download.send(ParentCommand::Streaming(pair.download));
            }
        }
        Ok((
            H2StreamingUpload {
                control,
                write_closed: false,
            },
            H2PendingStreamingResponse {
                response: download_response,
            },
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn with_spawner(spawner: Arc<dyn ParentSpawner>, cancellation: CancellationToken) -> Self {
        Self {
            spawner,
            cancellation,
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            selection: ParentSelection::new(),
            _workers: H2ParentWorkerRegistry::new(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_duplex_test_spawner(
        runtime: tokio::runtime::Handle,
        servers: tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>,
        cancellation: CancellationToken,
    ) -> Self {
        Self::with_spawner(
            Arc::new(DuplexParentSpawner { runtime, servers }),
            cancellation,
        )
    }
}

pub(super) fn normalize_streaming_request(
    mut request: Request<()>,
) -> Result<Request<()>, PacketPreflightFailure> {
    let method = request.method().clone();
    let original = std::mem::take(request.headers_mut());
    let mut normalized = http::HeaderMap::with_capacity(original.len().saturating_add(2));
    let mut state = HeaderNormalizationState::default();
    for name in original.keys() {
        let values = original
            .get_all(name)
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect::<Vec<_>>();
        append_normalized_header(&mut normalized, &mut state, name.as_str(), &values)?;
    }
    finish_normalized_headers(&mut normalized, &method, 0, &state)?;
    *request.headers_mut() = normalized;
    *request.version_mut() = Version::HTTP_2;
    Ok(request)
}

pub(super) fn normalize_streaming_upload_request(
    request: Request<()>,
) -> Result<Request<()>, PacketPreflightFailure> {
    let mut request = normalize_streaming_request(request)?;
    request.headers_mut().remove(CONTENT_LENGTH);
    Ok(request)
}

pub(super) trait ParentSpawner: Send + Sync {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure>;
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct DuplexParentSpawner {
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) servers: tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

#[cfg(any(test, feature = "test-support"))]
impl ParentSpawner for DuplexParentSpawner {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        _outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let (client, server) = tokio::io::duplex(1 << 20);
        self.servers
            .send(server)
            .map_err(|_| PacketPreflightFailure::Unavailable)?;
        let (commands, receiver) = mpsc::channel(command_capacity);
        let healthy = Arc::new(AtomicBool::new(true));
        let worker_healthy = Arc::clone(&healthy);
        let worker_cancellation = cancellation.clone();
        self.runtime.spawn(async move {
            run_parent_worker(
                client,
                receiver,
                Arc::clone(&worker_healthy),
                worker_cancellation,
            )
            .await;
            worker_healthy.store(false, Ordering::Release);
        });
        Ok(ParentHandle {
            commands,
            healthy,
            cancellation: cancellation.clone(),
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        })
    }
}

pub(super) struct RealityParentSpawner {
    pub(super) connector: Arc<RealityClientConnector>,
    pub(super) address: SocketAddr,
    pub(super) source: Option<IpAddr>,
    pub(super) workers: H2ParentWorkerRegistry,
}

pub(super) struct TlsParentSpawner {
    pub(super) connector: Arc<crate::ordinary_tls_h2::OrdinaryTlsH2Connector>,
    pub(super) address: SocketAddr,
    pub(super) source: Option<IpAddr>,
    pub(super) workers: H2ParentWorkerRegistry,
}

pub(super) struct PlainParentSpawner {
    pub(super) platform: PlatformNetwork,
    pub(super) deadlines: RealityClientDeadlinePolicy,
    pub(super) address: SocketAddr,
    pub(super) source: Option<IpAddr>,
    pub(super) workers: H2ParentWorkerRegistry,
}

impl ParentSpawner for PlainParentSpawner {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let physical = self.workers.reserve_physical_parent()?;
        let socket = with_linked_cancellation(
            cancellation,
            request_cancellation,
            |linked| -> io::Result<_> {
                let started = Instant::now();
                let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
                    started,
                    self.deadlines,
                    outer_deadline,
                    linked,
                )
                .map_err(io::Error::other)?;
                let dial = lifetime
                    .phase_at(RealityClientPhase::TcpDial, started)
                    .map_err(io::Error::other)?;
                self.platform
                    .connect_tcp(
                        PlatformNetworkPurpose::FreedomTcp,
                        self.address,
                        self.source,
                        dial.deadline(),
                        self.deadlines.cancellation_poll(),
                        dial.cancellation(),
                    )
                    .map_err(io::Error::other)
            },
        )
        .map_err(|_| preflight_for_context(cancellation, request_cancellation))?;
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        spawn_parent_worker_with_stream(
            move || {
                socket.set_nodelay(true)?;
                socket.set_nonblocking(true)?;
                tokio::net::TcpStream::from_std(socket)
            },
            cancellation.clone(),
            command_capacity,
            &self.workers,
            physical,
        )
        .map_err(|_| preflight_for_context(cancellation, request_cancellation))
    }
}

impl ParentSpawner for TlsParentSpawner {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let physical = self.workers.reserve_physical_parent()?;
        let (socket, connection) =
            with_linked_cancellation(cancellation, request_cancellation, |linked| {
                self.connector
                    .connect(self.address, self.source, outer_deadline, &linked)
            })
            .map_err(|_| preflight_for_context(cancellation, request_cancellation))?;
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let tls_guard = self.connector.capture_guard(connection.peer_certificates());
        let handle = spawn_parent_worker_with_stream(
            move || {
                socket.set_nonblocking(true)?;
                Ok(crate::reality_async::RustlsAsyncStream::from_client(
                    tokio::net::TcpStream::from_std(socket)?,
                    connection,
                ))
            },
            cancellation.clone(),
            command_capacity,
            &self.workers,
            physical,
        )
        .map_err(|_| preflight_for_context(cancellation, request_cancellation))?;
        if let Some(guard) = tls_guard {
            let _ = handle.tls_guard.set(guard);
        }
        Ok(handle)
    }
}

impl ParentSpawner for RealityParentSpawner {
    fn spawn(
        &self,
        cancellation: &CancellationToken,
        request_cancellation: Option<&H2RequestCancellation>,
        command_capacity: usize,
        outer_deadline: Option<Instant>,
    ) -> Result<ParentHandle, PacketPreflightFailure> {
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let physical = self.workers.reserve_physical_parent()?;
        let established =
            with_linked_cancellation(cancellation, request_cancellation, |linked_cancellation| {
                self.connector.connect_with_context(
                    self.address,
                    self.source,
                    outer_deadline,
                    linked_cancellation,
                )
            })
            .map_err(|_| preflight_for_context(cancellation, request_cancellation))?;
        if context_is_cancelled(cancellation, request_cancellation) {
            return Err(PacketPreflightFailure::Cancelled);
        }
        let stream = match established {
            EstablishedRealityClient::RealityAuthenticated(stream) => stream,
            EstablishedRealityClient::WebPkiFallback(stream) => {
                self.connector.crawl_webpki_fallback_sync(stream);
                return Err(PacketPreflightFailure::Unavailable);
            }
        };
        if !reality_h2_alpn_is_compatible(stream.negotiated_alpn()) {
            return Err(PacketPreflightFailure::Unavailable);
        }
        spawn_parent_worker(
            stream,
            cancellation.clone(),
            command_capacity,
            &self.workers,
            physical,
        )
        .map_err(|_| preflight_for(cancellation))
    }
}

impl PacketParentPool for RealityH2PacketParentPool {
    type Lease = RealityH2PacketParentLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let handle = self.select_parent(requirement, None, None)?;
        Ok(RealityH2PacketParentLease {
            handle,
            request_cancellation: None,
            outer_deadline: None,
        })
    }
}

/// A healthy physical parent selected before request ownership is transferred.
pub struct RealityH2PacketParentLease {
    pub(super) handle: ParentHandle,
    pub(super) request_cancellation: Option<H2RequestCancellation>,
    pub(super) outer_deadline: Option<Instant>,
}

impl PacketParentLease for RealityH2PacketParentLease {
    type Exchange = RealityH2PacketParentExchange;

    fn stage(self, request: PacketHttpRequest) -> Result<Self::Exchange, PacketPreflightFailure> {
        if context_is_cancelled(
            &self.handle.cancellation,
            self.request_cancellation.as_ref(),
        ) || self
            .outer_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PacketPreflightFailure::Cancelled);
        }
        if !self.handle.is_healthy() {
            return Err(PacketPreflightFailure::Unavailable);
        }
        let prepared = prepare_request(&request)?;
        let permit = self
            .handle
            .commands
            .clone()
            .try_reserve_owned()
            .map_err(|_| preflight_for(&self.handle.cancellation))?;
        Ok(RealityH2PacketParentExchange {
            permit,
            prepared,
            cancellation: self.handle.cancellation,
            request_cancellation: self.request_cancellation,
            outer_deadline: self.outer_deadline,
        })
    }
}

/// A locally staged request holding bounded worker capacity but no HTTP handoff.
pub struct RealityH2PacketParentExchange {
    pub(super) permit: mpsc::OwnedPermit<ParentCommand>,
    pub(super) prepared: PreparedRequest,
    pub(super) cancellation: CancellationToken,
    pub(super) request_cancellation: Option<H2RequestCancellation>,
    pub(super) outer_deadline: Option<Instant>,
}

impl PacketUncommittedExchange for RealityH2PacketParentExchange {
    fn commit(self) -> PacketCommittedOutcome {
        if context_is_cancelled(&self.cancellation, self.request_cancellation.as_ref()) {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let Some(mut write_deadline) = Instant::now().checked_add(self.prepared.write_timeout)
        else {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction);
        };
        if let Some(outer_deadline) = self.outer_deadline {
            write_deadline = write_deadline.min(outer_deadline);
        }
        if Instant::now() >= write_deadline {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled);
        }
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        self.permit.send(ParentCommand::Packet(PacketCommand {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            test_packet: None,
            prepared: self.prepared,
            write_deadline,
            outer_deadline: self.outer_deadline,
            request_cancellation: self.request_cancellation,
            reply: reply_tx.into(),
        }));
        match reply_rx.recv() {
            Ok(outcome) => outcome,
            Err(_) if self.cancellation.is_cancelled() => {
                PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
            }
            Err(_) => PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost),
        }
    }
}

