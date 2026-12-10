// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncReliableDownlinkOptions, AtomicBool, CancellationToken, Cursor, Duration,
    EndpointInner, H2ReadTransport, H2XmuxContinuationOwner, H2XmuxPacketUpSession,
    H2XmuxRequestLease, Host, Instant, IpAddr, Mutex, NativeH2ParentPool,
    NativeH2RegistryReport, NativePacketMetrics, NativeReadState, NativeReliableDownlinkReader,
    NativeResponseBody, Network, Notify, Ordering, OwnedSemaphorePermit, PacketParent,
    PendingPlainVlessOutbound,
    PreparedRequestSet, Request, RoutingDestination, SessionShared, StreamingReadState,
    SystemPacketRequestRandom, UploadReadyVlessXhttpH2AsyncSession, VlessDestination,
    VlessPayloadProgress, VlessResponsePhase, VlessXhttpClientMode,
    VlessXhttpClientSessionError, VlessXhttpH2AsyncClientEndpoint, VlessXhttpH2AsyncCounters,
    VlessXhttpH2AsyncEndpointReport, VlessXhttpH2AsyncPacketWriteHalf,
    VlessXhttpH2AsyncReadHalf, VlessXhttpH2AsyncStreamCounters,
    VlessXhttpH2AsyncStreamingWriteHalf, Weak, XhttpRequestCancellation, io,
    materialize_stream_template, normal_close155, oneshot, to_vless_destination,
};
use super::driver::SessionTasks;
use super::endpoint_types::{
    AckObserver, EndpointShutdownCompletion, NativeDownlinkTransport, NativeParents,
    PacketObserver, Receipts, retain_receipt,
};
use super::session::{EstablishmentGuard, add_packet_metrics, require_runtime};

pub(super) struct AdmissionGuard {
    pub(super) endpoint: Arc<EndpointInner>,
    pub(super) _permit: OwnedSemaphorePermit,
}
impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.endpoint.admissions.fetch_sub(1, Ordering::AcqRel);
        self.endpoint.admissions_changed.notify_waiters();
    }
}

impl VlessXhttpH2AsyncClientEndpoint {
    #[cfg(any(test, feature = "test-support"))]
    /// # Panics
    ///
    /// Panics if an internal test-harness invariant assertion fails.
    pub fn set_recovery40(&self, registry: Arc<crate::h2_recovery_probe40::Registry>) {
        assert_eq!(self.inner.next_id.load(Ordering::Acquire), 1);
        let mut slot = self.inner.recovery40.lock().unwrap();
        assert!(slot.is_none());
        *slot = Some(registry);
    }
    /// Commit the VLESS request before exposing independent upload and gated
    /// response directions. The caller retains all application prefix bytes.
    ///
    /// # Errors
    /// Unsupported targets, cancellation and the original absolute deadlines
    /// reject this attempt without any silent Sync fallback.
    pub async fn begin(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<UploadReadyVlessXhttpH2AsyncSession, VlessXhttpClientSessionError> {
        self.begin_inner(
            destination,
            deadline,
            cancellation,
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
        .await
    }

    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub async fn begin_with_ack_qualification(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        cancellation: &CancellationToken,
        qualification: Option<crate::H2AckQualificationSession>,
    ) -> Result<UploadReadyVlessXhttpH2AsyncSession, VlessXhttpClientSessionError> {
        self.begin_inner(destination, deadline, cancellation, qualification)
            .await
    }

    pub(super) async fn begin_inner(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        cancellation: &CancellationToken,
        #[cfg(any(test, feature = "test-support"))] qualification: Option<crate::H2AckQualificationSession>,
    ) -> Result<UploadReadyVlessXhttpH2AsyncSession, VlessXhttpClientSessionError> {
        require_runtime(&self.inner.driver.handle)
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        if destination.network() != Network::Tcp
            || !matches!(destination.host(), Host::Ip(IpAddr::V4(_)))
        {
            return Err(VlessXhttpClientSessionError::Internal);
        }
        let destination = to_vless_destination(destination)?;
        let authorities = XhttpRequestCancellation::from_tokens([
            self.inner.cancellation.clone(),
            self.inner.driver.cancellation.clone(),
            cancellation.clone(),
        ]);
        check_begin_context(&authorities, deadline)?;
        let permit = tokio::select! {
            biased;
            () = authorities.cancelled() => return Err(VlessXhttpClientSessionError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => return Err(VlessXhttpClientSessionError::DeadlineExceeded),
            permit = async {
                #[cfg(any(test, feature = "test-support"))]
                {crate::core_h2_admission50::acquire(Some(self.inner.driver.admission50.clone()),crate::core_h2_admission50::Kind::DriverAdmission,Some(deadline),Arc::clone(&self.inner.driver.admission_slots)).await}
                #[cfg(not(any(test, feature = "test-support")))]
                {Arc::clone(&self.inner.driver.admission_slots).acquire_owned().await}
            } =>
                permit.map_err(|_| VlessXhttpClientSessionError::Cancelled)?,
        };
        let mut abandoned = crate::vless_xhttp_client::native_common::CancelOnDrop::new();
        // Best-effort Close keeps endpoint/driver authority and deliberately
        // excludes caller: caller cancellation must not suppress the Close
        // notification, so the server tears the session down gracefully and
        // of the previous caller-retaining authority). The local
        // abandoned-begin signal stays excluded just as reader stop does.
        let close_cancellation = XhttpRequestCancellation::from_tokens([
            self.inner.cancellation.clone(),
            self.inner.driver.cancellation.clone(),
        ]);
        let authorities = authorities.with_authorities([abandoned.token.clone()]);
        let endpoint = Arc::clone(&self.inner);
        let (reply, response) = oneshot::channel();
        {
            // Driver shutdown closes this registry before taking its cleanup
            // snapshot. Endpoint shutdown uses the second short lock. The
            // final check, accounting and job submission cannot straddle it.
            let registry = self
                .inner
                .driver
                .endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let shutdown = self
                .inner
                .shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            check_begin_context(&authorities, deadline)?;
            if !registry.accepting || shutdown.started {
                return Err(VlessXhttpClientSessionError::Cancelled);
            }
            self.inner.admissions.fetch_add(1, Ordering::AcqRel);
            let admission = AdmissionGuard {
                endpoint: Arc::clone(&self.inner),
                _permit: permit,
            };
            self.inner.driver.retire(Box::pin(async move {
                let _admission = admission;
                let result = endpoint
                    .begin_owned(
                        destination,
                        deadline,
                        authorities,
                        close_cancellation,
                        #[cfg(any(test, feature = "test-support"))]
                        qualification,
                    )
                    .await;
                let _ = reply.send(result);
            }));
        }
        let result = response
            .await
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        abandoned.armed = false;
        result
    }

    pub async fn shutdown(&self) -> VlessXhttpH2AsyncEndpointReport {
        self.inner.shutdown().await
    }
    #[must_use]
    pub fn parent_snapshot(&self) -> NativeH2RegistryReport {
        self.inner.physical.snapshot()
    }
    #[must_use]
    pub fn counters(&self) -> VlessXhttpH2AsyncCounters {
        self.inner.counters()
    }
}

pub(super) fn check_begin_context(
    cancellation: &XhttpRequestCancellation,
    deadline: Instant,
) -> Result<(), VlessXhttpClientSessionError> {
    if cancellation.is_cancelled() {
        Err(VlessXhttpClientSessionError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(VlessXhttpClientSessionError::DeadlineExceeded)
    } else {
        Ok(())
    }
}

pub(super) type NativeLogicalAdmission = (
    Option<H2XmuxPacketUpSession<NativeH2ParentPool>>,
    Option<Box<str>>,
    usize,
);
pub(super) type NativePacketAdmission = (
    NativeH2ParentPool,
    H2XmuxRequestLease<NativeH2ParentPool>,
    Option<H2XmuxContinuationOwner<NativeH2ParentPool>>,
);

impl EndpointInner {
    pub(super) async fn begin_owned(
        self: &Arc<Self>,
        destination: VlessDestination,
        deadline: Instant,
        authorities: XhttpRequestCancellation,
        close_cancellation: XhttpRequestCancellation,
        #[cfg(any(test, feature = "test-support"))] qualification: Option<crate::H2AckQualificationSession>,
    ) -> Result<UploadReadyVlessXhttpH2AsyncSession, VlessXhttpClientSessionError> {
        check_begin_context(&authorities, deadline)?;
        let permit = self.acquire_session_permit(&authorities, deadline).await?;
        let tasks = Arc::new(SessionTasks {
            driver: Arc::clone(&self.driver),
            permit: Mutex::new(Some(Arc::new(permit))),
        });
        let mut random = SystemPacketRequestRandom::new();
        let (logical, protocol_id, maximum) = self
            .admit_logical_session(&authorities, &mut random, deadline)
            .await?;
        let local = CancellationToken::new();
        #[cfg(any(test, feature = "test-support"))]
        Self::bind_establishment_protocol(qualification.as_ref(), protocol_id.as_deref())?;
        let cancellation = authorities.with_authorities([local.clone()]);
        let cancellation = match &logical {
            Some(logical) => cancellation.with_authorities([logical.cancellation()]),
            None => cancellation,
        };
        let phase = Arc::new(VlessResponsePhase {
            deadline,
            validated: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-support"))]
            h2_ack_qualification: qualification,
        });
        let receipts = Arc::new(Mutex::new(Vec::new()));
        #[cfg(any(test, feature = "test-support"))]
        if let Some(script) = &self.remote54 {
            crate::core_h2_remote54::bind_receipt_owner(&receipts, script);
        }
        let session = self.assemble_session(
            (logical, protocol_id, maximum),
            cancellation,
            local,
            phase,
            tasks,
            receipts,
        );
        #[cfg(any(test, feature = "test-support"))]
        let recovery40 = self.register_recovery_probe(&session);
        let mut building = EstablishmentGuard {
            session: Arc::clone(&session),
            published: false,
        };
        self.register_building_session(&session);
        check_begin_context(&session.cancellation, deadline)?;
        let mut reader = match (&self.parents, &self.requests) {
            (NativeParents::Packet(_), PreparedRequestSet::PacketUp { download, .. }) => {
                let logical = session
                    .logical
                    .as_ref()
                    .ok_or_else(|| session.error(VlessXhttpClientSessionError::Internal))?;
                let request =
                    materialize_stream_template(download, logical.session_id(), &mut random)?;
                let (request_lease, continuation) = logical
                    .begin_reliable_admission_request_with_cancellation(&session.cancellation)
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Internal))?;
                let pool = request_lease
                    .pool_handle()
                    .with_pool(|pool| pool.clone())
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Internal))?;
                let transport = self.assemble_packet_transport(
                    (pool, request_lease, continuation),
                    &session,
                    close_cancellation,
                    #[cfg(any(test, feature = "test-support"))]
                    recovery40,
                );
                self.open_packet_reader(transport, request, &session, logical)
                    .await?
            }
            (
                NativeParents::Streaming(pool),
                PreparedRequestSet::StreamOne(_) | PreparedRequestSet::StreamUp { .. },
            ) => {
                self.establish_streaming_reader(pool, &session, &mut random, deadline)
                    .await?
            }
            _ => return Err(VlessXhttpClientSessionError::Internal),
        };
        check_begin_context(&session.cancellation, deadline)?;
        let (pending, bytes, encrypted_reader) = self
            .prepare_establishment_vless(destination, &session, &mut reader, deadline)
            .await?;
        Self::install_establishment_reader(&session, reader, pending, encrypted_reader);
        check_begin_context(&session.cancellation, deadline)?;
        Self::write_establishment_prefix(&session, &bytes, deadline).await?;
        check_begin_context(&session.cancellation, deadline)?;
        building.published = true;
        drop(building);
        Self::observe_upload_ready(&session);
        Ok(Self::finish_ready_session(session))
    }

    async fn prepare_establishment_vless(
        &self,
        destination: VlessDestination,
        session: &SessionShared,
        reader: &mut H2ReadTransport,
        deadline: Instant,
    ) -> Result<
        (
            PendingPlainVlessOutbound<io::Empty>,
            Vec<u8>,
            Option<Box<crate::vless_xhttp_client::native_common::NativeEncReader>>,
        ),
        VlessXhttpClientSessionError,
    > {
        let Some(encryption) = self.vless.encryption() else {
            let (pending, bytes) = self.encode_establishment_request(destination)?;
            return Ok((pending, bytes, None));
        };
        let established =
            Self::run_encryption_handshake(encryption, session, reader, deadline).await?;
        let (enc_read, mut enc_write) =
            crate::vless_xhttp_client::native_common::split_native_encrypted(established)
                .map_err(|_| session.error(VlessXhttpClientSessionError::Vless))?;
        let (header, outbound_session) = self
            .vless
            .prepare_request_session(destination)
            .map_err(|_| VlessXhttpClientSessionError::Vless)?;
        let mut sealed = Vec::new();
        let mut remaining = header.as_slice();
        while !remaining.is_empty() {
            let (consumed, chunk) =
                crate::vless_xhttp_client::native_common::seal_native_chunk(
                    &mut enc_write,
                    remaining,
                )
                .map_err(|_| session.error(VlessXhttpClientSessionError::Vless))?;
            if consumed == 0 {
                return Err(session.error(VlessXhttpClientSessionError::Vless));
            }
            sealed.extend_from_slice(&chunk);
            remaining = remaining.get(consumed..).unwrap_or(&[]);
        }
        *session.enc_write.lock().await = Some(Box::new(enc_write));
        let pending = PendingPlainVlessOutbound::from_plain_parts(io::empty(), outbound_session);
        Ok((pending, sealed, Some(Box::new(enc_read))))
    }
    pub(super) async fn acquire_session_permit(
        &self,
        authorities: &XhttpRequestCancellation,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, VlessXhttpClientSessionError> {
        let permit = tokio::select! {
            biased;
            () = authorities.cancelled() => return Err(VlessXhttpClientSessionError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => return Err(VlessXhttpClientSessionError::DeadlineExceeded),
            permit = async {
                #[cfg(any(test, feature = "test-support"))]
                {crate::core_h2_admission50::acquire(Some(self.driver.admission50.clone()),crate::core_h2_admission50::Kind::DriverSession,Some(deadline),Arc::clone(&self.driver.slots)).await}
                #[cfg(not(any(test, feature = "test-support")))]
                {Arc::clone(&self.driver.slots).acquire_owned().await}
            } => permit.map_err(|_| VlessXhttpClientSessionError::Cancelled)?,
        };
        Ok(permit)
    }

    pub(super) async fn admit_logical_session(
        &self,
        authorities: &XhttpRequestCancellation,
        random: &mut SystemPacketRequestRandom,
        deadline: Instant,
    ) -> Result<NativeLogicalAdmission, VlessXhttpClientSessionError> {
        let (logical, protocol_id, maximum) = match (&self.parents, &self.requests) {
            (
                NativeParents::Packet(manager),
                PreparedRequestSet::PacketUp {
                    upload,
                    max_payload_bytes,
                    ..
                },
            ) => {
                let logical = tokio::select! {
                    biased;
                    () = authorities.cancelled() => return Err(VlessXhttpClientSessionError::Cancelled),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(VlessXhttpClientSessionError::DeadlineExceeded),
                    result = manager.admit_async(Arc::clone(upload), random, authorities) =>
                        result.map_err(|_| VlessXhttpClientSessionError::Internal)?,
                };
                let protocol = Some(logical.session_id().into());
                (Some(logical), protocol, *max_payload_bytes)
            }
            (NativeParents::Streaming(_), PreparedRequestSet::StreamUp { upload, .. }) => {
                let id = upload
                    .generate_session_id(random)
                    .map_err(|_| VlessXhttpClientSessionError::Internal)?;
                (None, Some(id.into_boxed_str()), 0)
            }
            (NativeParents::Streaming(_), PreparedRequestSet::StreamOne(_)) => (None, None, 0),
            _ => return Err(VlessXhttpClientSessionError::Internal),
        };
        Ok((logical, protocol_id, maximum))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn bind_establishment_protocol(
        qualification: Option<&crate::H2AckQualificationSession>,
        protocol: Option<&str>,
    ) -> Result<(), VlessXhttpClientSessionError> {
        if let (Some(qualification), Some(protocol)) = (qualification, protocol) {
            qualification
                .bind_protocol_session(protocol)
                .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        }
        Ok(())
    }

    pub(super) fn assemble_session(
        self: &Arc<Self>,
        admission: NativeLogicalAdmission,
        cancellation: XhttpRequestCancellation,
        local: CancellationToken,
        phase: Arc<VlessResponsePhase>,
        tasks: Arc<SessionTasks>,
        receipts: Receipts,
    ) -> Arc<SessionShared> {
        let (logical, protocol_id, maximum) = admission;
        Arc::new(SessionShared {
            #[cfg(any(test, feature = "test-support"))]
            remote54: self.remote54.clone(),
            endpoint: Arc::downgrade(self),
            logical,
            protocol_id,
            mode: self.mode,
            read: Mutex::new(crate::vless_xhttp_client::native_common::NativeReadSlot {
                state: None,
                busy: false,
                error: None,
                error_category: None,
            }),
            read_changed: Notify::new(),
            upload: tokio::sync::Mutex::new(None),
            enc_write: tokio::sync::Mutex::new(None),
            upload_ended: AtomicBool::new(false),
            write: Mutex::new(false),
            write_changed: Notify::new(),
            cancellation,
            local,
            phase,
            identity: self.next_id.fetch_add(1, Ordering::AcqRel),
            maximum,
            metrics: Arc::new(Mutex::new(NativePacketMetrics::default())),
            stream_metrics: Mutex::new(VlessXhttpH2AsyncStreamCounters::default()),
            progress: Mutex::new(VlessPayloadProgress::default()),
            first_payload_submitted: std::sync::OnceLock::new(),
            metrics_retired: AtomicBool::new(false),
            retirement_started: AtomicBool::new(false),
            application: Mutex::new(normal_close155::PacketApplication::default()),
            #[cfg(any(test, feature = "test-support"))]
            normal_close_test: normal_close155::TestCloseControl::default(),
            closed: AtomicBool::new(false),
            establishment_done: AtomicBool::new(false),
            establishment_changed: Notify::new(),
            close_result: Mutex::new(None),
            close_changed: Notify::new(),
            tasks,
            receipts,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn register_recovery_probe(
        &self,
        session: &Arc<SessionShared>,
    ) -> Option<Arc<crate::h2_recovery_probe40::Probe>> {
        match (
            self.recovery40.lock().unwrap().as_ref(),
            session.protocol_id.as_deref(),
        ) {
            (Some(registry), Some(protocol)) => {
                let owner: Arc<dyn crate::h2_recovery_probe40::Owner> = session.clone();
                Some(registry.register(protocol, Arc::downgrade(&owner)))
            }
            _ => None,
        }
    }

    pub(super) fn register_building_session(&self, session: &Arc<SessionShared>) {
        {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.retain(|_, session| session.strong_count() > 0);
            sessions.insert(session.identity, Arc::downgrade(session));
        }
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sessions_started += 1;
    }

    pub(super) fn encode_establishment_request(
        &self,
        destination: VlessDestination,
    ) -> Result<(PendingPlainVlessOutbound<io::Empty>, Vec<u8>), VlessXhttpClientSessionError> {
        let pending = self
            .vless
            .send_request(Cursor::new(Vec::new()), destination)
            .map_err(|_| VlessXhttpClientSessionError::Vless)?;
        let (pending, _, bytes) = pending.try_split_with(|cursor| {
            Ok::<_, VlessXhttpClientSessionError>((io::empty(), io::sink(), cursor.into_inner()))
        })?;
        Ok((pending, bytes))
    }

    pub(super) fn assemble_packet_transport(
        &self,
        admission: NativePacketAdmission,
        session: &SessionShared,
        close_cancellation: XhttpRequestCancellation,
        #[cfg(any(test, feature = "test-support"))] recovery40: Option<Arc<crate::h2_recovery_probe40::Probe>>,
    ) -> Arc<NativeDownlinkTransport> {
        let (pool, request_lease, continuation) = admission;
        Arc::new(NativeDownlinkTransport {
            pool,
            _request: request_lease,
            _continuation: continuation,
            cancellation: session.cancellation.clone(),
            close_cancellation,
            phase: Arc::clone(&session.phase),
            header_timeout: self.policy.h2_header_timeout(),
            receipts: Arc::clone(&session.receipts),
            #[cfg(any(test, feature = "test-support"))]
            recovery40,
        })
    }

    pub(super) async fn open_packet_reader(
        &self,
        transport: Arc<NativeDownlinkTransport>,
        request: Request<()>,
        session: &SessionShared,
        logical: &H2XmuxPacketUpSession<NativeH2ParentPool>,
    ) -> Result<H2ReadTransport, VlessXhttpClientSessionError> {
        let reader = NativeReliableDownlinkReader::open(
            transport,
            request,
            AsyncReliableDownlinkOptions {
                cancellation: session.cancellation.clone(),
                timer: self.driver.timer.clone(),
                tasks: session.tasks.clone(),
                slow_limiter: logical.ack_slow_probe_limiter(),
                worker_budget: logical.ack_worker_budget(),
                observer: Some(Arc::new(AckObserver {
                    counters: Arc::clone(&self.counters),
                    #[cfg(any(test, feature = "test-support"))]
                    qualification: session.phase.h2_ack_qualification.clone(),
                })),
            },
        )
        .await
        .map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?;
        Ok(H2ReadTransport::Packet(Box::new(reader)))
    }

    pub(super) async fn establish_streaming_reader(
        &self,
        pool: &NativeH2ParentPool,
        session: &SessionShared,
        random: &mut SystemPacketRequestRandom,
        deadline: Instant,
    ) -> Result<H2ReadTransport, VlessXhttpClientSessionError> {
        let reader = match &self.requests {
            PreparedRequestSet::StreamOne(template) => {
                let request = materialize_stream_template(template, "", random)?;
                let (upload, response) = pool
                    .open_streaming_upload_request(
                        PacketParent::Existing,
                        request,
                        self.policy.h2_header_timeout(),
                        session.cancellation.clone(),
                        Some(deadline),
                    )
                    .await
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?;
                retain_receipt(&session.receipts, upload.request_receipt());
                retain_receipt(&session.receipts, response.request_receipt());
                *session.upload.lock().await = Some(upload);
                H2ReadTransport::Streaming(Box::new(StreamingReadState::new(response, None)))
            }
            PreparedRequestSet::StreamUp { upload, download } => {
                let id = session
                    .protocol_id
                    .as_deref()
                    .ok_or_else(|| session.error(VlessXhttpClientSessionError::Internal))?;
                let upload_request = materialize_stream_template(upload, id, random)?;
                let download_request = materialize_stream_template(download, id, random)?;
                let (upload, post, get) = pool
                    .open_streaming_pair(
                        PacketParent::Existing,
                        crate::xhttp_h2_parent::asynchronous::H2AsyncStreamingPairRequest {
                            upload_request,
                            download_request,
                            header_timeout: self.policy.h2_header_timeout(),
                            upload_cancellation: session.cancellation.clone(),
                            download_cancellation: session.cancellation.clone(),
                            outer_deadline: Some(deadline),
                        },
                    )
                    .await
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?;
                retain_receipt(&session.receipts, upload.request_receipt());
                retain_receipt(&session.receipts, post.request_receipt());
                retain_receipt(&session.receipts, get.request_receipt());
                *session.upload.lock().await = Some(upload);
                H2ReadTransport::Streaming(Box::new(StreamingReadState::new(get, Some(post))))
            }
            PreparedRequestSet::PacketUp { .. } => {
                return Err(VlessXhttpClientSessionError::Internal);
            }
        };
        Ok(reader)
    }

    pub(super) async fn run_encryption_handshake(
        encryption: &crate::vless_encryption_handshake::ClientEncryptionRuntime,
        session: &SessionShared,
        reader: &mut H2ReadTransport,
        deadline: Instant,
    ) -> Result<weneed_vless_encryption::EstablishedCrypto, VlessXhttpClientSessionError> {
        let start = encryption
            .start()
            .map_err(|_| session.error(VlessXhttpClientSessionError::Vless))?;
        let (flight, pending) = match start {
            weneed_vless_encryption::ClientHandshakeStart::ZeroRtt {
                flight,
                established,
            } => {
                Self::write_encryption_flight(session, &flight, deadline).await?;
                return Ok(established);
            }
            weneed_vless_encryption::ClientHandshakeStart::OneRtt { flight, pending } => {
                (flight, pending)
            }
        };
        Self::write_encryption_flight(session, &flight, deadline).await?;
        let mut response = [0_u8; weneed_vless_encryption::CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
        let mut offset = 0_usize;
        while offset < response.len() {
            check_begin_context(&session.cancellation, deadline)?;
            let Some(slot) = response.get_mut(offset..) else {
                return Err(VlessXhttpClientSessionError::Internal);
            };
            let count = tokio::select! {
                biased;
                () = session.cancellation.cancelled() => {
                    return Err(VlessXhttpClientSessionError::Cancelled);
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err(VlessXhttpClientSessionError::DeadlineExceeded);
                }
                result = reader.read(slot) => {
                    result.map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?
                }
            };
            if count == 0 {
                return Err(session.error(VlessXhttpClientSessionError::Vless));
            }
            offset = offset.saturating_add(count);
        }
        encryption
            .finish_one_rtt(pending, &response)
            .map_err(|_| session.error(VlessXhttpClientSessionError::Vless))
    }

    async fn write_encryption_flight(
        session: &SessionShared,
        flight: &weneed_vless_encryption::HandshakeFlight,
        deadline: Instant,
    ) -> Result<(), VlessXhttpClientSessionError> {
        let mut offset = 0_usize;
        for (index, length) in flight.fragment_lengths().iter().copied().enumerate() {
            let end = offset
                .checked_add(length)
                .ok_or(VlessXhttpClientSessionError::Internal)?;
            let fragment = flight
                .bytes()
                .get(offset..end)
                .ok_or(VlessXhttpClientSessionError::Internal)?;
            if !fragment.is_empty() {
                Self::write_establishment_prefix(session, fragment, deadline).await?;
            }
            offset = end;
            if let Some(gap) = flight.gaps_millis().get(index).copied()
                && gap > 0
            {
                tokio::select! {
                    biased;
                    () = session.cancellation.cancelled() => {
                        return Err(VlessXhttpClientSessionError::Cancelled);
                    }
                    () = tokio::time::sleep_until(deadline.into()) => {
                        return Err(VlessXhttpClientSessionError::DeadlineExceeded);
                    }
                    () = tokio::time::sleep(Duration::from_millis(gap)) => {}
                }
            }
        }
        if offset != flight.bytes().len() {
            return Err(VlessXhttpClientSessionError::Internal);
        }
        Ok(())
    }

    pub(super) fn install_establishment_reader(
        session: &SessionShared,
        reader: H2ReadTransport,
        pending: PendingPlainVlessOutbound<io::Empty>,
        encrypted: Option<Box<crate::vless_xhttp_client::native_common::NativeEncReader>>,
    ) {
        session
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state = Some(NativeReadState {
            reader,
            pending: Some(pending),
            prefix: Vec::new(),
            failure: None,
            encrypted,
        });
    }

    pub(super) async fn write_establishment_prefix(
        session: &SessionShared,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), VlessXhttpClientSessionError> {
        if let Some(logical) = &session.logical {
            for chunk in bytes.chunks(session.maximum) {
                let operation = logical
                    .reserve(chunk.to_vec())
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Internal))?;
                crate::xhttp_native_packet::drive_operation_observed(
                    operation,
                    session.cancellation.clone(),
                    Some(deadline),
                    Arc::clone(&session.metrics),
                    None,
                    PacketObserver,
                )
                .await
                .map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?;
            }
        } else {
            let mut upload = session.upload.lock().await;
            let upload = upload
                .as_mut()
                .ok_or(VlessXhttpClientSessionError::Internal)?;
            let mut remaining = bytes;
            while !remaining.is_empty() {
                let count = upload
                    .write_with_deadline(remaining, Some(deadline))
                    .await
                    .map_err(|_| session.error(VlessXhttpClientSessionError::Transport))?;
                if count == 0 {
                    return Err(VlessXhttpClientSessionError::Transport);
                }
                remaining = remaining.get(count..).unwrap_or(&[]);
            }
        }
        Ok(())
    }

    pub(super) fn observe_upload_ready(session: &SessionShared) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(qualification) = &session.phase.h2_ack_qualification {
            qualification.event(crate::H2AckQualificationEvent::new(
                crate::H2AckQualificationEventKind::UploadReady,
                Instant::now(),
            ));
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = session;
    }

    pub(super) fn finish_ready_session(session: Arc<SessionShared>) -> UploadReadyVlessXhttpH2AsyncSession {
        let reader = VlessXhttpH2AsyncReadHalf {
            session: Arc::clone(&session),
        };
        if session.mode == VlessXhttpClientMode::PacketUp {
            let protocol_id = session.protocol_id.as_deref().unwrap_or_default().to_owned();
            UploadReadyVlessXhttpH2AsyncSession::Packet {
                reader,
                writer: VlessXhttpH2AsyncPacketWriteHalf {
                    session,
                    protocol_id,
                },
            }
        } else {
            UploadReadyVlessXhttpH2AsyncSession::Streaming {
                reader,
                writer: VlessXhttpH2AsyncStreamingWriteHalf { session },
            }
        }
    }

    pub(super) fn counters(&self) -> VlessXhttpH2AsyncCounters {
        let mut counters = *self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let retired = self
            .retired_packets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut packets = *retired;
        for session in sessions {
            if !session.metrics_retired.load(Ordering::Acquire) {
                add_packet_metrics(
                    &mut packets,
                    *session
                        .metrics
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
            }
        }
        counters.packet_attempts = packets.attempts;
        counters.packet_retries = packets.retries;
        counters.packet_exact_acked = packets.exact_acked;
        counters.packet_unconfirmed = packets.unconfirmed_deliveries;
        counters.packet_failures = packets.failed_operations;
        counters.packet_active = packets.active_operations;
        counters
    }
    pub(super) fn start_shutdown(self: &Arc<Self>) {
        let started = Instant::now();
        let mut terminal = self
            .shutdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if terminal.started {
            return;
        }
        terminal.started = true;
        self.cancellation.cancel();
        self.physical.close_admission();
        let endpoint = Arc::clone(self);
        let completion = EndpointShutdownCompletion {
            endpoint: Arc::clone(self),
            started,
            completed: false,
        };
        self.driver.retire(Box::pin(async move {
            let mut completion = completion;
            let report = endpoint.shutdown_owned(started).await;
            endpoint.store_shutdown_report(report);
            completion.completed = true;
            endpoint.shutdown_changed.notify_waiters();
        }));
    }

    pub(super) fn store_shutdown_report(&self, report: VlessXhttpH2AsyncEndpointReport) {
        let mut terminal = self
            .shutdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if terminal.report.is_none() {
            terminal.report = Some(report);
        }
    }

    pub(super) async fn shutdown(self: &Arc<Self>) -> VlessXhttpH2AsyncEndpointReport {
        self.start_shutdown();
        loop {
            let changed = self.shutdown_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(report) = self
                .shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .report
                .clone()
            {
                return report;
            }
            changed.await;
        }
    }

    pub(super) async fn shutdown_owned(&self, started: Instant) -> VlessXhttpH2AsyncEndpointReport {
        #[cfg(any(test, feature = "test-support"))]
        self.lifecycle_hooks.before_shutdown().await;
        self.cancellation.cancel();
        self.physical.close_admission();
        loop {
            let changed = self.admissions_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.admissions.load(Ordering::Acquire) == 0 {
                break;
            }
            changed.await;
        }
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let aborted = sessions
            .iter()
            .filter(|s| !s.closed.load(Ordering::Acquire))
            .count();
        for session in &sessions {
            session.retire();
        }
        let mut close_errors = 0;
        for session in &sessions {
            close_errors += usize::from(session.close().await.is_err());
        }
        let parent = self.physical.shutdown().await;
        let packet_ack_capability = match &self.parents {
            NativeParents::Packet(manager) => Some(manager.peer_capability().into()),
            NativeParents::Streaming(_) => None,
        };
        VlessXhttpH2AsyncEndpointReport {
            mode: self.mode,
            sessions_observed: sessions.len(),
            sessions_remaining: sessions
                .iter()
                .filter(|s| !s.closed.load(Ordering::Acquire))
                .count(),
            sessions_aborted: aborted,
            admissions_remaining: self.admissions.load(Ordering::Acquire),
            close_errors,
            parent,
            xmux_numeric: match &self.parents {
                NativeParents::Packet(m) => Some(m.numeric_report()),
                NativeParents::Streaming(_) => None,
            },
            packet_ack_capability,
            duration: started.elapsed(),
            shutdown_bound_exceeded: started.elapsed() > self.policy.shutdown_timeout(),
        }
    }
}

impl Drop for EndpointInner {
    fn drop(&mut self) {
        #[cfg(any(test, feature = "test-support"))]
        self.lifecycle_hooks.before_drop();
        self.cancellation.cancel();
        self.physical.close_admission();
        for session in self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
        {
            session.retire();
        }
        if !self.physical.snapshot().is_quiescent() {
            let physical = self.physical.clone();
            self.driver.retire(Box::pin(async move {
                let _ = physical.shutdown().await;
            }));
        }
        // This release publishes all task registrations above. Driver drain
        // must not overtake a destructor whose Weak already stopped upgrading.
        self.drop_submitted.finish();
    }
}

#[cfg(any(test, feature = "test-support"))]
impl crate::h2_recovery_probe40::Owner for SessionShared {
    fn proof(&self) -> crate::h2_recovery_probe40::OwnerProof {
        let progress = *self.progress.lock().unwrap();
        let metrics = *self.metrics.lock().unwrap();
        crate::h2_recovery_probe40::OwnerProof {
            identity: self.identity,
            #[cfg(windows)]
            parent: self
                .endpoint
                .upgrade()
                .map(|endpoint| endpoint.physical.snapshot()),
            submitted: progress.submitted(),
            acknowledged: progress.acknowledged(),
            uncertain: progress.uncertain(),
            exact_acked: metrics.exact_acked,
            unconfirmed: metrics.unconfirmed_deliveries,
            live: !self.cancellation.is_cancelled()
                && !self.local.is_cancelled()
                && !self.closed.load(Ordering::Acquire),
        }
    }
}
