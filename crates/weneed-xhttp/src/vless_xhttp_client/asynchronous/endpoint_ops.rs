// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncReliableDownlinkOptions, AsyncReliableDownlinkReader, AtomicBool, AtomicU64,
    BeginDiagnostic, CancellationToken, Cursor, EndpointInner,
    EstablishedVlessXhttpH1AsyncSession, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationSession, H1EstablishmentStage, H1PacketPoolLifecycle, H2XmuxError,
    H2XmuxManagerStatus, Handle, Instant, Mutex, NativePacketMetrics, Notify, Ordering,
    RoutingDestination, SessionShared, SessionTasks, SystemPacketRequestRandom,
    UploadReadyVlessXhttpH1AsyncSession, Version, VlessAddress, VlessPayloadProgress,
    VlessResponsePhase, VlessXhttpClientSessionError, VlessXhttpH1AsyncAckEvent,
    VlessXhttpH1AsyncClientEndpoint, VlessXhttpH1AsyncCounters, VlessXhttpH1AsyncEndpointReport,
    VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf, Weak, XhttpRequestCancellation,
    build_streaming_http_request_observed, drive_operation, encode_native_vless_request, io,
    materialize_stream_request, oneshot, to_vless_destination,
};
#[cfg(feature = "experimental-h1-async-socks")]
use super::NativeH1ResourceObserver;
use super::endpoint_types::{
    AdmissionGuard, CancelOnDrop, EndpointCloseCompletion, NativeDownlinkTransport,
    NativeReadSlot, NativeReadState, SessionObserver, establishment_error,
};
use super::session::add_packet_metrics;

pub(super) struct OwnedBeginParams<'a> {
    pub(super) destination: &'a RoutingDestination,
    pub(super) deadline: Instant,
    pub(super) request: &'a CancellationToken,
    pub(super) admission_cancel: CancellationToken,
    pub(super) qualification: Option<H1AckQualificationSession>,
    pub(super) _admission: AdmissionGuard,
    pub(super) diagnostic: Option<Box<BeginDiagnostic>>,
}

impl VlessXhttpH1AsyncClientEndpoint {
    #[cfg(feature = "experimental-h1-async-socks")]
    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub async fn begin_for_core(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request: &CancellationToken,
        qualification: Option<H1AckQualificationSession>,
        core_session: Option<usize>,
    ) -> Result<UploadReadyVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.begin_with_qualification(destination, deadline, request, qualification, core_session)
            .await
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn observe_qualification_failure(
        &self,
        core_session: Option<usize>,
        deadline: Instant,
        request: &CancellationToken,
        error: VlessXhttpClientSessionError,
    ) {
        let diagnostic = BeginDiagnostic::new(&self.inner, core_session, deadline, request);
        let _ = establishment_error(
            diagnostic.as_deref(),
            &self.inner,
            H1EstablishmentStage::QualificationSession,
            &error,
            error,
        );
    }
    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn resource_observer(&self) -> NativeH1ResourceObserver {
        let registry = self
            .inner
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        NativeH1ResourceObserver {
            registry: Arc::downgrade(&self.inner.pools),
            terminal: Arc::clone(&registry.resource_terminal),
        }
    }

    /// Opens the downlink first, commits the original VLESS request exactly
    /// once, then exposes independent upload and response-gated read halves.
    ///
    /// # Errors
    /// Rejects domain/UDP targets and reports stable setup failure categories.
    pub async fn begin(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request: &CancellationToken,
    ) -> Result<UploadReadyVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.begin_with_qualification(destination, deadline, request, None, None)
            .await
    }

    /// Same product establishment with a bounded explicit ACK observer.
    /// # Errors
    /// Returns the same establishment failures as `begin`.
    pub async fn experimental_begin_with_ack_qualification(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request: &CancellationToken,
        qualification: H1AckQualificationSession,
    ) -> Result<UploadReadyVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.begin_with_qualification(destination, deadline, request, Some(qualification), None)
            .await
    }

    /// # Errors
    /// Returns the same setup/response errors as `establish`.
    pub async fn experimental_establish_with_ack_qualification(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request: &CancellationToken,
        qualification: H1AckQualificationSession,
    ) -> Result<EstablishedVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.experimental_begin_with_ack_qualification(
            destination,
            deadline,
            request,
            qualification,
        )
        .await?
        .wait_response()
        .await
    }

    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub async fn begin_with_qualification(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request: &CancellationToken,
        qualification: Option<H1AckQualificationSession>,
        core_session: Option<usize>,
    ) -> Result<UploadReadyVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        let diagnostic = BeginDiagnostic::new(&self.inner, core_session, deadline, request);
        require_runtime(&self.inner.driver.handle).map_err(|error| {
            establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::RequireRuntime,
                &error,
                VlessXhttpClientSessionError::Internal,
            )
        })?;
        if request.is_cancelled()
            || self.inner.cancellation.is_cancelled()
            || self.inner.driver.cancellation.is_cancelled()
        {
            return Err(establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::InitialLifetime,
                &"caller/endpoint/driver cancelled",
                VlessXhttpClientSessionError::Cancelled,
            ));
        }
        if Instant::now() >= deadline {
            return Err(establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::InitialLifetime,
                &"deadline expired",
                VlessXhttpClientSessionError::DeadlineExceeded,
            ));
        }
        // Only accepted admissions become driver tasks. The finite admission
        // queue cannot grow with arbitrarily many externally retained futures.
        let admission = {
            let admission_gate = self
                .inner
                .shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if admission_gate.started {
                return Err(establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::AdmissionGate,
                    &"shutdown gate started",
                    VlessXhttpClientSessionError::Cancelled,
                ));
            }
            let permit = Arc::clone(&self.inner.driver.admission_slots)
                .try_acquire_owned()
                .map_err(|error| {
                    let returned = if self.inner.driver.cancellation.is_cancelled() {
                        VlessXhttpClientSessionError::Cancelled
                    } else {
                        VlessXhttpClientSessionError::Transport
                    };
                    establishment_error(
                        diagnostic.as_deref(),
                        &self.inner,
                        H1EstablishmentStage::AdmissionPermit,
                        &error,
                        returned,
                    )
                })?;
            AdmissionGuard::new(&self.inner, permit)
        };
        let mut cancellation = CancelOnDrop::new();
        let owned_cancel = cancellation.token.clone();
        let owned = self.clone();
        let destination = destination.clone();
        let request = request.clone();
        let (sender, receiver) = oneshot::channel();
        let owned_diagnostic = diagnostic.clone();
        self.inner.driver.retire(Box::pin(async move {
            let result = Box::pin(owned.begin_owned(OwnedBeginParams {
                destination: &destination,
                deadline,
                request: &request,
                admission_cancel: owned_cancel,
                qualification,
                _admission: admission,
                diagnostic: owned_diagnostic,
            }))
            .await;
            // A dropped receiver drops the completed session here, triggering
            // its driver-owned retirement rather than detaching its sockets.
            let _ = sender.send(result);
        }));
        let result = receiver.await.map_err(|error| {
            establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::OwnedResultReceive,
                &error,
                VlessXhttpClientSessionError::Cancelled,
            )
        })?;
        cancellation.armed = false;
        result
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Linear guarded establishment transaction already held in a boxed owned job"
    )]
    pub(super) async fn begin_owned(
        &self,
        params: OwnedBeginParams<'_>,
    ) -> Result<UploadReadyVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        let OwnedBeginParams {
            destination,
            deadline,
            request,
            admission_cancel,
            qualification,
            _admission,
            mut diagnostic,
        } = params;
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.owned = Some(admission_cancel.clone());
        }
        if self.inner.cancellation.is_cancelled()
            || self.inner.driver.cancellation.is_cancelled()
            || request.is_cancelled()
        {
            return Err(establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::OwnedLifetime,
                &"caller/endpoint/driver cancelled",
                VlessXhttpClientSessionError::Cancelled,
            ));
        }
        let destination = to_vless_destination(destination).map_err(|error| {
            establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::Destination,
                &error,
                error,
            )
        })?;
        if !matches!(
            &destination.address,
            VlessAddress::Ipv4(_) | VlessAddress::Ipv6(_)
        ) {
            return Err(establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::Destination,
                &"destination is not literal IP",
                VlessXhttpClientSessionError::Internal,
            ));
        }
        let local = CancellationToken::new();
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.local = Some(local.clone());
        }
        let cancellation = XhttpRequestCancellation::from_tokens([
            self.inner.driver.cancellation.clone(),
            self.inner.cancellation.clone(),
            request.clone(),
            local.clone(),
            admission_cancel,
        ]);
        let permit = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::DriverSessionPermit, &"cancel select branch", VlessXhttpClientSessionError::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::DriverSessionPermit, &"deadline select branch", VlessXhttpClientSessionError::DeadlineExceeded)),
            permit = Arc::clone(&self.inner.driver.slots).acquire_owned() => permit.map_err(|error| establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::DriverSessionPermit, &error, VlessXhttpClientSessionError::Cancelled))?,
        };
        let tasks = Arc::new(SessionTasks {
            driver: Arc::clone(&self.inner.driver),
            permit: Mutex::new(Some(Arc::new(permit))),
        });
        let mut random = SystemPacketRequestRandom::new();
        let logical = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::XmuxAdmit, &"cancel select branch", VlessXhttpClientSessionError::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::XmuxAdmit, &"deadline select branch", VlessXhttpClientSessionError::DeadlineExceeded)),
            result = self.inner.manager.admit_async(Arc::clone(&self.inner.upload), &mut random, &cancellation) => result.map_err(|error| establishment_error(diagnostic.as_deref(), &self.inner, H1EstablishmentStage::XmuxAdmit, &error, VlessXhttpClientSessionError::Internal))?,
        };
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.logical = Some(logical.cancellation());
            diagnostic.context.bind_protocol(logical.session_id());
        }
        let cancellation = cancellation.with_authorities([logical.cancellation()]); // Same three shared constructors as materialize_h1_stream_template;
        // observe each original error before that helper's Internal mapping.
        let frozen = self
            .inner
            .download
            .freeze(logical.session_id(), &mut random)
            .map_err(|error| {
                establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::DownloadTemplateFreeze,
                    &error,
                    VlessXhttpClientSessionError::Internal,
                )
            })?;
        let parts = materialize_stream_request(&frozen).map_err(|error| {
            establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::DownloadTemplateMaterialize,
                &error,
                VlessXhttpClientSessionError::Internal,
            )
        })?;
        let download =
            build_streaming_http_request_observed(&parts, Version::HTTP_11, |stage, error| {
                let _ = establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::DownloadRequestBuild,
                    &(stage, error),
                    VlessXhttpClientSessionError::Internal,
                );
            })
            .map_err(|()| VlessXhttpClientSessionError::Internal)?;
        if let Some(qualification) = &qualification {
            qualification.bind_protocol_session(logical.session_id());
        }
        let phase = Arc::new(VlessResponsePhase {
            deadline,
            validated: AtomicBool::new(false),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            h2_ack_qualification: None,
        });
        let identity = self.inner.next_id.fetch_add(1, Ordering::AcqRel);
        if let Some(diagnostic) = &mut diagnostic {
            diagnostic.context.native_session = Some(identity);
        }
        let (admission, continuation) = logical
            .begin_reliable_admission_request_with_cancellation(&cancellation)
            .map_err(|error| {
                establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::ReliableAdmissionRequest,
                    &error,
                    VlessXhttpClientSessionError::Internal,
                )
            })?;
        let pool = admission
            .pool_handle()
            .with_pool(|pool| pool.clone())
            .map_err(|error| {
                establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::AdmissionPool,
                    &error,
                    VlessXhttpClientSessionError::Internal,
                )
            })?;
        let request_diagnostic = diagnostic
            .as_ref()
            .map(|diagnostic| Arc::new(diagnostic.context));
        let transport = Arc::new(NativeDownlinkTransport {
            diagnostic: request_diagnostic.clone(),
            pool,
            _request: admission,
            _continuation: continuation,
            cancellation: cancellation.clone(),
            close_cancellation: XhttpRequestCancellation::from_tokens([
                self.inner.driver.cancellation.clone(),
                self.inner.cancellation.clone(),
                request.clone(),
            ]),
            phase: Arc::clone(&phase),
            session: identity,
            operation: AtomicU64::new(1),
        });
        let reader = AsyncReliableDownlinkReader::open(
            transport,
            download,
            AsyncReliableDownlinkOptions {
                cancellation: cancellation.clone(),
                timer: self.inner.driver.timer.clone(),
                tasks: tasks.clone(),
                slow_limiter: logical.ack_slow_probe_limiter(),
                worker_budget: logical.ack_worker_budget(),
                observer: Some(Arc::new(SessionObserver {
                    session: identity,
                    observation: Arc::clone(&self.inner.observation),
                    qualification: qualification.clone(),
                })),
            },
        )
        .await
        .map_err(|error| {
            let returned = if cancellation.is_cancelled() {
                VlessXhttpClientSessionError::Cancelled
            } else if Instant::now() >= deadline {
                VlessXhttpClientSessionError::DeadlineExceeded
            } else {
                VlessXhttpClientSessionError::Transport
            };
            establishment_error(
                diagnostic.as_deref(),
                &self.inner,
                H1EstablishmentStage::DownlinkOpen,
                &error,
                returned,
            )
        })?;
        let pending = encode_native_vless_request(
            &self.inner,
            diagnostic.as_deref(),
            Cursor::new(Vec::new()),
            destination,
        )?;
        let (pending, _, bytes) = pending.try_split_with(|cursor| {
            Ok::<_, VlessXhttpClientSessionError>((io::empty(), io::sink(), cursor.into_inner()))
        })?;
        let session = Arc::new(SessionShared {
            diagnostic: request_diagnostic,
            logical,
            read: Mutex::new(NativeReadSlot {
                state: Some(NativeReadState {
                    reader,
                    pending: Some(pending),
                    prefix: Vec::new(),
                    failure: None,
                    encrypted: None,
                }),
                busy: false,
                error: None,
                error_category: None,
            }),
            read_changed: Notify::new(),
            write: Mutex::new(false),
            write_changed: Notify::new(),
            close_result: Mutex::new(None),
            close_changed: Notify::new(),
            qualification,
            cancellation,
            local,
            phase,
            identity,
            maximum: self.inner.maximum,
            metrics: Arc::new(Mutex::new(NativePacketMetrics::default())),
            endpoint_metrics: Arc::clone(&self.inner.metrics),
            metrics_retired: AtomicBool::new(false),
            retirement_started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            progress: Mutex::new(VlessPayloadProgress::default()),
            #[cfg(feature = "experimental-h1-async-socks")]
            first_payload_submitted: std::sync::OnceLock::new(),
            tasks,
        });
        {
            let mut sessions = self
                .inner
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.inner.cancellation.is_cancelled() {
                return Err(establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::PublishSession,
                    &"endpoint cancelled before publish",
                    VlessXhttpClientSessionError::Cancelled,
                ));
            }
            sessions.retain(|_, session| session.strong_count() > 0);
            sessions.insert(identity, Arc::downgrade(&session));
        }
        for chunk in bytes.chunks(session.maximum) {
            let operation = session.logical.reserve(chunk.to_vec()).map_err(|error| {
                session.error(establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::HeaderPacketReserve,
                    &error,
                    VlessXhttpClientSessionError::Internal,
                ))
            })?;
            Box::pin(drive_operation(
                operation,
                session.cancellation.clone(),
                Some(deadline),
                identity,
                Arc::clone(&session.metrics),
                session.diagnostic.clone(),
            ))
            .await
            .map_err(|error| {
                session.error(establishment_error(
                    diagnostic.as_deref(),
                    &self.inner,
                    H1EstablishmentStage::HeaderPacketDrive,
                    &error,
                    VlessXhttpClientSessionError::Transport,
                ))
            })?;
        }
        Ok(UploadReadyVlessXhttpH1AsyncSession {
            reader: VlessXhttpH1AsyncReadHalf {
                session: Arc::clone(&session),
            },
            writer: VlessXhttpH1AsyncWriteHalf { session },
        })
    }

    /// # Errors
    /// Returns setup or VLESS response validation failure.
    pub async fn establish(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<EstablishedVlessXhttpH1AsyncSession, VlessXhttpClientSessionError> {
        self.begin(destination, deadline, cancellation)
            .await?
            .wait_response()
            .await
    }

    pub async fn shutdown(&self) -> VlessXhttpH1AsyncEndpointReport {
        self.inner.shutdown().await
    }

    /// # Errors
    /// Returns an XMUX accounting/poison error instead of substituting zeros.
    pub fn xmux_status(&self) -> Result<H2XmuxManagerStatus, H2XmuxError> {
        self.inner.manager.status()
    }

    /// Enables a bounded diagnostic buffer. Zero (the default) records counters
    /// only. Enable the same observation level for both timing-control modes.
    pub fn set_ack_trace_capacity(&self, capacity: usize) {
        let mut data = self
            .inner
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        data.capacity = capacity;
        data.events.truncate(capacity);
    }

    #[must_use]
    pub fn take_ack_events(&self) -> Vec<VlessXhttpH1AsyncAckEvent> {
        std::mem::take(
            &mut self
                .inner
                .observation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .events,
        )
    }

    #[must_use]
    pub fn counters(&self) -> VlessXhttpH1AsyncCounters {
        let observations = self
            .inner
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .counters;
        let (mut counters, pools) = {
            let registry = self
                .inner
                .pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (registry.retired, registry.active())
        };
        counters.ack_checks = observations.ack_checks;
        counters.ack_timer_checks = observations.ack_timer_checks;
        counters.ack_progress_checks = observations.ack_progress_checks;
        counters.ack_decisions = observations.ack_decisions;
        counters.ack_completions = observations.ack_completions;
        counters.ack_http_failures = observations.ack_http_failures;
        counters.ack_stopped = observations.ack_stopped;
        counters.trace_dropped = observations.trace_dropped;
        let sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let endpoint_metrics = self
            .inner
            .metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut packets = *endpoint_metrics;
        for session in &sessions {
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
        drop(endpoint_metrics);
        counters.packet_attempts = packets.attempts;
        counters.packet_retries = packets.retries;
        counters.packet_exact_acked = packets.exact_acked;
        counters.packet_unconfirmed = packets.unconfirmed_deliveries;
        counters.packet_failures = packets.failed_operations;
        counters.packet_active = packets.active_operations;
        for pool in pools {
            counters.add_pool(pool.snapshot(), pool.role_counts());
        }
        counters
    }
}

impl EndpointInner {
    pub(super) async fn shutdown(self: &Arc<Self>) -> VlessXhttpH1AsyncEndpointReport {
        let start = {
            let mut state = self
                .shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(report) = state.report {
                return report;
            }
            if state.started {
                false
            } else {
                state.started = true;
                true
            }
        };
        if start {
            let endpoint = Arc::clone(self);
            let completion = EndpointCloseCompletion {
                endpoint: Arc::clone(&endpoint),
                completed: false,
            };
            self.driver.retire(Box::pin(async move {
                let mut completion = completion;
                let report = endpoint.shutdown_owned().await;
                endpoint
                    .shutdown
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .report = Some(report);
                completion.completed = true;
                endpoint.shutdown_changed.notify_waiters();
            }));
        }
        loop {
            let changed = self.shutdown_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(report) = self
                .shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .report
            {
                return report;
            }
            changed.await;
        }
    }

    pub(super) async fn shutdown_owned(&self) -> VlessXhttpH1AsyncEndpointReport {
        let started = Instant::now();
        let observed = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .filter_map(|session| session.qualification.clone())
            .collect::<Vec<_>>();
        let invoked = Instant::now();
        self.cancellation.cancel();
        let returned = Instant::now();
        for qualification in observed {
            let mut event = H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationInvoked,
                invoked,
            );
            "endpoint".clone_into(&mut event.detail);
            qualification.event(event);
            let mut event = H1AckQualificationEvent::new(
                H1AckQualificationEventKind::CancellationReturned,
                returned,
            );
            "endpoint".clone_into(&mut event.detail);
            qualification.event(event);
        }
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
        let mut report = VlessXhttpH1AsyncEndpointReport {
            sessions_observed: sessions.len(),
            ..VlessXhttpH1AsyncEndpointReport::default()
        };
        for session in &sessions {
            report.sessions_aborted += usize::from(!session.local.is_cancelled());
            session.cancel_local();
        }
        for session in sessions {
            if session.close().await.is_err() {
                report.close_errors += 1;
            }
            let read = session
                .read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            report.sessions_remaining += usize::from(read.state.is_some() || read.busy);
        }
        let pools = {
            let registry = self
                .pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            report.parent_pools_observed = registry.created;
            report.parent_pools_closed = registry.retired_closed;
            registry.active()
        };
        report.pools = pools.len();
        for pool in pools {
            pool.cancel();
            let result = pool.shutdown().await;
            report.parent_pools_closed +=
                usize::from(result.snapshot().lifecycle() == H1PacketPoolLifecycle::Closed);
            report.pool_shutdown_overruns += usize::from(result.report_threshold_exceeded());
            report.connections_remaining += result.snapshot().live_connections();
            report.requests_remaining += result.snapshot().live_requests();
        }
        report.duration = started.elapsed();
        report.packet_ack_capability = self.manager.peer_capability().into();
        report
    }
}

impl Drop for EndpointInner {
    fn drop(&mut self) {
        if self
            .shutdown
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report
            .is_some()
        {
            return;
        }
        self.cancellation.cancel();
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        let pools = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active();
        for session in sessions {
            session.retire();
        }
        for pool in pools {
            pool.cancel();
        }
    }
}

pub(super) fn cancelled_io() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "native H1 session cancelled")
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn require_runtime(expected: &Handle) -> io::Result<()> {
    if Handle::try_current().is_ok_and(|current| current.id() == expected.id()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native H1 operation must run on its owning shared driver",
        ))
    }
}

