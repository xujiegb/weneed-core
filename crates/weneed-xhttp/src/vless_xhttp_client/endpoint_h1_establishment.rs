// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, CancellationToken, EstablishedVlessXhttpClientSession,
    H1PacketPoolLifecycle, H1ReliableDownlinkReader, H2StreamingOpenError, H2XmuxError,
    H2XmuxManagerStatus, HeaderName, HeaderValue, Host, Instant, IpAddr, Method, Network,
    PacketRequestParts, PacketVlessSession, PacketVlessTransport, PendingPlainVlessOutbound,
    Request, RoutingDestination, SystemPacketRequestRandom, UploadReadyVlessXhttpClientSession,
    Uri, Version, VlessAddress, VlessBodyMode, VlessDestination, VlessOutboundRuntime,
    VlessPayloadProgress, VlessTransport, VlessXhttpClientReadHalf,
    VlessXhttpClientSessionAbort, VlessXhttpClientSessionError, VlessXhttpClientWriteHalf,
    VlessXhttpH1ClientEndpoint, VlessXhttpH1ClientEndpointPolicy,
    VlessXhttpH1ClientEndpointReport, VlessXhttpSessionControl, VlessXhttpSessionLease,
    VlessXhttpTransport, XhttpStreamRequestTemplate, io, materialize_stream_request,
};
#[cfg(feature = "experimental-h1-async-client")]
use super::fmt;
#[cfg(feature = "experimental-h1-async-socks")]
use super::SyncH1ResourceObserver;
use super::endpoint_core::H1EndpointLifecycle;
use super::halves_and_transport::{
    PacketVlessTransportParts, PayloadWireEvidence, VlessResponsePhase, VlessResponseReadGate,
    VlessXhttpClientReadHalfKind, VlessXhttpClientWriteHalfKind, VlessXhttpTransportParts,
};
use super::session_control::{
    H1PacketVlessSession, PacketVlessReaderOwner, PacketVlessXhttpClientReadHalf,
    PacketVlessXhttpClientWriteHalf, PlainVlessXhttpClientReadHalf,
    PlainVlessXhttpClientWriteHalf, SyncPacketPacer, VlessXhttpSessionControlKind,
    VlessXhttpTransportReadHalf, VlessXhttpTransportWriteHalf,
};

impl VlessXhttpH1ClientEndpoint {
    /// Numeric/value-only observation context; cannot keep this endpoint alive.
    #[cfg(feature = "experimental-h1-async-client")]
    pub fn sync_relay_context(
        &self,
        session: Option<&str>,
    ) -> Option<Arc<crate::h1_client_diagnostics::SyncH1RelayContext>> {
        self.diagnostics
            .as_ref()
            .map(|sink| crate::h1_client_diagnostics::SyncH1RelayContext::new(sink, session))
    }
    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn resource_observer(&self) -> SyncH1ResourceObserver {
        SyncH1ResourceObserver {
            registry: Arc::downgrade(&self.parent_pools),
            terminal: Arc::clone(&self.parent_pools.resource_terminal),
        }
    }

    #[must_use]
    pub const fn policy(&self) -> VlessXhttpH1ClientEndpointPolicy {
        self.policy
    }

    /// Returns a lazily-pruned XMUX ownership snapshot for lifecycle and
    /// capacity observability.
    ///
    /// # Errors
    ///
    /// Returns a typed XMUX state error if manager accounting was poisoned.
    pub fn xmux_status(&self) -> Result<H2XmuxManagerStatus, H2XmuxError> {
        self.manager.status()
    }

    pub(super) fn register_session(
        &self,
        control: Arc<VlessXhttpSessionControl>,
    ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError> {
        let lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(&*lifecycle, H1EndpointLifecycle::Running) {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        let lease = self.sessions.register(control)?;
        drop(lifecycle);
        Ok(lease)
    }

    pub(super) fn check_establishment_context(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<(), VlessXhttpClientSessionError> {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || !self.lifecycle.is_running()
        {
            return Err(VlessXhttpClientSessionError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(VlessXhttpClientSessionError::DeadlineExceeded);
        }
        Ok(())
    }

    pub(super) fn contextual_internal_error(
        &self,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled() || request_cancellation.is_cancelled() {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Internal
        }
    }

    pub(super) fn contextual_transport_error(
        &self,
        error: &io::Error,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> VlessXhttpClientSessionError {
        if self.cancellation.is_cancelled()
            || request_cancellation.is_cancelled()
            || error.kind() == io::ErrorKind::Interrupted
        {
            VlessXhttpClientSessionError::Cancelled
        } else if Instant::now() >= deadline || error.kind() == io::ErrorKind::TimedOut {
            VlessXhttpClientSessionError::DeadlineExceeded
        } else {
            VlessXhttpClientSessionError::Transport
        }
    }

    /// Establishes VLESS over H1 packet-up/reliable-downlink after XMUX has
    /// admitted one logical session. No committed request is replayed here;
    /// packet retry eligibility remains owned by the packet state machine.
    ///
    /// # Errors
    ///
    /// Returns stable target-redacted cancellation, deadline, transport,
    /// VLESS, or internal state categories.
    pub fn establish(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<EstablishedVlessXhttpClientSession, VlessXhttpClientSessionError> {
        self.begin(destination, deadline, request_cancellation)?
            .wait_response()
    }

    /// Commits one request and returns independent upload and gated download.
    ///
    /// # Errors
    ///
    /// Returns a terminal setup error; physical retries belong to packet-up.
    #[allow(
        clippy::too_many_lines,
        reason = "keeps the original establishment order and observation borrow in one scope"
    )]
    pub fn begin(
        &self,
        destination: &RoutingDestination,
        deadline: Instant,
        request_cancellation: &CancellationToken,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError> {
        #[cfg(feature = "experimental-h1-async-client")]
        let mut observation = self.diagnostics.as_ref().map(|sink| {
            crate::h1_client_diagnostics::SyncH1BeginObservation::new(
                sink,
                deadline,
                &self.cancellation,
                request_cancellation,
            )
        });
        self.check_establishment_context(deadline, request_cancellation)
            .inspect_err(|error| {
                #[cfg(not(feature = "experimental-h1-async-client"))]
                let _ = error;
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observation) = &observation {
                    observation.failure(
                        "initial_context",
                        "VlessXhttpClientSessionError",
                        error,
                        *error,
                    );
                }
            })?;
        let mut random = SystemPacketRequestRandom::new();
        let session = {
            // Serialize only side-effect-free XMUX/pool admission with the
            // lifecycle transition. Once admitted, shutdown can cancel all
            // subsequent network work without missing a late-created pool.
            let lifecycle = self
                .lifecycle
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(&*lifecycle, H1EndpointLifecycle::Running)
                || self.cancellation.is_cancelled()
                || request_cancellation.is_cancelled()
            {
                return Err(VlessXhttpClientSessionError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(VlessXhttpClientSessionError::DeadlineExceeded);
            }
            let session = self
                .manager
                .admit(Arc::clone(&self.upload), &mut random)
                .map_err(|error| {
                    #[cfg(not(feature = "experimental-h1-async-client"))]
                    let _ = error;
                    let returned = self.contextual_internal_error(deadline, request_cancellation);
                    #[cfg(feature = "experimental-h1-async-client")]
                    if let Some(observation) = &observation {
                        observation.failure("xmux_admit", "H2XmuxError", &error, returned);
                    }
                    returned
                })?;
            drop(lifecycle);
            Arc::new(session)
        };
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observation) = &mut observation {
            observation.bind_admission(
                session.session_id(),
                session.diagnostic_admission_parent_id(),
            );
        }
        let download_request =
            materialize_h1_stream_template(&self.download, session.session_id(), &mut random)
                .inspect_err(|error| {
                    #[cfg(not(feature = "experimental-h1-async-client"))]
                    let _ = error;
                    #[cfg(feature = "experimental-h1-async-client")]
                    if let Some(observation) = &observation {
                        // This helper has already mapped its internals: do not call it a raw RequestPlan error.
                        observation.failure(
                            "download_template_mapped",
                            "VlessXhttpClientSessionError",
                            error,
                            *error,
                        );
                    }
                })?;
        let local_cancellation = CancellationToken::new();
        let reader = H1ReliableDownlinkReader::open_for_xmux_session_with_context(
            session.as_ref(),
            download_request,
            self.cancellation.clone(),
            request_cancellation.clone(),
            local_cancellation.clone(),
            self.policy.header_timeout(),
            deadline,
        )
        .map_err(|error| {
            let returned = self.contextual_transport_error(&error, deadline, request_cancellation);
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observation) = &observation {
                observation.failure("h1_downlink_open", "io::Error", &error, returned);
            }
            returned
        })?;
        let session: Arc<dyn PacketVlessSession> = Arc::new(H1PacketVlessSession {
            session,
            pacing: SyncPacketPacer::new(self.packet_interval),
        });
        let transport = VlessXhttpTransport::Packet(Box::new(PacketVlessTransport {
            reader: Some(Box::new(reader)),
            session,
            cancellation: local_cancellation,
            request_cancellation: request_cancellation.clone(),
            max_payload_bytes: self.max_payload_bytes,
            establishment_deadline: deadline,
            transferred: false,
        }));
        #[cfg(feature = "experimental-h1-async-client")]
        let source_observer = |stage: &'static str, error: &dyn fmt::Debug, returned| {
            if let Some(observation) = &observation {
                observation.failure(stage, "VlessRuntimeError", error, returned);
            }
        };
        VlessEstablishmentContext {
            #[cfg(feature = "experimental-h1-async-client")]
            source_observer: observation
                .as_ref()
                .map(|_| &source_observer as &VlessEstablishmentSourceObserver<'_>),
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            h2_ack_qualification: None,
            vless: &self.vless,
            destination,
            deadline,
            endpoint_cancellation: &self.cancellation,
            request_cancellation,
        }
        .begin(
            transport,
            || self.check_establishment_context(deadline, request_cancellation),
            |control| self.register_session(control),
        )
    }

    /// Cancels logical sessions, closes every materialized H1 pool, and
    /// publishes one immutable terminal report to all concurrent callers.
    #[must_use]
    pub fn shutdown(&self) -> Arc<VlessXhttpH1ClientEndpointReport> {
        {
            let mut lifecycle = self
                .lifecycle
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                match &*lifecycle {
                    H1EndpointLifecycle::Running => {
                        *lifecycle = H1EndpointLifecycle::ShuttingDown;
                        break;
                    }
                    H1EndpointLifecycle::ShuttingDown => {
                        lifecycle = self
                            .lifecycle
                            .changed
                            .wait(lifecycle)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    H1EndpointLifecycle::Stopped(report) => return Arc::clone(report),
                }
            }
        }

        let sessions = self.sessions.collect_live();
        for session in &sessions {
            session.abort();
        }
        let packet_ack_capability = self.manager.peer_capability().into();
        self.cancellation.cancel();
        let (parent_pools_observed, pools) = self.parent_pools.close();
        let mut parent_pools_closed = 0_usize;
        let mut live_connections = 0_usize;
        let mut live_requests = 0_usize;
        let mut pool_shutdown_overruns = 0_usize;
        for pool in pools {
            let Some(pool) = pool.upgrade() else {
                // Deallocation is terminal evidence for an already-retired
                // pool: no connection, request, or shutdown owner can remain.
                parent_pools_closed = parent_pools_closed.saturating_add(1);
                continue;
            };
            let report = pool.shutdown();
            let snapshot = report.snapshot();
            parent_pools_closed = parent_pools_closed.saturating_add(usize::from(
                snapshot.lifecycle() == H1PacketPoolLifecycle::Closed,
            ));
            live_connections = live_connections.saturating_add(snapshot.live_connections());
            live_requests = live_requests.saturating_add(snapshot.live_requests());
            pool_shutdown_overruns = pool_shutdown_overruns
                .saturating_add(usize::from(report.report_threshold_exceeded()));
        }
        let report = Arc::new(VlessXhttpH1ClientEndpointReport {
            sessions_aborted: sessions.len(),
            parent_pools_observed,
            parent_pools_closed,
            live_connections,
            live_requests,
            pool_shutdown_overruns,
            packet_ack_capability,
        });
        let mut lifecycle = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = H1EndpointLifecycle::Stopped(Arc::clone(&report));
        self.lifecycle.changed.notify_all();
        report
    }
}

impl Drop for VlessXhttpH1ClientEndpoint {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(feature = "experimental-h1-async-client")]
pub(super) type VlessEstablishmentSourceObserver<'a> =
    dyn Fn(&'static str, &dyn fmt::Debug, VlessXhttpClientSessionError) + Sync + 'a;

pub struct VlessEstablishmentContext<'a> {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub h2_ack_qualification: Option<crate::H2AckQualificationSession>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub source_observer: Option<&'a VlessEstablishmentSourceObserver<'a>>,
    pub vless: &'a VlessOutboundRuntime,
    pub destination: &'a RoutingDestination,
    pub deadline: Instant,
    pub endpoint_cancellation: &'a CancellationToken,
    pub request_cancellation: &'a CancellationToken,
}

impl VlessEstablishmentContext<'_> {
    /// # Errors
    ///
    /// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
    pub fn begin<C, R>(
        &self,
        transport: VlessXhttpTransport,
        check_context: C,
        register_session: R,
    ) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError>
    where
        C: Fn() -> Result<(), VlessXhttpClientSessionError>,
        R: Fn(
            Arc<VlessXhttpSessionControl>,
        ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError>,
    {
        check_context()?;
        let destination = to_vless_destination(self.destination)?;
        let pending = self
            .vless
            .send_request(transport, destination)
            .map_err(|error| {
                #[cfg(not(feature = "experimental-h1-async-client"))]
                let _ = error;
                let returned = contextual_vless_error(
                    self.endpoint_cancellation,
                    self.request_cancellation,
                    self.deadline,
                );
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = self.source_observer {
                    observer("vless_send_request", &error, returned);
                }
                returned
            })?;
        check_context()?;
        finish_vless_establishment(pending, self, register_session)
    }
}

pub(super) fn new_response_phase(context: &VlessEstablishmentContext<'_>) -> Arc<VlessResponsePhase> {
    Arc::new(VlessResponsePhase {
        deadline: context.deadline,
        validated: AtomicBool::new(false),
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        h2_ack_qualification: context.h2_ack_qualification.clone(),
    })
}

pub(super) fn pending_response_gate(
    reader: PendingPlainVlessOutbound<VlessXhttpTransportReadHalf>,
    abort: &VlessXhttpClientSessionAbort,
    context: &VlessEstablishmentContext<'_>,
    phase: Arc<VlessResponsePhase>,
) -> VlessResponseReadGate {
    VlessResponseReadGate {
        pending: Some(reader),
        reader: None,
        abort: abort.clone(),
        deadline: context.deadline,
        endpoint_cancellation: context.endpoint_cancellation.clone(),
        request_cancellation: context.request_cancellation.clone(),
        phase,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep VLESS outbound prefix validation, Vision wrapping, and session registration rollback together"
)]
pub(super) fn finish_vless_establishment<R>(
    pending: PendingPlainVlessOutbound<VlessXhttpTransport>,
    context: &VlessEstablishmentContext<'_>,
    register_session: R,
) -> Result<UploadReadyVlessXhttpClientSession, VlessXhttpClientSessionError>
where
    R: Fn(
        Arc<VlessXhttpSessionControl>,
    ) -> Result<Arc<VlessXhttpSessionLease>, VlessXhttpClientSessionError>,
{
    let body_mode = pending.body_mode();
    let evidence = Arc::new(PayloadWireEvidence::default());
    let response_phase = new_response_phase(context);
    let (transport_reader, transport_writer, abort) = pending.try_split_with(|transport| {
        let parts = transport
            .into_parts()
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        match parts {
            VlessXhttpTransportParts::Streaming { reader, upload } => {
                let control = Arc::new(VlessXhttpSessionControl {
                    kind: VlessXhttpSessionControlKind::Streaming {
                        upload: upload.abort_handle(),
                        response: Arc::clone(&reader.response_control),
                    },
                    aborted: AtomicBool::new(false),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    h2_ack_qualification: context.h2_ack_qualification.clone(),
                });
                let lease = register_session(Arc::clone(&control))?;
                Ok((
                    VlessXhttpTransportReadHalf::Streaming(PlainVlessXhttpClientReadHalf {
                        transport: reader,
                        _lease: Arc::clone(&lease),
                    }),
                    VlessXhttpTransportWriteHalf::Streaming(PlainVlessXhttpClientWriteHalf {
                        upload,
                        lease,
                        evidence: Arc::clone(&evidence),
                        response_phase: Arc::clone(&response_phase),
                    }),
                    VlessXhttpClientSessionAbort { control },
                ))
            }
            VlessXhttpTransportParts::Packet(parts) => {
                let PacketVlessTransportParts {
                    reader,
                    session,
                    cancellation,
                    request_cancellation,
                    max_payload_bytes,
                } = *parts;
                let reader = Arc::new(PacketVlessReaderOwner::new(reader));
                let control = Arc::new(VlessXhttpSessionControl {
                    kind: VlessXhttpSessionControlKind::Packet {
                        session: Arc::clone(&session),
                        reader: Arc::clone(&reader),
                        cancellation: cancellation.clone(),
                    },
                    aborted: AtomicBool::new(false),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                    h2_ack_qualification: context.h2_ack_qualification.clone(),
                });
                let lease = register_session(Arc::clone(&control))?;
                Ok((
                    VlessXhttpTransportReadHalf::Packet(Box::new(PacketVlessXhttpClientReadHalf {
                        reader,
                        lease: Arc::clone(&lease),
                    })),
                    VlessXhttpTransportWriteHalf::Packet(PacketVlessXhttpClientWriteHalf {
                        session,
                        cancellation,
                        request_cancellation,
                        max_payload_bytes,
                        lease,
                        closed: false,
                        evidence: Arc::clone(&evidence),
                        response_phase: Arc::clone(&response_phase),
                    }),
                    VlessXhttpClientSessionAbort { control },
                ))
            }
        }
    })?;
    let transport_reader = pending_response_gate(transport_reader, &abort, context, response_phase);
    let (reader, writer) = vless_body_halves(
        transport_reader,
        transport_writer,
        body_mode,
        context.vless.vision_padding_params(),
    );
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    if let Some(qualification) = &context.h2_ack_qualification {
        qualification.event(crate::H2AckQualificationEvent::new(
            crate::H2AckQualificationEventKind::UploadReady,
            Instant::now(),
        ));
    }
    Ok(UploadReadyVlessXhttpClientSession {
        reader: VlessXhttpClientReadHalf { inner: reader },
        writer: VlessXhttpClientWriteHalf {
            inner: writer,
            evidence,
            progress: VlessPayloadProgress::default(),
            failed: false,
        },
        abort,
        body_mode,
        deadline: context.deadline,
        endpoint_cancellation: context.endpoint_cancellation.clone(),
        request_cancellation: context.request_cancellation.clone(),
    })
}

pub(super) fn vless_body_halves(
    transport_reader: VlessResponseReadGate,
    transport_writer: VlessTransport<VlessXhttpTransportWriteHalf>,
    body_mode: VlessBodyMode,
    vision_padding: weneed_vision_core::PaddingParameters,
) -> (VlessXhttpClientReadHalfKind, VlessXhttpClientWriteHalfKind) {
    match body_mode {
        VlessBodyMode::Plain => (
            VlessXhttpClientReadHalfKind::Plain(Box::new(transport_reader)),
            VlessXhttpClientWriteHalfKind::Plain(transport_writer),
        ),
        VlessBodyMode::Vision { user_id } => {
            let (reader, writer, _classification) =
                crate::vision_stream::vision_client_halves_with_options(
                    transport_reader,
                    transport_writer,
                    user_id,
                    vision_padding,
                    false,
                );
            (
                VlessXhttpClientReadHalfKind::Vision(Box::new(reader)),
                VlessXhttpClientWriteHalfKind::Vision(Box::new(writer)),
            )
        }
    }
}

pub(super) fn contextual_vless_error(
    endpoint_cancellation: &CancellationToken,
    request_cancellation: &CancellationToken,
    deadline: Instant,
) -> VlessXhttpClientSessionError {
    if endpoint_cancellation.is_cancelled() || request_cancellation.is_cancelled() {
        VlessXhttpClientSessionError::Cancelled
    } else if Instant::now() >= deadline {
        VlessXhttpClientSessionError::DeadlineExceeded
    } else {
        VlessXhttpClientSessionError::Vless
    }
}

pub(super) fn materialize_stream_template(
    template: &XhttpStreamRequestTemplate,
    session_id: &str,
    random: &mut SystemPacketRequestRandom,
) -> Result<Request<()>, VlessXhttpClientSessionError> {
    materialize_stream_template_with_version(template, session_id, random, Version::HTTP_2)
}

pub(super) fn materialize_h1_stream_template(
    template: &XhttpStreamRequestTemplate,
    session_id: &str,
    random: &mut SystemPacketRequestRandom,
) -> Result<Request<()>, VlessXhttpClientSessionError> {
    materialize_stream_template_with_version(template, session_id, random, Version::HTTP_11)
}

/// # Errors
///
/// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
pub fn materialize_stream_template_with_version(
    template: &XhttpStreamRequestTemplate,
    session_id: &str,
    random: &mut SystemPacketRequestRandom,
    version: Version,
) -> Result<Request<()>, VlessXhttpClientSessionError> {
    let frozen = template
        .freeze(session_id, random)
        .map_err(|_| VlessXhttpClientSessionError::Internal)?;
    let parts =
        materialize_stream_request(&frozen).map_err(|_| VlessXhttpClientSessionError::Internal)?;
    build_streaming_http_request(&parts, version)
        .map_err(|()| VlessXhttpClientSessionError::Internal)
}

pub(super) fn build_streaming_http_request(
    parts: &PacketRequestParts,
    version: Version,
) -> Result<Request<()>, ()> {
    build_streaming_http_request_observed(parts, version, |_, _| {})
}

pub(super) fn build_streaming_http_request_observed(
    parts: &PacketRequestParts,
    version: Version,
    mut failure: impl FnMut(&'static str, &dyn std::fmt::Debug),
) -> Result<Request<()>, ()> {
    let method =
        Method::from_bytes(parts.method().as_bytes()).map_err(|error| failure("method", &error))?;
    let uri = parts
        .absolute_uri()
        .parse::<Uri>()
        .map_err(|error| failure("uri", &error))?;
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|error| failure("request_builder", &error))?;
    for field in parts.headers() {
        let is_user_agent = field.name().eq_ignore_ascii_case("user-agent");
        let name = HeaderName::from_bytes(field.name().as_bytes())
            .map_err(|error| failure("header_name", &error))?;
        for value in field.values() {
            if version != Version::HTTP_11 && is_user_agent && value.is_empty() {
                continue;
            }
            request.headers_mut().append(
                name.clone(),
                HeaderValue::from_bytes(value).map_err(|error| failure("header_value", &error))?,
            );
        }
    }
    Ok(request)
}

pub(super) fn streaming_open_io_error(error: H2StreamingOpenError) -> io::Error {
    #[cfg(feature = "experimental-h2-async")]
    crate::h2_diag_observe::note_lifecycle_event("sync:stream_open_error", || {
        format!(
            "thread={:?};open_error={error:?};stream_id=unavailable",
            std::thread::current().id()
        )
    });
    let kind = match error {
        H2StreamingOpenError::Cancelled => io::ErrorKind::Interrupted,
        H2StreamingOpenError::TimedOut => io::ErrorKind::TimedOut,
        H2StreamingOpenError::ConnectionLost | H2StreamingOpenError::Transport => {
            io::ErrorKind::ConnectionAborted
        }
    };
    io::Error::new(kind, "XHTTP streaming response failed")
}

pub(super) fn map_preflight_failure(
    failure: crate::PacketPreflightFailure,
    deadline: Instant,
    request_cancellation: &CancellationToken,
) -> VlessXhttpClientSessionError {
    if matches!(failure, crate::PacketPreflightFailure::Cancelled)
        || request_cancellation.is_cancelled()
    {
        VlessXhttpClientSessionError::Cancelled
    } else if Instant::now() >= deadline {
        VlessXhttpClientSessionError::DeadlineExceeded
    } else {
        VlessXhttpClientSessionError::Transport
    }
}

/// # Errors
///
/// Returns `VlessXhttpClientSessionError` if validation, state transition, or transport execution fails.
pub fn to_vless_destination(
    destination: &RoutingDestination,
) -> Result<VlessDestination, VlessXhttpClientSessionError> {
    if destination.network() != Network::Tcp {
        return Err(VlessXhttpClientSessionError::Internal);
    }
    let address = match destination.host() {
        Host::Ip(IpAddr::V4(address)) => VlessAddress::Ipv4(*address),
        Host::Ip(IpAddr::V6(address)) => VlessAddress::Ipv6(*address),
        Host::Domain(domain) => VlessAddress::Domain(domain.as_str().to_owned()),
    };
    Ok(VlessDestination {
        port: destination.port(),
        address,
    })
}
