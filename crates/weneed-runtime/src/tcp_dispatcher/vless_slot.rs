// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(all(test, feature = "experimental-h2-async"))]
use std::net::SocketAddr;
#[cfg(feature = "experimental-h1-async-client")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DnsResolverId};

#[cfg(feature = "experimental-h1-async-client")]
use crate::{H1AckQualification, H1AckQualificationSession};
use crate::{
    VlessXhttpClientEndpoint, VlessXhttpClientSessionError, VlessXhttpH1ClientEndpoint,
};

use super::EstablishedTcpSession;
#[cfg(feature = "transport-xhttp")]
use super::{TcpDispatchError, check_dispatch_lifetime, classify_vless_error};

pub(super) enum PreparedTcpVlessEndpoint {
    H2 {
        endpoint: Arc<VlessXhttpClientEndpoint>,
        #[cfg(all(test, feature = "experimental-h2-async"))]
        qualification: Option<crate::H2AckQualification>,
    },
    H1 {
        endpoint: Arc<VlessXhttpH1ClientEndpoint>,
        #[cfg(feature = "experimental-h1-async-client")]
        qualification: Option<Arc<CoreH1AckQualification>>,
    },
}

/// One bounded diagnostic sequence namespace shared by the H1 outbounds in a
/// Core generation. Construction reserves no observed session or ACK owner.
#[cfg(feature = "experimental-h1-async-client")]
pub(crate) struct CoreH1AckQualification {
    run: H1AckQualification,
    limit: usize,
    next: AtomicUsize,
}

#[cfg(feature = "experimental-h1-async-client")]
impl CoreH1AckQualification {
    pub(crate) fn new(run: H1AckQualification) -> Self {
        let limit = run.snapshot().expected_sessions;
        Self {
            run,
            limit,
            next: AtomicUsize::new(0),
        }
    }

    pub(crate) fn session(
        &self,
    ) -> Result<H1AckQualificationSession, VlessXhttpClientSessionError> {
        let sequence = self
            .next
            .try_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                next.checked_add(1).filter(|next| *next <= self.limit)
            })
            .map_err(|_| VlessXhttpClientSessionError::Internal)?;
        self.run
            .session(sequence)
            .map_err(|_| VlessXhttpClientSessionError::Internal)
    }
}

impl PreparedTcpVlessEndpoint {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep existing H1 construction and the explicit Sync H2 observation scope together"
    )]
    pub(super) fn begin(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
        initial_payload: Vec<u8>,
        #[cfg(all(test, feature = "experimental-h2-async"))] core_context: Option<
            crate::H2AckCoreSessionSource,
        >,
        #[cfg(all(test, feature = "experimental-h2-async"))] socks_peer: Option<SocketAddr>,
    ) -> Result<EstablishedTcpSession, VlessXhttpClientSessionError> {
        match self {
            Self::H2 {
                endpoint,
                #[cfg(all(test, feature = "experimental-h2-async"))]
                qualification,
            } => {
                #[cfg(not(all(test, feature = "experimental-h2-async")))]
                {
                    endpoint
                        .begin(target, deadline, cancellation)
                        .map(|session| {
                            EstablishedTcpSession::vless_upload_ready(session, initial_payload)
                        })
                }
                #[cfg(all(test, feature = "experimental-h2-async"))]
                {
                    let observed = qualification
                        .as_ref()
                        .map(|run| {
                            let session = run
                                .claim_session()
                                .map_err(|_| VlessXhttpClientSessionError::Internal)?;
                            let source =
                                core_context.ok_or(VlessXhttpClientSessionError::Internal)?;
                            if !matches!(
                                source,
                                crate::H2AckCoreSessionSource::SyncListenerAdmission { .. }
                            ) {
                                return Err(VlessXhttpClientSessionError::Internal);
                            }
                            session
                                .bind_core_session(source)
                                .map_err(|_| VlessXhttpClientSessionError::Internal)?;
                            let peer = socks_peer.ok_or(VlessXhttpClientSessionError::Internal)?;
                            session
                                .bind_socks_peer(peer)
                                .map_err(|_| VlessXhttpClientSessionError::Internal)?;
                            Ok::<_, VlessXhttpClientSessionError>(session)
                        })
                        .transpose()?;
                    // Only this existing synchronous constructor uses the TLS capture scope.
                    let _scope = observed
                        .as_ref()
                        .map(crate::H2AckQualificationSession::enter_sync_scope);
                    let ready = endpoint.begin_with_ack_qualification(
                        target,
                        deadline,
                        cancellation,
                        observed.clone(),
                    )?;
                    let established =
                        EstablishedTcpSession::vless_upload_ready(ready, initial_payload)
                            .with_h2_ack_qualification(observed);
                    Ok(established)
                }
            }
            Self::H1 {
                endpoint,
                #[cfg(feature = "experimental-h1-async-client")]
                qualification,
            } => {
                // This path executes synchronously on the admitted Core SOCKS
                // worker. ACK/HTTP constructors capture the handle while the
                // scope is alive; native runtime tasks never enter this scope.
                #[cfg(feature = "experimental-h1-async-client")]
                let session = qualification
                    .as_ref()
                    .map(|run| run.session())
                    .transpose()?;
                #[cfg(feature = "experimental-h1-async-client")]
                let _scope = session
                    .as_ref()
                    .map(H1AckQualificationSession::enter_sync_scope);
                let ready = endpoint.begin(target, deadline, cancellation)?;
                #[cfg(feature = "experimental-h1-async-client")]
                let relay_context = endpoint.sync_relay_context(ready.experimental_h1_session_id());
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(qualification) = &session {
                    qualification.bind_protocol_session(
                        ready
                            .experimental_h1_session_id()
                            .ok_or(VlessXhttpClientSessionError::Internal)?,
                    );
                }
                let established = EstablishedTcpSession::vless_upload_ready(ready, initial_payload);
                #[cfg(feature = "experimental-h1-async-client")]
                let established = established
                    .with_qualification(session)
                    .with_sync_relay_context(relay_context);
                Ok(established)
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct TcpDispatcherVlessSlot {
    pub(super) outbound_index: usize,
    pub(super) physical_resolver: Option<DnsResolverId>,
    pub(super) endpoint: Arc<OnceLock<PreparedTcpVlessEndpoint>>,
}

impl TcpDispatcherVlessSlot {
    pub(crate) const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    pub(crate) const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn begin_xhttp_tcp(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<EstablishedTcpSession, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        self.endpoint
            .get()
            .ok_or(TcpDispatchError::VlessEndpointUnavailable)?
            .begin(
                target,
                deadline,
                cancellation,
                Vec::new(),
                #[cfg(all(test, feature = "experimental-h2-async"))]
                None,
                #[cfg(all(test, feature = "experimental-h2-async"))]
                None,
            )
            .map_err(classify_vless_error)
    }

    pub(crate) fn install(&self, endpoint: Arc<VlessXhttpClientEndpoint>) -> Result<(), ()> {
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H2 {
                endpoint,
                #[cfg(all(test, feature = "experimental-h2-async"))]
                qualification: None,
            })
            .map_err(|_| ())
    }

    #[cfg(all(test, feature = "experimental-h2-async"))]
    pub(crate) fn install_with_h2_ack_qualification(
        &self,
        endpoint: Arc<VlessXhttpClientEndpoint>,
        qualification: Option<crate::H2AckQualification>,
    ) -> Result<(), ()> {
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H2 {
                endpoint,
                qualification,
            })
            .map_err(|_| ())
    }

    pub(crate) fn install_h1(&self, endpoint: Arc<VlessXhttpH1ClientEndpoint>) -> Result<(), ()> {
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H1 {
                endpoint,
                #[cfg(feature = "experimental-h1-async-client")]
                qualification: None,
            })
            .map_err(|_| ())
    }

    #[cfg(feature = "experimental-h1-async-client")]
    pub(crate) fn install_h1_with_ack_qualification(
        &self,
        endpoint: Arc<VlessXhttpH1ClientEndpoint>,
        qualification: Option<Arc<CoreH1AckQualification>>,
    ) -> Result<(), ()> {
        if qualification.is_none() {
            return self.install_h1(endpoint);
        }
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H1 {
                endpoint,
                qualification,
            })
            .map_err(|_| ())
    }
}
