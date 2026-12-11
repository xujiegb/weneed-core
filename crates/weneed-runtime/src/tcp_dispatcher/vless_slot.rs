// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DnsResolverId};

use crate::{
    VlessXhttpClientEndpoint, VlessXhttpClientSessionError, VlessXhttpH1ClientEndpoint,
};

use super::EstablishedTcpSession;
#[cfg(feature = "transport-xhttp")]
use super::{TcpDispatchError, check_dispatch_lifetime, classify_vless_error};

pub(super) enum PreparedTcpVlessEndpoint {
    H2 {
        endpoint: Arc<VlessXhttpClientEndpoint>,
    },
    H1 {
        endpoint: Arc<VlessXhttpH1ClientEndpoint>,
    },
}

impl PreparedTcpVlessEndpoint {
    pub(super) fn begin(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
        initial_payload: Vec<u8>,
    ) -> Result<EstablishedTcpSession, VlessXhttpClientSessionError> {
        match self {
            Self::H2 { endpoint } => endpoint
                .begin(target, deadline, cancellation)
                .map(|session| EstablishedTcpSession::vless_upload_ready(session, initial_payload)),
            Self::H1 { endpoint } => {
                let ready = endpoint.begin(target, deadline, cancellation)?;
                #[cfg(feature = "experimental-h1-async-client")]
                let relay_context = endpoint.sync_relay_context(ready.experimental_h1_session_id());
                let established = EstablishedTcpSession::vless_upload_ready(ready, initial_payload);
                #[cfg(feature = "experimental-h1-async-client")]
                let established = established.with_sync_relay_context(relay_context);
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
            .begin(target, deadline, cancellation, Vec::new())
            .map_err(classify_vless_error)
    }

    pub(crate) fn install(&self, endpoint: Arc<VlessXhttpClientEndpoint>) -> Result<(), ()> {
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H2 { endpoint })
            .map_err(|_| ())
    }

    pub(crate) fn install_h1(&self, endpoint: Arc<VlessXhttpH1ClientEndpoint>) -> Result<(), ()> {
        self.endpoint
            .set(PreparedTcpVlessEndpoint::H1 { endpoint })
            .map_err(|_| ())
    }
}
