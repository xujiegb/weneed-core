// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure preparation and asynchronous dispatch for the explicit Reality/H2 Core.
//! Routing stays in `TcpDispatcher`; CONNECT payload remains in the frontend.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, OutboundProtocolPlan, RoutingDomainStrategy, VlessFlow,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Resolver};

use crate::native_socks_transport::{NativeDispatch, NativeFuture, NativeSocksDispatcher};
use crate::tcp_dispatcher::{
    DispatcherCounters, check_dispatch_lifetime, classify_vless_error, destination,
};
use crate::vless_xhttp_client::h2_asynchronous::{
    UploadReadyVlessXhttpH2AsyncSession, VlessXhttpH2AsyncClientEndpoint, VlessXhttpH2AsyncDriver,
};
#[cfg(test)]
use crate::VlessXhttpClientSessionError;
use crate::{
    CoreVlessClientConfig, PendingSocksConnect, PlatformNetwork, SocksConnectHost,
    TcpDispatchError, TcpDispatcher, TcpDispatcherBuildError, VlessXhttpClientEndpointBuildError,
    VlessXhttpClientEndpointPlan,
};

#[derive(Debug)]
pub(crate) enum NativeH2SocksPrepareError {
    Dispatcher(TcpDispatcherBuildError),
    Unsupported(&'static str),
    Endpoint {
        outbound_index: usize,
        error: VlessXhttpClientEndpointBuildError,
    },
}

impl fmt::Display for NativeH2SocksPrepareError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dispatcher(error) => error.fmt(formatter),
            Self::Unsupported(feature) => {
                write!(formatter, "native H2 SOCKS does not support {feature}")
            }
            Self::Endpoint { outbound_index, .. } => write!(
                formatter,
                "native H2 outbound {outbound_index} preparation failed"
            ),
        }
    }
}
impl Error for NativeH2SocksPrepareError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Dispatcher(error) => Some(error),
            Self::Endpoint { error, .. } => Some(error),
            Self::Unsupported(_) => None,
        }
    }
}

pub(crate) struct NativeH2SocksOutboundBundle {
    pub(crate) dispatcher:
        Arc<dyn NativeSocksDispatcher<Session = UploadReadyVlessXhttpH2AsyncSession>>,
    pub(crate) counters: Arc<DispatcherCounters>,
    pub(crate) endpoint: VlessXhttpH2AsyncClientEndpoint,
    pub(crate) outbound_index: usize,
}

pub(crate) trait NativeH2SocksOutboundStarter: Send {
    fn start(
        self: Box<Self>,
        driver: &VlessXhttpH2AsyncDriver,
    ) -> Result<NativeH2SocksOutboundBundle, VlessXhttpClientEndpointBuildError>;
}

struct PreparedNativeH2SocksOutbound<R, S> {
    routes: TcpDispatcher<R, S>,
    plan: VlessXhttpClientEndpointPlan,
    physical_address: SocketAddr,
    outbound_index: usize,
    client_version: [u8; 3],
    provider: Arc<CryptoProvider>,
    fallback_verifier: Arc<dyn ServerCertVerifier>,
    #[cfg(test)]
    qualification: Option<crate::H2AckQualification>,
    #[cfg(test)]
    recovery40: Option<Arc<crate::h2_recovery_probe40::Registry>>,
}

/// Validates the Goal's one-VLESS/optional-Blackhole, literal-IPv4 scope without
/// allocating runtime resources, dialing or modifying Reality/SNI/authority.
pub(crate) fn prepare_native_h2_dispatch<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    client: &CoreVlessClientConfig,
    connect_poll: Duration,
) -> Result<Box<dyn NativeH2SocksOutboundStarter>, NativeH2SocksPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if config.dns().is_some() {
        return Err(NativeH2SocksPrepareError::Unsupported("configured DNS"));
    }
    if config
        .routing()
        .is_some_and(|routing| routing.strategy() != RoutingDomainStrategy::AsIs)
    {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "routing domain strategy",
        ));
    }
    let (routes, slots) = TcpDispatcher::from_plans_with_vless_slots(
        config.outbounds(),
        config.routing(),
        resolver,
        selector,
        platform.clone(),
        connect_poll,
    )
    .map_err(NativeH2SocksPrepareError::Dispatcher)?;
    if config
        .outbounds()
        .iter()
        .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Freedom(_)))
    {
        return Err(NativeH2SocksPrepareError::Unsupported("Freedom outbound"));
    }
    let [slot] = slots.as_slice() else {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "VLESS outbound count",
        ));
    };
    if config.outbounds().len() > 2 {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "Blackhole outbound count",
        ));
    }
    let outbound_index = slot.outbound_index();
    let outbound = config.outbounds().get(outbound_index).ok_or(
        NativeH2SocksPrepareError::Unsupported("VLESS outbound identity"),
    )?;
    let OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "VLESS outbound identity",
        ));
    };
    if vless.user().flow() != VlessFlow::None {
        return Err(NativeH2SocksPrepareError::Unsupported("VLESS flow"));
    }
    // The H2 plan owns strict ordinary-TLS/REALITY client validation and
    // source policy. h2c and other transports still fail here.
    let plan =
        VlessXhttpClientEndpointPlan::from_outbound(outbound, platform, client.endpoint_policy())
            .map_err(|error| NativeH2SocksPrepareError::Endpoint {
            outbound_index,
            error,
        })?;
    let AddressPlan::Ip(IpAddr::V4(address)) = plan.server_address() else {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "non-IPv4 physical server",
        ));
    };
    if plan.source().is_some_and(|source| !source.is_ipv4()) {
        return Err(NativeH2SocksPrepareError::Unsupported(
            "non-IPv4 source address",
        ));
    }
    let physical_address = SocketAddr::new(IpAddr::V4(*address), plan.server_port());
    Ok(Box::new(PreparedNativeH2SocksOutbound {
        routes,
        plan,
        physical_address,
        outbound_index,
        client_version: client.client_version(),
        provider: Arc::clone(client.crypto_provider()),
        fallback_verifier: Arc::clone(client.fallback_verifier()),
        #[cfg(test)]
        qualification: client.h2_ack_qualification().cloned(),
        #[cfg(test)]
        recovery40: client.recovery40.clone(),
    }))
}

impl<R, S> NativeH2SocksOutboundStarter for PreparedNativeH2SocksOutbound<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn start(
        self: Box<Self>,
        driver: &VlessXhttpH2AsyncDriver,
    ) -> Result<NativeH2SocksOutboundBundle, VlessXhttpClientEndpointBuildError> {
        let Self {
            routes,
            plan,
            physical_address,
            outbound_index,
            client_version,
            provider,
            fallback_verifier,
            #[cfg(test)]
            qualification,
            #[cfg(test)]
            recovery40,
        } = *self;
        let endpoint = plan.spawn_async_h2(
            driver,
            physical_address,
            client_version,
            provider,
            fallback_verifier,
        )?;
        #[cfg(test)]
        if let Some(registry) = recovery40 {
            endpoint.set_recovery40(registry);
        }
        let counters = Arc::new(DispatcherCounters::default());
        let dispatcher = NativeH2SocksDispatcher {
            routes,
            endpoint: endpoint.clone(),
            outbound_index,
            counters: Arc::clone(&counters),
            #[cfg(test)]
            qualification,
        };
        Ok(NativeH2SocksOutboundBundle {
            dispatcher: Arc::new(dispatcher),
            counters,
            endpoint,
            outbound_index,
        })
    }
}

struct NativeH2SocksDispatcher<R, S> {
    routes: TcpDispatcher<R, S>,
    endpoint: VlessXhttpH2AsyncClientEndpoint,
    outbound_index: usize,
    counters: Arc<DispatcherCounters>,
    #[cfg(test)]
    qualification: Option<crate::H2AckQualification>,
}

impl<R, S> NativeSocksDispatcher for NativeH2SocksDispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    type Session = UploadReadyVlessXhttpH2AsyncSession;

    fn dispatch_socks<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        self.dispatch_socks_with_peer(pending, core_session, deadline, cancellation, None)
    }

    fn dispatch_socks_with_peer<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
        socks_peer: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async move {
            self.counters.record_dispatch();
            let result = self
                .dispatch_inner(pending, core_session, deadline, cancellation, socks_peer)
                .await;
            match &result {
                Ok(NativeDispatch::Blocked) => self.counters.record_blocked(),
                Ok(NativeDispatch::UploadReady(_)) => self.counters.record_established(),
                Err(_) => self.counters.record_failure(),
            }
            result
        })
    }
}

impl<R: Resolver, S: AddressSelector> NativeH2SocksDispatcher<R, S> {
    async fn dispatch_inner(
        &self,
        pending: &PendingSocksConnect,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &CancellationToken,
        socks_peer: Option<SocketAddr>,
    ) -> Result<NativeDispatch<UploadReadyVlessXhttpH2AsyncSession>, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        if !matches!(pending.host(), SocksConnectHost::Ip(IpAddr::V4(_))) {
            return Err(TcpDispatchError::InvalidDestination);
        }
        let target = destination(pending.host().clone(), pending.port())?;
        let selected = self.routes.selected_outbound_index(
            &target,
            cancellation,
            &weneed_routing_core::IngressContext {
                source: socks_peer,
                source_rewritten: pending
                    .endpoint_context()
                    .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
                inbound: pending.inbound().map(Arc::as_ref),
                user: pending.routing_user(),
                ..Default::default()
            },
        )?;
        if selected != self.outbound_index {
            return Ok(NativeDispatch::Blocked);
        }
        check_dispatch_lifetime(deadline, cancellation)?;
        #[cfg(test)]
        let observed = self
            .qualification
            .as_ref()
            .map(|run| {
                // Claim first so even a missing Core id remains an explicitly unbound
                // diagnostic record instead of disappearing from the expected population.
                let session = run
                    .claim_session()
                    .map_err(|_| classify_vless_error(VlessXhttpClientSessionError::Internal))?;
                let id = core_session
                    .ok_or_else(|| classify_vless_error(VlessXhttpClientSessionError::Internal))?;
                session
                    .bind_core_session(crate::H2AckCoreSessionSource::NativeCore {
                        core_session_id: id,
                    })
                    .map_err(|_| classify_vless_error(VlessXhttpClientSessionError::Internal))?;
                let peer = socks_peer
                    .ok_or_else(|| classify_vless_error(VlessXhttpClientSessionError::Internal))?;
                session
                    .bind_socks_peer(peer)
                    .map_err(|_| classify_vless_error(VlessXhttpClientSessionError::Internal))?;
                Ok::<_, TcpDispatchError>(session)
            })
            .transpose()?;
        #[cfg(not(test))]
        let _ = (core_session, socks_peer);
        #[cfg(test)]
        let session = self
            .endpoint
            .begin_with_ack_qualification(&target, deadline, cancellation, observed)
            .await
            .map_err(classify_vless_error)?;
        #[cfg(not(test))]
        let session = self
            .endpoint
            .begin(&target, deadline, cancellation)
            .await
            .map_err(classify_vless_error)?;
        Ok(NativeDispatch::UploadReady(session))
    }
}
