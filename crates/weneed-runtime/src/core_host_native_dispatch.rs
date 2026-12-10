// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure preparation and asynchronous outbound dispatch for the explicit
//! `CoreHost` H1 mode. The SOCKS frontend retains the application prefix.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, OutboundProtocolPlan, RoutingDomainStrategy, StreamSecurityPlan,
    VlessFlow, VlessOutboundEncryptionPlan,
};
use weneed_routing_core::{AddressSelector, Resolver};

use crate::socks_async_session::{AsyncSocksDispatchOutcome, AsyncSocksSessionDispatcher};
use crate::tcp_dispatcher::{
    CoreH1AckQualification, DispatcherCounters, check_dispatch_lifetime, classify_vless_error,
    destination,
};
use crate::{
    H1AckQualification, PendingSocksConnect, PlatformNetwork, SocksConnectHost, TcpDispatchError,
    TcpDispatcher, TcpDispatcherBuildError, TcpDispatcherReport,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPolicy,
    VlessXhttpH1AsyncClientEndpoint, VlessXhttpH1AsyncDriver, VlessXhttpH1ClientEndpointPlan,
};

#[derive(Debug)]
pub(crate) enum NativeSocksPrepareError {
    Dispatcher(TcpDispatcherBuildError),
    Unsupported(&'static str),
    Endpoint {
        outbound_index: usize,
        error: VlessXhttpClientEndpointBuildError,
    },
}

impl fmt::Display for NativeSocksPrepareError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dispatcher(error) => error.fmt(formatter),
            Self::Unsupported(feature) => {
                write!(formatter, "native H1 SOCKS does not support {feature}")
            }
            Self::Endpoint { outbound_index, .. } => {
                write!(
                    formatter,
                    "native H1 outbound {outbound_index} preparation failed"
                )
            }
        }
    }
}

impl Error for NativeSocksPrepareError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Dispatcher(error) => Some(error),
            Self::Endpoint { error, .. } => Some(error),
            Self::Unsupported(_) => None,
        }
    }
}

pub(crate) trait NativeDispatcherReportSource: Send + Sync {
    fn report(&self) -> TcpDispatcherReport;
}

impl NativeDispatcherReportSource for DispatcherCounters {
    fn report(&self) -> TcpDispatcherReport {
        self.snapshot()
    }
}

pub(crate) struct NativeSocksOutboundBundle {
    pub(crate) dispatcher:
        Arc<dyn AsyncSocksSessionDispatcher<Session = crate::UploadReadyVlessXhttpH1AsyncSession>>,
    pub(crate) report: Arc<dyn NativeDispatcherReportSource>,
    pub(crate) endpoint: VlessXhttpH1AsyncClientEndpoint,
    pub(crate) outbound_index: usize,
}

pub(crate) trait NativeSocksOutboundStarter: Send {
    fn start(
        self: Box<Self>,
        driver: &VlessXhttpH1AsyncDriver,
    ) -> Result<NativeSocksOutboundBundle, VlessXhttpClientEndpointBuildError>;
}

struct PreparedNativeSocksOutbound<R, S> {
    routes: TcpDispatcher<R, S>,
    plan: VlessXhttpH1ClientEndpointPlan,
    physical_address: SocketAddr,
    outbound_index: usize,
    qualification: Option<CoreH1AckQualification>,
}

/// Retain the caller's resolver inside the common router, while rejecting
/// every plan that could execute it in this mode. No runtime, endpoint owner,
/// random session identity, socket, or platform callback is created here.
pub(crate) fn prepare_native_dispatch<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    endpoint_policy: VlessXhttpClientEndpointPolicy,
    connect_poll: Duration,
    qualification: Option<H1AckQualification>,
) -> Result<Box<dyn NativeSocksOutboundStarter>, NativeSocksPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    Ok(Box::new(prepare_native_parts(
        config,
        resolver,
        selector,
        platform,
        endpoint_policy,
        connect_poll,
        qualification,
    )?))
}

fn prepare_native_parts<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    platform: PlatformNetwork,
    endpoint_policy: VlessXhttpClientEndpointPolicy,
    connect_poll: Duration,
    qualification: Option<H1AckQualification>,
) -> Result<PreparedNativeSocksOutbound<R, S>, NativeSocksPrepareError>
where
    R: Resolver,
    S: AddressSelector,
{
    if config.dns().is_some() {
        return Err(NativeSocksPrepareError::Unsupported("configured DNS"));
    }
    if config
        .routing()
        .is_some_and(|routing| routing.strategy() != RoutingDomainStrategy::AsIs)
    {
        return Err(NativeSocksPrepareError::Unsupported(
            "routing domain strategy",
        ));
    }
    // The shared preparation owns tag/reference/default validation and the
    // supported Blackhole fields. Its VLESS slots stay empty: a native session
    // can never enter the synchronous endpoint through this route table.
    let (routes, slots) = TcpDispatcher::from_plans_with_vless_slots(
        config.outbounds(),
        config.routing(),
        resolver,
        selector,
        platform.clone(),
        connect_poll,
    )
    .map_err(NativeSocksPrepareError::Dispatcher)?;
    if config
        .outbounds()
        .iter()
        .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Freedom(_)))
    {
        return Err(NativeSocksPrepareError::Unsupported("Freedom outbound"));
    }
    let [slot] = slots.as_slice() else {
        return Err(NativeSocksPrepareError::Unsupported("VLESS outbound count"));
    };
    if config.outbounds().len() > 2 {
        return Err(NativeSocksPrepareError::Unsupported(
            "Blackhole outbound count",
        ));
    }
    let outbound_index = slot.outbound_index();
    let outbound = config
        .outbounds()
        .get(outbound_index)
        .ok_or(NativeSocksPrepareError::Unsupported(
            "VLESS outbound identity",
        ))?;
    let OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        return Err(NativeSocksPrepareError::Unsupported(
            "VLESS outbound identity",
        ));
    };
    if vless.user().flow() != VlessFlow::None
        || !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None)
    {
        return Err(NativeSocksPrepareError::Unsupported(
            "VLESS flow or encryption",
        ));
    }
    if outbound
        .stream()
        .is_some_and(|stream| !matches!(stream.security(), StreamSecurityPlan::None))
    {
        return Err(NativeSocksPrepareError::Unsupported("transport security"));
    }
    let plan = VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
        outbound,
        platform,
        endpoint_policy.h2_header_timeout(),
        endpoint_policy.io_poll_interval(),
    )
    .map_err(|error| NativeSocksPrepareError::Endpoint {
        outbound_index,
        error,
    })?;
    let AddressPlan::Ip(IpAddr::V4(address)) = plan.server_address() else {
        return Err(NativeSocksPrepareError::Unsupported(
            "non-IPv4 physical server",
        ));
    };
    if plan.source().is_some_and(|source| !source.is_ipv4()) {
        return Err(NativeSocksPrepareError::Unsupported(
            "non-IPv4 source address",
        ));
    }
    let physical_address = SocketAddr::new(IpAddr::V4(*address), plan.server_port());
    Ok(PreparedNativeSocksOutbound {
        routes,
        plan,
        physical_address,
        outbound_index,
        qualification: qualification.map(CoreH1AckQualification::new),
    })
}

impl<R, S> NativeSocksOutboundStarter for PreparedNativeSocksOutbound<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn start(
        self: Box<Self>,
        driver: &VlessXhttpH1AsyncDriver,
    ) -> Result<NativeSocksOutboundBundle, VlessXhttpClientEndpointBuildError> {
        let Self {
            routes,
            plan,
            physical_address,
            outbound_index,
            qualification,
        } = *self;
        let endpoint = plan.spawn_async(driver, physical_address)?;
        let counters = Arc::new(DispatcherCounters::default());
        let dispatcher = NativeSocksDispatcher {
            routes,
            endpoint: endpoint.clone(),
            outbound_index,
            counters: Arc::clone(&counters),
            qualification,
        };
        Ok(NativeSocksOutboundBundle {
            dispatcher: Arc::new(dispatcher),
            report: counters,
            endpoint,
            outbound_index,
        })
    }
}

struct NativeSocksDispatcher<R, S> {
    routes: TcpDispatcher<R, S>,
    endpoint: VlessXhttpH1AsyncClientEndpoint,
    outbound_index: usize,
    counters: Arc<DispatcherCounters>,
    qualification: Option<CoreH1AckQualification>,
}

impl<R, S> AsyncSocksSessionDispatcher for NativeSocksDispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    type Session = crate::UploadReadyVlessXhttpH1AsyncSession;

    fn dispatch_socks<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> Pin<
        Box<dyn Future<Output = Result<AsyncSocksDispatchOutcome, TcpDispatchError>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.counters.record_dispatch();
            let result = self
                .dispatch_inner(pending, core_session, deadline, cancellation)
                .await;
            match &result {
                Ok(AsyncSocksDispatchOutcome::Blocked) => self.counters.record_blocked(),
                Ok(AsyncSocksDispatchOutcome::UploadReady(_)) => self.counters.record_established(),
                Err(_) => self.counters.record_failure(),
            }
            result
        })
    }
}

impl<R: Resolver, S: AddressSelector> NativeSocksDispatcher<R, S> {
    async fn dispatch_inner(
        &self,
        pending: &PendingSocksConnect,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<AsyncSocksDispatchOutcome, TcpDispatchError> {
        let (target, selected) =
            select_native_route(&self.routes, pending, deadline, cancellation)?;
        if selected != self.outbound_index {
            // Pure preparation allows exactly one VLESS; every other valid
            // selected index is a Blackhole already checked by the common table.
            return Ok(AsyncSocksDispatchOutcome::Blocked);
        }
        check_dispatch_lifetime(deadline, cancellation)?;
        let qualification = self
            .qualification
            .as_ref()
            .map(crate::tcp_dispatcher::CoreH1AckQualification::session)
            .transpose()
            .map_err(|error| {
                self.endpoint.observe_qualification_failure(
                    core_session,
                    deadline,
                    cancellation,
                    error,
                );
                classify_vless_error(error)
            })?;
        let result = self
            .endpoint
            .begin_for_core(&target, deadline, cancellation, qualification, core_session)
            .await;
        result
            .map(AsyncSocksDispatchOutcome::UploadReady)
            .map_err(classify_vless_error)
    }
}

fn select_native_route<R: Resolver, S: AddressSelector>(
    routes: &TcpDispatcher<R, S>,
    pending: &PendingSocksConnect,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(weneed_routing_core::Destination, usize), TcpDispatchError> {
    check_dispatch_lifetime(deadline, cancellation)?;
    // The frontend sends AddressTypeNotSupported after parsing a complete
    // legal CONNECT. This is a second guard against bypassing that frontend.
    if !matches!(pending.host(), SocksConnectHost::Ip(IpAddr::V4(_))) {
        return Err(TcpDispatchError::InvalidDestination);
    }
    let target = destination(pending.host().clone(), pending.port())?;
    let selected = routes.selected_outbound_index(
        &target,
        cancellation,
        &weneed_routing_core::IngressContext {
            source: None,
            source_rewritten: pending
                .endpoint_context()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
            inbound: pending.inbound().map(Arc::as_ref),
            user: pending.routing_user(),
            dscp: pending.dscp(),
            ..Default::default()
        },
    )?;
    Ok((target, selected))
}

#[cfg(test)]
#[path = "unit_tests/inline/core_host_native_dispatch_tests.rs"]
mod tests;
