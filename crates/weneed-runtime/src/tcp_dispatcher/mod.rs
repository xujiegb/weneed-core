// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    AddressPlan, DirectDialSources, DomainStrategyPlan, FreedomOutboundPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, RoutingPlan, SendThroughAddressPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsResolverId, DomainName, Host, InboundIdentity, Network,
    OutboundError, OutboundHandler, ResolveError, ResolveQuery, Resolver, RouteError, Router,
};

use crate::connection_budget::StreamBudget;
use crate::plain_vless_tcp::map_freedom_strategy;
#[cfg(all(test, feature = "experimental-h1-async-client"))]
use crate::H1AckQualification;
use crate::{
    PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, SocksConnectHost,
    VlessXhttpClientSessionError,
};

mod dispatch;
mod routing;
mod vless_slot;

#[cfg(feature = "experimental-h1-async-client")]
pub(crate) use vless_slot::CoreH1AckQualification;
use vless_slot::PreparedTcpVlessEndpoint;
pub(crate) use vless_slot::TcpDispatcherVlessSlot;

/// Pure-preparation failure while building the immutable TCP dispatcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpDispatcherBuildError {
    /// There is no deterministic first/default outbound.
    NoOutbounds,
    /// R7U requires every outbound to have a non-empty identity.
    EmptyOutboundTag { outbound_index: usize },
    /// Two outbound plans share one identity.
    DuplicateOutboundTag {
        first_index: usize,
        duplicate_index: usize,
    },
    /// A route references no configured outbound.
    UnknownRouteOutbound { rule_index: usize },
    /// The initial Freedom/Blackhole slice cannot execute this field.
    UnsupportedOutboundFeature {
        outbound_index: usize,
        feature: &'static str,
    },
    /// VLESS is admitted only after its endpoint owner is composed.
    VlessEndpointUnavailable { outbound_index: usize },
    /// `VMess` has no synchronous endpoint execution path.
    VmessEndpointUnavailable { outbound_index: usize },
    /// The injected platform boundary cannot cover Freedom TCP.
    PlatformCoverage(PlatformNetworkError),
    /// Cancellation polling cannot use a zero interval.
    ZeroConnectPollInterval,
    /// A bounded listener cannot own an unbounded resolver/dispatcher.
    ZeroCancellationBound,
}

impl fmt::Display for TcpDispatcherBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOutbounds => formatter.write_str("TCP dispatcher requires an outbound"),
            Self::EmptyOutboundTag { outbound_index } => {
                write!(formatter, "outbound {outbound_index} has an empty tag")
            }
            Self::DuplicateOutboundTag {
                first_index,
                duplicate_index,
            } => write!(
                formatter,
                "outbounds {first_index} and {duplicate_index} have duplicate tags"
            ),
            Self::UnknownRouteOutbound { rule_index } => {
                write!(
                    formatter,
                    "routing rule {rule_index} names an unknown outbound"
                )
            }
            Self::UnsupportedOutboundFeature {
                outbound_index,
                feature,
            } => write!(
                formatter,
                "outbound {outbound_index} requires unsupported feature {feature}"
            ),
            Self::VlessEndpointUnavailable { outbound_index } => write!(
                formatter,
                "outbound {outbound_index} requires a VLESS endpoint owner"
            ),
            Self::VmessEndpointUnavailable { outbound_index } => write!(
                formatter,
                "outbound {outbound_index} has no synchronous VMess endpoint"
            ),
            Self::PlatformCoverage(error) => error.fmt(formatter),
            Self::ZeroConnectPollInterval => {
                formatter.write_str("TCP dispatcher connect poll interval must be nonzero")
            }
            Self::ZeroCancellationBound => {
                formatter.write_str("TCP dispatcher cancellation bound must be nonzero")
            }
        }
    }
}

impl Error for TcpDispatcherBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlatformCoverage(error) => Some(error),
            Self::NoOutbounds
            | Self::EmptyOutboundTag { .. }
            | Self::DuplicateOutboundTag { .. }
            | Self::UnknownRouteOutbound { .. }
            | Self::UnsupportedOutboundFeature { .. }
            | Self::VlessEndpointUnavailable { .. }
            | Self::VmessEndpointUnavailable { .. }
            | Self::ZeroConnectPollInterval
            | Self::ZeroCancellationBound => None,
        }
    }
}

pub use weneed_protocols::policy_types::DirectSocketTarget;
pub use weneed_protocols::tcp_session::{
    EstablishedTcpAbortHandle, EstablishedTcpReadHalf, EstablishedTcpSession,
    EstablishedTcpWriteHalf, TcpDispatchOutcome, address_attempt_deadline, canonical_socket,
    check_dispatch_lifetime,
};
pub use weneed_xhttp::socks_types::TcpDispatchError;

/// Atomic per-instance dispatcher snapshot.
pub use weneed_xhttp::socks_types::TcpDispatcherReport;
pub(crate) use weneed_xhttp::socks_types::DispatcherCounters;

struct PreparedTcpOutbound {
    tag: Box<str>,
    kind: PreparedTcpOutboundKind,
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) struct NativeStepRouteOutcome<'a> {
    pub(crate) outbound_tag: Option<&'a str>,
    pub(crate) dial_target: Destination,
    pub(crate) dial_addresses: Vec<IpAddr>,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) audit_tags: &'a [Box<str>],
    pub(crate) options: weneed_routing_core::RouteOptions,
}

pub(crate) struct RoutedTcpTarget {
    pub(crate) outbound_index: usize,
    pub(crate) target: Destination,
    pub(crate) dial_addresses: Vec<IpAddr>,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) group_cancel: Option<crate::GroupCancellation>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) options: weneed_routing_core::RouteOptions,
}

enum PreparedTcpOutboundKind {
    Freedom {
        handler: OutboundHandler,
        source: Option<IpAddr>,
        dial_sources: DirectDialSources,
        domain_resolver: Option<DnsResolverId>,
        egress: Option<Arc<weneed_routing_core::EgressFilter>>,
        ip_strategy: Option<weneed_routing_core::DnsIpStrategy>,
        interleave: usize,
    },
    Blackhole,
    Vless {
        endpoint: Arc<OnceLock<PreparedTcpVlessEndpoint>>,
    },
    /// Route-only marker used by the asynchronous raw dispatcher. The legacy
    /// synchronous dispatcher never receives this variant from `from_plans`.
    Trojan,
    /// Deferrable to native raw dispatcher; Sync always rejects them.
    Vmess,
    Proxy,
    /// Outbound policy group resolved dynamically at dispatch time via `OutboundGroupRegistry`.
    Group,
}

pub(crate) struct SharedResolver<R>(Arc<R>);

impl<R> SharedResolver<R> {
    fn new(resolver: R) -> Self {
        Self(Arc::new(resolver))
    }
}

impl<R> Clone for SharedResolver<R> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<R: Resolver> Resolver for SharedResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_named(resolver, domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_with_options(resolver, domain, query, options)
    }
}

#[derive(Clone, Default)]
enum FakeIpHandle {
    #[default]
    None,
    #[cfg(test)]
    Registry(Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>),
    Backend(crate::server_resolution::ServerResolutionBackend),
}

impl FakeIpHandle {
    fn lookup(&self, ip: IpAddr, now: Instant) -> crate::config_driven_dns::fake_ip::FakeIpReverseLookup {
        match self {
            Self::None => crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp,
            #[cfg(test)]
            Self::Registry(reg) => reg.lookup_ip(ip, now),
            Self::Backend(backend) => backend.fake_ip_registry().map_or(
                crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp,
                |reg| reg.lookup_ip(ip, now),
            ),
        }
    }
}

type InboundPolicyMeta = (Option<Box<str>>, Option<u64>);
type OutboundPolicyMeta = (Option<Box<str>>, Option<u64>, Option<u64>);

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone)]
pub(crate) struct UdpAccessMeta {
    pub(crate) outbound_index: Option<usize>,
    pub(crate) source: Option<SocketAddr>,
    pub(crate) inbound_tag: Box<str>,
    pub(crate) target: Destination,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) audit_tags: Box<[Box<str>]>,
}

/// Immutable ordered router plus Freedom/Blackhole outbound table.
pub struct TcpDispatcher<R, S> {
    router: Option<Router<SharedResolver<R>>>,
    inbound: Option<Arc<InboundIdentity>>,
    resolver: SharedResolver<R>,
    selector: S,
    platform: PlatformNetwork,
    connect_poll_interval: Duration,
    cancellation_bound: Option<Duration>,
    outbounds: Vec<PreparedTcpOutbound>,
    counters: DispatcherCounters,
    streams: StreamBudget,
    stats: Option<Arc<crate::stats_runtime::StatsCollector>>,
    groups: Option<Arc<crate::OutboundGroupRegistry>>,
    policy_enforcer: Option<Arc<crate::PolicyEnforcer>>,
    log_runtime: Option<Arc<crate::LogRuntime>>,
    event_bus: Option<Arc<crate::EventBus>>,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    fake_ip: FakeIpHandle,
    process_lookup: crate::process_info::ProcessLookupGate,
    inbound_policy_meta: std::collections::BTreeMap<Box<str>, InboundPolicyMeta>,
    outbound_policy_meta: Box<[OutboundPolicyMeta]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    egress_reject_delays: std::sync::Mutex<Vec<(CancellationToken, Instant, Duration)>>,
    #[cfg(feature = "experimental-vless-raw-async")]
    udp_access_meta: std::sync::Mutex<std::collections::VecDeque<(Instant, UdpAccessMeta)>>,
}

impl<R, S> TcpDispatcher<R, S>
where
    R: Resolver,
    S: AddressSelector,
{
    /// Prepare all tags, route references, capabilities, and platform coverage
    /// without performing DNS, creating sockets, or invoking policy callbacks.
    ///
    /// # Errors
    ///
    /// Returns a stable index/feature/coverage category before side effects.
    pub fn from_plans(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        connect_poll_interval: Duration,
    ) -> Result<Self, TcpDispatcherBuildError> {
        let (dispatcher, slots) = Self::from_plans_inner(
            outbounds,
            routing,
            resolver,
            selector,
            platform,
            connect_poll_interval,
            false,
        )?;
        debug_assert!(slots.is_empty());
        Ok(dispatcher)
    }

    pub(crate) fn from_plans_with_vless_slots(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        connect_poll_interval: Duration,
    ) -> Result<(Self, Vec<TcpDispatcherVlessSlot>), TcpDispatcherBuildError> {
        Self::from_plans_inner(
            outbounds,
            routing,
            resolver,
            selector,
            platform,
            connect_poll_interval,
            true,
        )
    }

    fn from_plans_inner(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        connect_poll_interval: Duration,
        allow_vless: bool,
    ) -> Result<(Self, Vec<TcpDispatcherVlessSlot>), TcpDispatcherBuildError> {
        if outbounds.is_empty() {
            return Err(TcpDispatcherBuildError::NoOutbounds);
        }
        if connect_poll_interval.is_zero() {
            return Err(TcpDispatcherBuildError::ZeroConnectPollInterval);
        }

        let mut prepared = Vec::with_capacity(outbounds.len());
        let mut vless_slots = Vec::new();
        let mut needs_freedom = false;
        for (outbound_index, outbound) in outbounds.iter().enumerate() {
            if outbound.tag().is_empty() {
                return Err(TcpDispatcherBuildError::EmptyOutboundTag { outbound_index });
            }
            if let Some(first_index) =
                prepared.iter().position(|candidate: &PreparedTcpOutbound| {
                    candidate.tag.as_ref() == outbound.tag()
                })
            {
                return Err(TcpDispatcherBuildError::DuplicateOutboundTag {
                    first_index,
                    duplicate_index: outbound_index,
                });
            }
            let (kind, vless_slot) = prepare_handler(outbound, outbound_index, allow_vless)?;
            needs_freedom |= matches!(&kind, PreparedTcpOutboundKind::Freedom { .. });
            if let Some(slot) = vless_slot {
                vless_slots.push(slot);
            }
            prepared.push(PreparedTcpOutbound {
                tag: outbound.tag().to_owned().into_boxed_str(),
                kind,
            });
        }

        if let Some(routing) = routing {
            for (rule_index, rule) in routing.rules().iter().enumerate() {
                if !prepared
                    .iter()
                    .any(|outbound| outbound.tag.as_ref() == rule.outbound_tag())
                {
                    return Err(TcpDispatcherBuildError::UnknownRouteOutbound { rule_index });
                }
            }
        }
        if needs_freedom {
            platform
                .validate_coverage(&[PlatformNetworkPurpose::FreedomTcp])
                .map_err(TcpDispatcherBuildError::PlatformCoverage)?;
        }

        let resolver = SharedResolver::new(resolver);
        let router = routing.map(|routing| routing.build_router(resolver.clone()));
        let process_lookup = crate::process_info::ProcessLookupGate::from_routing(routing);
        Ok((
            Self {
                router,
                inbound: None,
                resolver,
                selector,
                platform,
                connect_poll_interval,
                cancellation_bound: None,
                outbounds: prepared,
                counters: DispatcherCounters::default(),
                streams: StreamBudget::default(),
                stats: None,
                groups: None,
                policy_enforcer: None,
                log_runtime: None,
                event_bus: None,
                ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
                fake_ip: FakeIpHandle::None,
                process_lookup,
                inbound_policy_meta: std::collections::BTreeMap::new(),
                outbound_policy_meta: Box::new([]),
                #[cfg(feature = "experimental-vless-raw-async")]
                egress_reject_delays: std::sync::Mutex::new(Vec::new()),
                #[cfg(feature = "experimental-vless-raw-async")]
                udp_access_meta: std::sync::Mutex::new(std::collections::VecDeque::new()),
            },
            vless_slots,
        ))
    }

    #[cfg(test)]
    pub(crate) fn with_fake_ip_registry(
        mut self,
        registry: Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>>,
    ) -> Self {
        self.fake_ip = registry.map_or(FakeIpHandle::None, FakeIpHandle::Registry);
        self
    }

    pub(crate) fn with_fake_ip_backend(
        mut self,
        backend: Option<crate::server_resolution::ServerResolutionBackend>,
    ) -> Self {
        self.fake_ip = backend.map_or(FakeIpHandle::None, FakeIpHandle::Backend);
        self
    }

    pub(crate) fn with_log_runtime(
        mut self,
        log_runtime: Option<Arc<crate::LogRuntime>>,
    ) -> Self {
        self.log_runtime = log_runtime;
        self
    }

    pub(crate) fn with_event_bus(
        mut self,
        event_bus: Option<Arc<crate::EventBus>>,
    ) -> Self {
        self.event_bus = event_bus;
        self
    }

    pub(crate) fn with_ntp_clock(
        mut self,
        ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    ) -> Self {
        self.ntp_clock = ntp_clock;
        self
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn ntp_clock(&self) -> Option<&Arc<crate::ntp_sync::NtpClock>> {
        self.ntp_clock.as_ref()
    }

    pub(crate) fn with_policy_enforcer(
        mut self,
        config: &weneed_config_adapter::CoreConfigPlan,
        enforcer: Arc<crate::PolicyEnforcer>,
    ) -> Self {
        if !config.is_native() {
            return self;
        }
        self.inbound_policy_meta = config
            .inbounds()
            .iter()
            .map(|inbound| {
                (
                    inbound.tag().into(),
                    (
                        inbound.policy().map(Into::into),
                        inbound.handshake_timeout_secs(),
                    ),
                )
            })
            .chain(config.tuns().iter().map(|tun| {
                (tun.tag().into(), (tun.policy().map(Into::into), None))
            }))
            .chain(config.wireguard_endpoints().map(|ep| {
                (ep.tag.clone(), (ep.policy.clone(), None))
            }))
            .collect();
        self.outbound_policy_meta = config
            .outbounds()
            .iter()
            .map(|outbound| {
                (
                    outbound.policy().map(Into::into),
                    outbound.connect_timeout_secs(),
                    outbound
                        .stream()
                        .and_then(weneed_config_adapter::StreamPlan::handshake_timeout_secs),
                )
            })
            .collect();
        self.policy_enforcer = Some(enforcer);
        self
    }

    pub(crate) fn policy_enforcer(&self) -> Option<&Arc<crate::PolicyEnforcer>> {
        self.policy_enforcer.as_ref()
    }

    pub(crate) fn inbound_policy_meta(&self, inbound_tag: Option<&str>) -> (Option<&str>, Option<u64>) {
        inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .map_or((None, None), |(p, hs)| (p.as_deref(), *hs))
    }

    pub(crate) fn outbound_policy_name(&self, outbound_index: Option<usize>) -> Option<&str> {
        outbound_index
            .and_then(|idx| self.outbound_policy_meta.get(idx))
            .and_then(|(p, _, _)| p.as_deref())
    }

    fn outbound_connect_deadline(&self, outbound_index: usize, deadline: Instant) -> Instant {
        let Some(enforcer) = &self.policy_enforcer else {
            return deadline;
        };
        let (policy_name, connect_secs) = self
            .outbound_policy_meta
            .get(outbound_index)
            .map_or((None, None), |(p, c, _)| (p.as_deref(), *c));
        let timeout = enforcer
            .plan()
            .outbound_connect_timeout(policy_name, connect_secs);
        Instant::now()
            .checked_add(timeout)
            .map_or(deadline, |capped| deadline.min(capped))
    }

    pub(crate) fn with_groups(
        mut self,
        groups: Option<Arc<crate::OutboundGroupRegistry>>,
    ) -> Self {
        self.groups = groups;
        self
    }

    pub(crate) fn resolver_clone(&self) -> SharedResolver<R> {
        self.resolver.clone()
    }

    pub(crate) fn with_stream_budget(mut self, streams: StreamBudget) -> Self {
        self.streams = streams;
        self
    }

    pub(crate) fn with_stats(
        mut self,
        stats: Arc<crate::stats_runtime::StatsCollector>,
    ) -> Self {
        self.stats = Some(stats);
        self
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn with_inbound(mut self, inbound: Option<Arc<InboundIdentity>>) -> Self {
        self.inbound = inbound;
        self
    }

    /// Attach the resolver/dispatcher cooperative cancellation contract needed
    /// by a bounded listener owner. The platform-connect poll is included in
    /// the effective maximum.
    ///
    /// # Errors
    ///
    /// Rejects a zero advertised cancellation bound.
    pub fn with_cancellation_bound(
        mut self,
        cancellation_bound: Duration,
    ) -> Result<Self, TcpDispatcherBuildError> {
        if cancellation_bound.is_zero() {
            return Err(TcpDispatcherBuildError::ZeroCancellationBound);
        }
        self.cancellation_bound = Some(cancellation_bound.max(self.connect_poll_interval));
        Ok(self)
    }

    /// Return the optional cooperative cancellation bound.
    #[must_use]
    pub const fn cancellation_bound(&self) -> Option<Duration> {
        self.cancellation_bound
    }

    pub(crate) fn resolve_vless_physical_address(
        &self,
        address: &AddressPlan,
        port: u16,
        resolver: Option<DnsResolverId>,
        cancellation: &CancellationToken,
    ) -> Result<SocketAddr, TcpDispatchError> {
        if cancellation.is_cancelled() {
            return Err(TcpDispatchError::Cancelled);
        }
        let address = match address {
            AddressPlan::Ip(address) => *address,
            AddressPlan::Domain(domain) => {
                let domain = DomainName::new(domain.clone())
                    .map_err(|_| TcpDispatchError::InvalidDestination)?;
                let mut addresses = match resolver {
                    Some(selected) => self.resolver.lookup_named(selected, &domain, ResolveQuery::BOTH),
                    None => self.resolver.lookup(&domain, ResolveQuery::BOTH),
                }
                        .map_err(|error| {
                            if cancellation.is_cancelled() {
                                TcpDispatchError::Cancelled
                            } else {
                                classify_resolve_error(&error)
                            }
                        })?;
                addresses.dedup();
                if addresses.is_empty() {
                    return Err(TcpDispatchError::DnsNoAddress);
                }
                let index = self.selector.select(&addresses);
                addresses
                    .get(index)
                    .copied()
                    .ok_or(TcpDispatchError::DnsContract)?
            }
        };
        if cancellation.is_cancelled() {
            return Err(TcpDispatchError::Cancelled);
        }
        Ok(SocketAddr::new(address, port))
    }
}

impl<R, S> fmt::Debug for TcpDispatcher<R, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpDispatcher")
            .field("outbound_count", &self.outbounds.len())
            .field("has_router", &self.router.is_some())
            .field("report", &self.counters.snapshot())
            .finish_non_exhaustive()
    }
}

fn prepare_freedom_handler(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
    allow_vless: bool,
    plan: &FreedomOutboundPlan,
) -> Result<(PreparedTcpOutboundKind, Option<TcpDispatcherVlessSlot>), TcpDispatcherBuildError> {
    if !allow_vless && plan.proxy_protocol() > 0 {
        return Err(unsupported(outbound_index, "freedom.proxyProtocol"));
    }
    if outbound.stream().is_some() {
        return Err(unsupported(outbound_index, "streamSettings"));
    }
    if plan.user_level() != 0 {
        return Err(unsupported(outbound_index, "freedom.userLevel"));
    }
    let source = match outbound.send_through() {
        None => None,
        Some(send_through) => {
            if send_through.prefix().is_some() {
                return Err(unsupported(outbound_index, "sendThrough.prefix"));
            }
            match send_through.address() {
                SendThroughAddressPlan::Ip(address) => Some(*address),
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => {
                    return Err(unsupported(outbound_index, "sendThrough"));
                }
            }
        }
    };
    let dial = outbound.dial_options();
    Ok((
        PreparedTcpOutboundKind::Freedom {
            handler: OutboundHandler::Freedom(map_freedom_strategy(plan.domain_strategy())),
            domain_resolver: plan.domain_resolver(),
            dial_sources: plan.dial_sources(),
            source,
            egress: outbound.egress_filter().cloned(),
            ip_strategy: dial.ip_strategy,
            interleave: dial.happy_eyeballs.map_or(1, |(_, _, il, _)| il.max(1)),
        },
        None,
    ))
}

fn prepare_vless_family_slot(
    protocol: &OutboundProtocolPlan,
    outbound_index: usize,
) -> (PreparedTcpOutboundKind, Option<TcpDispatcherVlessSlot>) {
    let endpoint = Arc::new(OnceLock::new());
    let physical_resolver = match protocol {
        OutboundProtocolPlan::Vless(vless) => vless.physical_resolver(),
        OutboundProtocolPlan::Hysteria2(hy2) => hy2.domain_resolver(),
        OutboundProtocolPlan::Tuic(tuic) => tuic.domain_resolver(),
        _ => None,
    };
    (
        PreparedTcpOutboundKind::Vless {
            endpoint: Arc::clone(&endpoint),
        },
        Some(TcpDispatcherVlessSlot {
            outbound_index,
            physical_resolver,
            endpoint,
        }),
    )
}

fn prepare_handler(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
    allow_vless: bool,
) -> Result<(PreparedTcpOutboundKind, Option<TcpDispatcherVlessSlot>), TcpDispatcherBuildError> {
    if outbound.target_strategy() != DomainStrategyPlan::AsIs {
        return Err(unsupported(outbound_index, "targetStrategy"));
    }
    if outbound
        .mux()
        .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
    {
        return Err(unsupported(outbound_index, "mux"));
    }
    match outbound.protocol() {
        OutboundProtocolPlan::Freedom(plan) => {
            prepare_freedom_handler(outbound, outbound_index, allow_vless, plan)
        }
        OutboundProtocolPlan::Blackhole => {
            if outbound.send_through().is_some() {
                return Err(unsupported(outbound_index, "sendThrough"));
            }
            if outbound.stream().is_some() {
                return Err(unsupported(outbound_index, "streamSettings"));
            }
            Ok((PreparedTcpOutboundKind::Blackhole, None))
        }
        protocol @ (OutboundProtocolPlan::Vless(_)
        | OutboundProtocolPlan::AnyTls(_)
        | OutboundProtocolPlan::Hysteria2(_)
        | OutboundProtocolPlan::Tuic(_))
            if allow_vless =>
        {
            Ok(prepare_vless_family_slot(protocol, outbound_index))
        }
        OutboundProtocolPlan::Vless(_)
        | OutboundProtocolPlan::AnyTls(_)
        | OutboundProtocolPlan::Hysteria2(_)
        | OutboundProtocolPlan::Tuic(_) => {
            Err(TcpDispatcherBuildError::VlessEndpointUnavailable { outbound_index })
        }
        OutboundProtocolPlan::Trojan(trojan) if allow_vless => {
            let slot = trojan.native().map(|native| TcpDispatcherVlessSlot {
                outbound_index,
                physical_resolver: native.physical_resolver(),
                endpoint: Arc::new(OnceLock::new()),
            });
            Ok((PreparedTcpOutboundKind::Trojan, slot))
        }
        OutboundProtocolPlan::Trojan(_) => Err(unsupported(outbound_index, "trojan")),
        OutboundProtocolPlan::Shadowsocks(ss) if allow_vless => Ok((
            PreparedTcpOutboundKind::Proxy,
            Some(TcpDispatcherVlessSlot {
                outbound_index,
                physical_resolver: ss.physical_resolver(),
                endpoint: Arc::new(OnceLock::new()),
            }),
        )),
        OutboundProtocolPlan::Shadowsocks(_) => Err(unsupported(outbound_index, "shadowsocks")),
        OutboundProtocolPlan::Vmess(vmess) if allow_vless => Ok((
            PreparedTcpOutboundKind::Vmess,
            Some(TcpDispatcherVlessSlot {
                outbound_index,
                physical_resolver: vmess
                    .native()
                    .and_then(weneed_config_adapter::NativeVmessOutboundPlan::physical_resolver),
                endpoint: Arc::new(OnceLock::new()),
            }),
        )),
        OutboundProtocolPlan::Vmess(_) => {
            Err(TcpDispatcherBuildError::VmessEndpointUnavailable { outbound_index })
        }
        OutboundProtocolPlan::Http(_)
        | OutboundProtocolPlan::Socks(_)
        | OutboundProtocolPlan::VlessReverse(_)
        | OutboundProtocolPlan::Wireguard(_)
            if allow_vless =>
        {
            Ok((PreparedTcpOutboundKind::Proxy, None))
        }
        OutboundProtocolPlan::Http(_) => Err(unsupported(outbound_index, "http")),
        OutboundProtocolPlan::Socks(_) => Err(unsupported(outbound_index, "socks")),
        OutboundProtocolPlan::VlessReverse(_) => Err(unsupported(outbound_index, "vlessReverse")),
        OutboundProtocolPlan::Wireguard(_) => Err(unsupported(outbound_index, "wireguard")),
        OutboundProtocolPlan::Group(_) => Ok((PreparedTcpOutboundKind::Group, None)),
    }
}

const fn unsupported(outbound_index: usize, feature: &'static str) -> TcpDispatcherBuildError {
    TcpDispatcherBuildError::UnsupportedOutboundFeature {
        outbound_index,
        feature,
    }
}

pub(crate) fn destination(
    host: SocksConnectHost,
    port: u16,
) -> Result<Destination, TcpDispatchError> {
    let host = match host {
        SocksConnectHost::Ip(address) => Host::Ip(address),
        SocksConnectHost::Domain(domain) => {
            let text = str::from_utf8(&domain).map_err(|_| TcpDispatchError::InvalidDestination)?;
            Host::Domain(
                DomainName::new(text.to_owned())
                    .map_err(|_| TcpDispatchError::InvalidDestination)?,
            )
        }
    };
    Ok(Destination::new(Network::Tcp, host, port))
}

fn classify_route_error(error: &RouteError) -> TcpDispatchError {
    match error {
        RouteError::Rejected => TcpDispatchError::RouteRejected,
        RouteError::DnsIntercept => TcpDispatchError::DnsIntercept,
        RouteError::InvalidDestination(_) => TcpDispatchError::InvalidDestination,
        RouteError::ResolutionFailed(ResolveError::Cancelled) => TcpDispatchError::Cancelled,
        RouteError::ResolutionFailed(_) => TcpDispatchError::RouteDns,
        RouteError::InvalidPortRange { .. }
        | RouteError::InvalidIpPrefix { .. }
        | RouteError::InvalidDomainPattern(_)
        | RouteError::EmptyOutboundTag
        | RouteError::EmptyRuleTag
        | RouteError::EmptyConditions => TcpDispatchError::Internal,
    }
}

fn classify_outbound_error(error: OutboundError) -> TcpDispatchError {
    match error {
        OutboundError::ResolutionExhausted(errors) => {
            if errors
                .iter()
                .any(|error| matches!(error, ResolveError::Cancelled))
            {
                TcpDispatchError::Cancelled
            } else if errors
                .iter()
                .all(|error| matches!(error, ResolveError::EmptyResponse))
            {
                TcpDispatchError::DnsNoAddress
            } else {
                TcpDispatchError::DnsFailure
            }
        }
        OutboundError::InvalidSelection { .. } => TcpDispatchError::DnsContract,
        OutboundError::Dial(error) if error.is_cancelled() => TcpDispatchError::Cancelled,
        OutboundError::Dial(_) => TcpDispatchError::Internal,
    }
}

const fn classify_resolve_error(error: &ResolveError) -> TcpDispatchError {
    match error {
        ResolveError::EmptyResponse => TcpDispatchError::DnsNoAddress,
        ResolveError::UnexpectedFamily { .. } => TcpDispatchError::DnsContract,
        ResolveError::Cancelled => TcpDispatchError::Cancelled,
        ResolveError::Failed(_) => TcpDispatchError::DnsFailure,
    }
}

const fn classify_platform_error(error: PlatformNetworkError) -> TcpDispatchError {
    match error {
        PlatformNetworkError::Cancelled => TcpDispatchError::Cancelled,
        PlatformNetworkError::DeadlineExceeded => TcpDispatchError::DeadlineExceeded,
        error => TcpDispatchError::Platform(error),
    }
}

pub(crate) const fn retryable_address_failure(error: TcpDispatchError) -> bool {
    matches!(
        error,
        TcpDispatchError::Platform(PlatformNetworkError::Connect { .. })
            | TcpDispatchError::DeadlineExceeded
    )
}

pub(crate) const fn classify_vless_error(error: VlessXhttpClientSessionError) -> TcpDispatchError {
    match error {
        VlessXhttpClientSessionError::Cancelled => TcpDispatchError::Cancelled,
        VlessXhttpClientSessionError::DeadlineExceeded => TcpDispatchError::DeadlineExceeded,
        VlessXhttpClientSessionError::Transport
        | VlessXhttpClientSessionError::Vless
        | VlessXhttpClientSessionError::Internal => TcpDispatchError::VlessEstablishment,
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/tcp_dispatcher_tests.rs"]
mod tests;
