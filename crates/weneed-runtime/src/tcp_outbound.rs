// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound connection preparation, pool publication and endpoint shutdown.
#[cfg(all(feature = "transport-xhttp", feature = "tun-tcp"))]
pub(crate) mod packet_relay;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) mod raw;

use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, NativeXhttpPlan, OutboundHandlerPlan, OutboundProtocolPlan,
    StreamSecurityPlan, VlessFlow, VlessOutboundEncryptionPlan, XhttpHttpVersion, XhttpPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, DnsResolverId, Resolver};

use crate::core_host::{
    CoreHostPolicy, CorePrepareError, CoreStartFailure, CoreVlessClientConfig,
    CoreVlessEndpointPrepareFailure, CoreVlessEndpointStartFailure,
};
#[cfg(feature = "experimental-h1-async-client")]
use crate::tcp_dispatcher::CoreH1AckQualification;
use crate::tcp_dispatcher::TcpDispatcherVlessSlot;
use crate::{
    PlatformNetwork, TcpDispatchError, TcpDispatcher, VlessXhttpClientEndpoint,
    VlessXhttpClientEndpointBuildError, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, VlessXhttpClientEndpointReport, VlessXhttpH1ClientEndpoint,
    VlessXhttpH1ClientEndpointPlan, VlessXhttpH1ClientEndpointReport,
};

pub(crate) fn prepare_vless_endpoint_plans(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    core_policy: CoreHostPolicy,
    client: Option<&CoreVlessClientConfig>,
) -> Result<Vec<(usize, CoreVlessEndpointPlan)>, CorePrepareError> {
    let has_vless = config
        .outbounds()
        .iter()
        .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Vless(_)));
    if has_vless && client.is_none() {
        return Err(CorePrepareError::VlessClientConfigUnavailable);
    }
    let Some(client) = client else {
        return Ok(Vec::new());
    };
    let endpoint_policy = client.endpoint_policy();
    validate_vless_endpoint_policy(endpoint_policy, core_policy)?;

    let mut plans = Vec::new();
    for (outbound_index, outbound) in config.outbounds().iter().enumerate() {
        if matches!(outbound.protocol(), OutboundProtocolPlan::Vless(_)) {
            let plan = prepare_vless_endpoint_plan(outbound, platform, endpoint_policy).map_err(
                |failure| CorePrepareError::VlessEndpoint {
                    outbound_index,
                    failure,
                },
            )?;
            plans.push((outbound_index, plan));
        }
    }
    Ok(plans)
}

fn validate_vless_endpoint_policy(
    endpoint_policy: VlessXhttpClientEndpointPolicy,
    core_policy: CoreHostPolicy,
) -> Result<(), CorePrepareError> {
    let cancellation_bound = endpoint_policy
        .io_poll_interval()
        .max(endpoint_policy.reality().cancellation_poll());
    if cancellation_bound > core_policy.listener().shutdown_timeout() {
        return Err(CorePrepareError::VlessCancellationExceedsListener);
    }
    if endpoint_policy.shutdown_timeout() > core_policy.shutdown_timeout() {
        return Err(CorePrepareError::VlessShutdownExceedsCore);
    }
    Ok(())
}

fn prepare_vless_endpoint_plan(
    outbound: &OutboundHandlerPlan,
    platform: &PlatformNetwork,
    endpoint_policy: VlessXhttpClientEndpointPolicy,
) -> Result<CoreVlessEndpointPlan, CoreVlessEndpointPrepareFailure> {
    let OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        return Err(CoreVlessEndpointPrepareFailure::Capability);
    };
    let use_h1 = outbound.stream().is_some_and(|stream| {
        if let Some(NativeXhttpPlan::Outbound { version, .. }) =
            stream.xhttp().and_then(XhttpPlan::native)
        {
            return version == XhttpHttpVersion::H1;
        }
        match stream.security() {
            StreamSecurityPlan::None => true,
            StreamSecurityPlan::Tls(plan) => {
                matches!(plan.alpn(), [alpn] if alpn.as_ref() == "http/1.1")
            }
            StreamSecurityPlan::Reality(_) => false,
        }
    });
    let plan = if use_h1 {
        if vless.user().flow() != VlessFlow::None
            || !matches!(vless.user().encryption(), VlessOutboundEncryptionPlan::None)
        {
            return Err(CoreVlessEndpointPrepareFailure::Capability);
        }
        VlessXhttpH1ClientEndpointPlan::from_outbound_with_xmux_pool(
            outbound,
            platform.clone(),
            endpoint_policy.h2_header_timeout(),
            endpoint_policy.io_poll_interval(),
        )
        .and_then(VlessXhttpH1ClientEndpointPlan::prepare_native_tls)
        .map(|plan| CoreVlessEndpointPlan::PlainH1(Box::new(plan.without_uplink_ack())))
    } else {
        VlessXhttpClientEndpointPlan::from_outbound(outbound, platform.clone(), endpoint_policy)
            .and_then(VlessXhttpClientEndpointPlan::prepare_native_tls)
            .map(|plan| CoreVlessEndpointPlan::RealityH2(Box::new(plan.without_uplink_ack())))
    };
    plan.map_err(|error| classify_vless_prepare_error(&error))
}

pub(crate) fn classify_vless_prepare_error(
    error: &VlessXhttpClientEndpointBuildError,
) -> CoreVlessEndpointPrepareFailure {
    match error {
        VlessXhttpClientEndpointBuildError::ZeroDuration { .. }
        | VlessXhttpClientEndpointBuildError::DurationOverflow { .. } => {
            CoreVlessEndpointPrepareFailure::Policy
        }
        VlessXhttpClientEndpointBuildError::WrongProtocol
        | VlessXhttpClientEndpointBuildError::UnsupportedFeature { .. }
        | VlessXhttpClientEndpointBuildError::MissingStream
        | VlessXhttpClientEndpointBuildError::RealityServerRole
        | VlessXhttpClientEndpointBuildError::Tls(_)
        | VlessXhttpClientEndpointBuildError::TlsServerName(_) => {
            CoreVlessEndpointPrepareFailure::Capability
        }
        VlessXhttpClientEndpointBuildError::PlatformCoverage(_) => {
            CoreVlessEndpointPrepareFailure::PlatformCoverage
        }
        VlessXhttpClientEndpointBuildError::Vless(_) => CoreVlessEndpointPrepareFailure::Vless,
        VlessXhttpClientEndpointBuildError::Request(_) => CoreVlessEndpointPrepareFailure::Request,
        VlessXhttpClientEndpointBuildError::Reality(_) => CoreVlessEndpointPrepareFailure::Reality,
        VlessXhttpClientEndpointBuildError::Xmux(_) => CoreVlessEndpointPrepareFailure::Xmux,
        VlessXhttpClientEndpointBuildError::H1SecurityMismatch { .. }
        | VlessXhttpClientEndpointBuildError::PhysicalPortMismatch
        | VlessXhttpClientEndpointBuildError::PhysicalAddressMismatch
        | VlessXhttpClientEndpointBuildError::SourceFamilyMismatch => {
            CoreVlessEndpointPrepareFailure::Internal
        }
    }
}

pub(crate) enum CoreVlessEndpointPlan {
    RealityH2(Box<VlessXhttpClientEndpointPlan>),
    PlainH1(Box<VlessXhttpH1ClientEndpointPlan>),
}

impl CoreVlessEndpointPlan {
    fn server_address(&self) -> &AddressPlan {
        match self {
            Self::RealityH2(plan) => plan.server_address(),
            Self::PlainH1(plan) => plan.server_address(),
        }
    }

    fn server_port(&self) -> u16 {
        match self {
            Self::RealityH2(plan) => plan.server_port(),
            Self::PlainH1(plan) => plan.server_port(),
        }
    }

    fn download_target(&self) -> Option<(&AddressPlan, u16, Option<DnsResolverId>)> {
        match self {
            Self::RealityH2(plan) => plan.download_target(),
            Self::PlainH1(_) => None,
        }
    }

    pub(crate) fn spawn(
        self,
        address: SocketAddr,
        download: Option<SocketAddr>,
        client: &CoreVlessClientConfig,
    ) -> Result<CoreVlessEndpoint, VlessXhttpClientEndpointBuildError> {
        match self {
            Self::RealityH2(plan) => plan
                .spawn_with_download(
                    address,
                    download,
                    client.client_version(),
                    Arc::clone(client.crypto_provider()),
                    Arc::clone(client.fallback_verifier()),
                )
                .map(|endpoint| CoreVlessEndpoint::RealityH2(Arc::new(endpoint))),
            Self::PlainH1(plan) => plan
                .spawn_configured(
                    address,
                    client.client_version(),
                    Arc::clone(client.crypto_provider()),
                    Arc::clone(client.fallback_verifier()),
                )
                .map(|endpoint| CoreVlessEndpoint::PlainH1(Arc::new(endpoint))),
        }
    }
}

pub(crate) struct PreparedCoreVlessEndpoint {
    outbound_index: usize,
    plan: CoreVlessEndpointPlan,
    slot: TcpDispatcherVlessSlot,
}

pub(crate) fn pair_vless_plans(
    plans: Vec<(usize, CoreVlessEndpointPlan)>,
    slots: Vec<TcpDispatcherVlessSlot>,
) -> Result<Vec<PreparedCoreVlessEndpoint>, CorePrepareError> {
    if plans.len() != slots.len() {
        let outbound_index = plans
            .get(slots.len())
            .map(|entry| entry.0)
            .or_else(|| {
                slots
                    .get(plans.len())
                    .map(TcpDispatcherVlessSlot::outbound_index)
            })
            .unwrap_or(0);
        return Err(CorePrepareError::VlessEndpoint {
            outbound_index,
            failure: CoreVlessEndpointPrepareFailure::Internal,
        });
    }
    plans
        .into_iter()
        .zip(slots)
        .map(|((outbound_index, plan), slot)| {
            if outbound_index != slot.outbound_index() {
                return Err(CorePrepareError::VlessEndpoint {
                    outbound_index,
                    failure: CoreVlessEndpointPrepareFailure::Internal,
                });
            }
            Ok(PreparedCoreVlessEndpoint {
                outbound_index,
                plan,
                slot,
            })
        })
        .collect()
}

pub(crate) trait CoreOutboundStarter: Send + Sync {
    fn start(
        self: Box<Self>,
        cancellation: &CancellationToken,
        owned: &mut Vec<CoreVlessEndpointOwner>,
    ) -> Result<(), CoreStartFailure>;
}

pub(crate) struct CoreTcpOutboundStarter<R, S> {
    pub(crate) dispatcher: Arc<TcpDispatcher<R, S>>,
    pub(crate) endpoints: Vec<PreparedCoreVlessEndpoint>,
    pub(crate) client: Option<CoreVlessClientConfig>,
}

#[cfg(feature = "transport-xhttp")]
pub(crate) fn prepare_tcp_subset<R, S>(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    policy: CoreHostPolicy,
    client: &CoreVlessClientConfig,
    dispatcher: Arc<TcpDispatcher<R, S>>,
    slots: &std::collections::BTreeMap<usize, TcpDispatcherVlessSlot>,
) -> Result<Box<dyn CoreOutboundStarter>, CorePrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let endpoint_policy = client.endpoint_policy();
    validate_vless_endpoint_policy(endpoint_policy, policy)?;
    let mut endpoints = Vec::with_capacity(slots.len());
    for (&outbound_index, slot) in slots {
        let Some(outbound) = config.outbounds().get(outbound_index) else {
            return Err(CorePrepareError::VlessEndpoint {
                outbound_index,
                failure: CoreVlessEndpointPrepareFailure::Internal,
            });
        };
        let plan = prepare_vless_endpoint_plan(outbound, platform, endpoint_policy).map_err(
            |failure| CorePrepareError::VlessEndpoint {
                outbound_index,
                failure,
            },
        )?;
        endpoints.push(PreparedCoreVlessEndpoint {
            outbound_index,
            plan,
            slot: slot.clone(),
        });
    }
    Ok(Box::new(CoreTcpOutboundStarter {
        dispatcher,
        endpoints,
        client: Some(client.clone()),
    }))
}

impl<R, S> CoreOutboundStarter for CoreTcpOutboundStarter<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn start(
        self: Box<Self>,
        cancellation: &CancellationToken,
        owned: &mut Vec<CoreVlessEndpointOwner>,
    ) -> Result<(), CoreStartFailure> {
        let Self {
            dispatcher,
            endpoints,
            client,
        } = *self;
        let Some(first_outbound_index) = endpoints.first().map(|endpoint| endpoint.outbound_index)
        else {
            return Ok(());
        };
        let client = client.ok_or(CoreStartFailure::VlessEndpoint {
            outbound_index: first_outbound_index,
            failure: CoreVlessEndpointStartFailure::Internal,
        })?;
        #[cfg(feature = "experimental-h1-async-client")]
        let h1_qualification = client
            .h1_ack_qualification()
            .cloned()
            .map(|run| Arc::new(CoreH1AckQualification::new(run)));
        for prepared in endpoints {
            if cancellation.is_cancelled() {
                return Err(CoreStartFailure::Cancelled);
            }
            let resolve = |address: &AddressPlan, port: u16, resolver: Option<DnsResolverId>| {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    dispatcher.resolve_vless_physical_address(address, port, resolver, cancellation)
                }))
                .map_err(|_| CoreStartFailure::VlessEndpoint {
                    outbound_index: prepared.outbound_index,
                    failure: CoreVlessEndpointStartFailure::Internal,
                })?;
                result.map_err(|error| {
                    if error == TcpDispatchError::Cancelled {
                        CoreStartFailure::Cancelled
                    } else {
                        CoreStartFailure::VlessEndpoint {
                            outbound_index: prepared.outbound_index,
                            failure: CoreVlessEndpointStartFailure::Resolution(error),
                        }
                    }
                })
            };
            let physical_address = resolve(
                prepared.plan.server_address(),
                prepared.plan.server_port(),
                prepared.slot.physical_resolver(),
            )?;
            let download = prepared
                .plan
                .download_target()
                .map(|(address, port, resolver)| resolve(address, port, resolver))
                .transpose()?;
            let endpoint = prepared
                .plan
                .spawn(physical_address, download, &client)
                .map_err(|_| CoreStartFailure::VlessEndpoint {
                    outbound_index: prepared.outbound_index,
                    failure: CoreVlessEndpointStartFailure::Construction,
                })?;
            #[cfg(all(
                feature = "experimental-h1-async-client",
                not(all(test, feature = "experimental-h2-async"))
            ))]
            let installed = endpoint
                .install_with_h1_ack_qualification(&prepared.slot, h1_qualification.clone());
            #[cfg(not(any(
                feature = "experimental-h1-async-client",
                all(test, feature = "experimental-h2-async")
            )))]
            let installed = endpoint.install(&prepared.slot);
            #[cfg(all(test, feature = "experimental-h2-async"))]
            let installed = endpoint.install_with_ack_qualifications(
                &prepared.slot,
                client.h2_ack_qualification().cloned(),
                #[cfg(feature = "experimental-h1-async-client")]
                h1_qualification.clone(),
            );
            if installed.is_err() {
                let _ignored = endpoint.shutdown();
                return Err(CoreStartFailure::VlessEndpoint {
                    outbound_index: prepared.outbound_index,
                    failure: CoreVlessEndpointStartFailure::Install,
                });
            }
            owned.push(CoreVlessEndpointOwner {
                outbound_index: prepared.outbound_index,
                endpoint,
            });
        }
        Ok(())
    }
}

pub(crate) struct CoreVlessEndpointOwner {
    pub(crate) outbound_index: usize,
    pub(crate) endpoint: CoreVlessEndpoint,
}

pub(crate) enum CoreVlessEndpoint {
    RealityH2(Arc<VlessXhttpClientEndpoint>),
    PlainH1(Arc<VlessXhttpH1ClientEndpoint>),
}

pub(crate) enum CoreVlessShutdownReport {
    RealityH2(Arc<VlessXhttpClientEndpointReport>),
    PlainH1(VlessXhttpH1ClientEndpointReport),
}

#[cfg(all(feature = "transport-xhttp", feature = "tun-tcp"))]
#[derive(Default)]
pub(crate) struct TcpOutboundPools(Vec<CoreVlessEndpointOwner>);

#[cfg(all(feature = "transport-xhttp", feature = "tun-tcp"))]
impl TcpOutboundPools {
    pub(crate) fn start(
        starter: Box<dyn CoreOutboundStarter>,
        cancellation: &CancellationToken,
    ) -> Result<Self, CoreStartFailure> {
        let mut pools = Self::default();
        starter.start(cancellation, &mut pools.0)?;
        Ok(pools)
    }

    pub(crate) fn finish(mut self) -> bool {
        self.drain()
    }

    fn drain(&mut self) -> bool {
        let mut clean = true;
        while let Some(owner) = self.0.pop() {
            let report = catch_unwind(AssertUnwindSafe(|| owner.endpoint.shutdown()));
            clean &= match report {
                Ok(CoreVlessShutdownReport::RealityH2(report)) => {
                    report.worker_join_error().is_none() && report.parent_workers_remaining() == 0
                }
                Ok(CoreVlessShutdownReport::PlainH1(report)) => {
                    report.parent_pools_observed() == report.parent_pools_closed()
                        && report.live_connections() == 0
                        && report.live_requests() == 0
                        && report.pool_shutdown_overruns() == 0
                }
                Err(_) => false,
            };
        }
        clean
    }
}

#[cfg(all(feature = "transport-xhttp", feature = "tun-tcp"))]
impl Drop for TcpOutboundPools {
    fn drop(&mut self) {
        self.drain();
    }
}

impl CoreVlessEndpoint {
    fn install(&self, slot: &TcpDispatcherVlessSlot) -> Result<(), ()> {
        match self {
            Self::RealityH2(endpoint) => slot.install(Arc::clone(endpoint)),
            Self::PlainH1(endpoint) => slot.install_h1(Arc::clone(endpoint)),
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    fn install_with_h1_ack_qualification(
        &self,
        slot: &TcpDispatcherVlessSlot,
        qualification: Option<Arc<CoreH1AckQualification>>,
    ) -> Result<(), ()> {
        match self {
            Self::PlainH1(endpoint) => {
                slot.install_h1_with_ack_qualification(Arc::clone(endpoint), qualification)
            }
            Self::RealityH2(_) => self.install(slot),
        }
    }

    #[cfg(all(test, feature = "experimental-h2-async"))]
    fn install_with_ack_qualifications(
        &self,
        slot: &TcpDispatcherVlessSlot,
        h2: Option<crate::H2AckQualification>,
        #[cfg(feature = "experimental-h1-async-client")] h1: Option<Arc<CoreH1AckQualification>>,
    ) -> Result<(), ()> {
        match self {
            Self::RealityH2(endpoint) => {
                if h2.is_none() {
                    return self.install(slot);
                }
                slot.install_with_h2_ack_qualification(Arc::clone(endpoint), h2)
            }
            Self::PlainH1(_) => {
                #[cfg(feature = "experimental-h1-async-client")]
                {
                    self.install_with_h1_ack_qualification(slot, h1)
                }
                #[cfg(not(feature = "experimental-h1-async-client"))]
                {
                    self.install(slot)
                }
            }
        }
    }

    pub(crate) fn shutdown(&self) -> CoreVlessShutdownReport {
        match self {
            Self::RealityH2(endpoint) => CoreVlessShutdownReport::RealityH2(endpoint.shutdown()),
            Self::PlainH1(endpoint) => CoreVlessShutdownReport::PlainH1(*endpoint.shutdown()),
        }
    }
}
