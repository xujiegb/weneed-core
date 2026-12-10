// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use crate::dns::parse_dns_object;
use crate::handler::{parse_inbound_handler_object, parse_outbound_handler_object};
use crate::json::{JsonObject, field_path, parse_root};
use crate::routing::parse_routing_object;
use crate::{
    ConfigError, ConfigErrorKind, ConfigWarning, DnsPlan, InboundHandlerPlan, NativeDnsInboundPlan,
    NativeRuleRuntimePlan, NativeStatsPlan, NativeTunPlan, OutboundHandlerPlan, RoutingPlan,
};

/// Side-effect-free configuration plan for Weneed Core.
#[derive(Debug)]
pub struct CoreConfigPlan {
    inbounds: Vec<InboundHandlerPlan>,
    outbounds: Vec<OutboundHandlerPlan>,
    routing: Option<RoutingPlan>,
    dns: Option<DnsPlan>,
    warnings: Vec<ConfigWarning>,
    tuns: Box<[NativeTunPlan]>,
    dns_inbounds: Vec<NativeDnsInboundPlan>,
    rule_sets: Option<NativeRuleRuntimePlan>,
    stats: NativeStatsPlan,
    trust: crate::native::NativeTrustPlan,
    lifecycle: crate::native::NativeLifecyclePlan,
    user_agent: String,
    state: Option<crate::NativeStatePlan>,
    ntp: crate::native::NativeNtpPlan,
    connection_policy: crate::native::NativeConnectionPolicyPlan,
    log: crate::native::NativeLogPlan,
    route_modes: Option<Arc<weneed_routing_core::RouteModeState>>,
    api: crate::native::NativeApiPlan,
    quic: crate::native::NativeQuicGeneralPlan,
    network_namespaces: Box<[crate::native::NativeNetworkNamespacePlan]>,
    system_proxy: Option<crate::native::NativeSystemProxyPlan>,
    certificate_providers: Box<[crate::native::NativeCertificateProviderPlan]>,
    endpoints: Box<[crate::native::NativeEndpointPlan]>,
    limits: GeneralLimits,
    default_outbound_escape: crate::OutboundDialOptions,
}

/// Global QUIC connection buffer budget and RFC 9000 flow-control caps (`general.limits.quic`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeneralQuicLimits {
    pub max_memory_bytes: u64,
    pub receive_window_bytes: u64,
    pub send_window_bytes: u64,
    pub stream_receive_window_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeneralLimits {
    pub max_streams: u32,
    pub max_streams_per_connection: u32,
    pub max_outbound_connections: u32,
    pub max_connections: u32,
    pub max_inbound_connections: u32,
    pub max_connections_per_ip: u32,
    pub max_udp_sessions: u32,
    pub max_udp_destinations_per_session: u32,
    pub max_memory_bytes: u64,
    pub quic: GeneralQuicLimits,
}

impl CoreConfigPlan {
    pub(crate) fn native(
        inbounds: Vec<InboundHandlerPlan>,
        outbounds: Vec<OutboundHandlerPlan>,
        routing: Option<RoutingPlan>,
        dns: DnsPlan,
        warnings: Vec<ConfigWarning>,
        tun: Option<NativeTunPlan>,
        limits: GeneralLimits,
    ) -> Self {
        Self {
            inbounds,
            outbounds,
            routing,
            dns: Some(dns),
            warnings,
            tuns: tun.into_iter().collect::<Vec<_>>().into_boxed_slice(),
            dns_inbounds: Vec::new(),
            rule_sets: None,
            stats: NativeStatsPlan::default(),
            trust: crate::native::NativeTrustPlan::default(),
            lifecycle: crate::native::NativeLifecyclePlan::default(),
            user_agent: crate::native::default_user_agent(),
            state: None,
            ntp: crate::native::NativeNtpPlan::default(),
            connection_policy: crate::native::NativeConnectionPolicyPlan::default(),
            log: crate::native::NativeLogPlan::default(),
            route_modes: None,
            api: crate::native::NativeApiPlan::default(),
            quic: crate::native::NativeQuicGeneralPlan::default(),
            network_namespaces: Box::new([]),
            system_proxy: None,
            certificate_providers: Box::new([]),
            endpoints: Box::new([]),
            limits,
            default_outbound_escape: crate::OutboundDialOptions::default(),
        }
    }

    pub(crate) fn with_default_outbound_escape(
        mut self,
        escape: crate::OutboundDialOptions,
    ) -> Self {
        self.default_outbound_escape = escape;
        self
    }

    /// Category-1 anti-loop escape defaults (`general.defaults.outbound`) for internal direct dials.
    #[must_use]
    pub const fn default_outbound_escape(&self) -> &crate::OutboundDialOptions {
        &self.default_outbound_escape
    }

    pub(crate) fn with_endpoints(
        mut self,
        endpoints: Vec<crate::native::NativeEndpointPlan>,
    ) -> Self {
        self.endpoints = endpoints.into_boxed_slice();
        self
    }

    /// Validated top-level `endpoints` runtime plans.
    #[must_use]
    pub fn endpoints(&self) -> &[crate::native::NativeEndpointPlan] {
        &self.endpoints
    }

    /// Validated `endpoints[type = "wireguard"]` plans.
    pub fn wireguard_endpoints(&self) -> impl Iterator<Item = &Arc<crate::native::NativeWireguardEndpointPlan>> {
        self.endpoints.iter().map(|ep| match ep {
            crate::native::NativeEndpointPlan::Wireguard(plan) => plan,
        })
    }

    pub(crate) fn with_ntp(mut self, ntp: crate::native::NativeNtpPlan) -> Self {
        self.ntp = ntp;
        self
    }

    pub(crate) fn with_connection_policy(
        mut self,
        connection_policy: crate::native::NativeConnectionPolicyPlan,
    ) -> Self {
        self.connection_policy = connection_policy;
        self
    }

    pub(crate) fn with_log(mut self, log: crate::native::NativeLogPlan) -> Self {
        self.log = log;
        self
    }

    pub(crate) fn with_route_modes(
        mut self,
        route_modes: Option<Arc<weneed_routing_core::RouteModeState>>,
    ) -> Self {
        self.route_modes = route_modes;
        self
    }

    pub(crate) fn with_api(mut self, api: crate::native::NativeApiPlan) -> Self {
        self.api = api;
        self
    }

    pub(crate) fn with_quic(mut self, quic: crate::native::NativeQuicGeneralPlan) -> Self {
        self.quic = quic;
        self
    }

    pub(crate) fn with_system_proxy(
        mut self,
        system_proxy: Option<crate::native::NativeSystemProxyPlan>,
    ) -> Self {
        self.system_proxy = system_proxy;
        self
    }

    pub(crate) fn with_certificate_providers(
        mut self,
        providers: Box<[crate::native::NativeCertificateProviderPlan]>,
    ) -> Self {
        self.certificate_providers = providers;
        self
    }

    /// Validated `certificates` provider plans (static, localCa, cloudflareOriginCa, acme).
    #[must_use]
    pub fn certificate_providers(&self) -> &[crate::native::NativeCertificateProviderPlan] {
        &self.certificate_providers
    }

    /// Validated `general.quic` UDP GSO/ECN settings.
    #[must_use]
    pub const fn quic(&self) -> crate::native::NativeQuicGeneralPlan {
        self.quic
    }

    /// Validated `general.limits.quic` global QUIC buffer and window caps.
    #[must_use]
    pub const fn quic_limits(&self) -> GeneralQuicLimits {
        self.limits.quic
    }

    /// Validated `general.systemProxy` plan when enabled.
    #[must_use]
    pub const fn system_proxy(&self) -> Option<&crate::native::NativeSystemProxyPlan> {
        self.system_proxy.as_ref()
    }

    /// Validated `general.api` management plane plan.
    #[must_use]
    pub const fn api(&self) -> &crate::native::NativeApiPlan {
        &self.api
    }

    /// Validated `general.ntp` `SNTPv4` clock synchronization plan.
    #[must_use]
    pub const fn ntp(&self) -> &crate::native::NativeNtpPlan {
        &self.ntp
    }

    /// Validated `general.connectionPolicy` timeouts, limits, and named profiles.
    #[must_use]
    pub const fn connection_policy(&self) -> &crate::native::NativeConnectionPolicyPlan {
        &self.connection_policy
    }

    /// Validated `general.log` channels, masking policies, and outputs.
    #[must_use]
    pub const fn log(&self) -> &crate::native::NativeLogPlan {
        &self.log
    }

    /// Runtime `route.modes` selector state, when configured.
    #[must_use]
    pub const fn route_modes(&self) -> Option<&Arc<weneed_routing_core::RouteModeState>> {
        self.route_modes.as_ref()
    }

    pub(crate) fn with_lifecycle(
        mut self,
        lifecycle: crate::native::NativeLifecyclePlan,
    ) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    pub(crate) fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = user_agent;
        self
    }

    pub(crate) fn with_state(mut self, state: Option<crate::NativeStatePlan>) -> Self {
        self.state = state;
        self
    }

    /// Validated `general.lifecycle` startup and drain timeouts.
    #[must_use]
    pub const fn lifecycle(&self) -> crate::native::NativeLifecyclePlan {
        self.lifecycle
    }

    /// Validated default `User-Agent` header for Core internal HTTP requests.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Validated `general.state` configuration, if persistence is enabled.
    #[must_use]
    pub const fn state(&self) -> Option<&crate::NativeStatePlan> {
        self.state.as_ref()
    }

    pub(crate) fn with_trust(mut self, trust: crate::native::NativeTrustPlan) -> Self {
        self.trust = trust;
        self
    }

    /// Validated `general.trust` default root CA store configuration.
    #[must_use]
    pub const fn trust(&self) -> &crate::native::NativeTrustPlan {
        &self.trust
    }

    pub(crate) fn with_dns_inbounds(mut self, listeners: Vec<NativeDnsInboundPlan>) -> Self {
        self.dns_inbounds = listeners;
        self
    }

    pub(crate) fn with_rule_sets(mut self, rule_sets: Option<NativeRuleRuntimePlan>) -> Self {
        self.rule_sets = rule_sets;
        self
    }

    pub(crate) fn with_stats(mut self, stats: NativeStatsPlan) -> Self {
        self.stats = stats;
        self
    }

    /// Validated `general.stats` metrics/accounting configuration plan.
    #[must_use]
    pub const fn stats(&self) -> &NativeStatsPlan {
        &self.stats
    }

    /// Plain DNS listener plans that submit questions directly to the DNS engine.
    #[must_use]
    pub fn dns_inbounds(&self) -> &[NativeDnsInboundPlan] {
        &self.dns_inbounds
    }

    /// Side-effect-free runtime plans for `local.autoReload` and `remote` rule sets.
    #[must_use]
    pub const fn rule_sets(&self) -> Option<&NativeRuleRuntimePlan> {
        self.rule_sets.as_ref()
    }

    #[must_use]
    pub fn inbounds(&self) -> &[InboundHandlerPlan] {
        &self.inbounds
    }

    #[must_use]
    pub fn outbounds(&self) -> &[OutboundHandlerPlan] {
        &self.outbounds
    }

    #[must_use]
    pub const fn routing(&self) -> Option<&RoutingPlan> {
        self.routing.as_ref()
    }

    #[must_use]
    pub const fn dns(&self) -> Option<&DnsPlan> {
        self.dns.as_ref()
    }

    #[must_use]
    pub fn warnings(&self) -> &[ConfigWarning] {
        &self.warnings
    }

    /// Whether this was compiled from native JSON.
    #[must_use]
    pub fn is_native(&self) -> bool {
        self.dns().is_some_and(|dns| dns.native().is_some())
    }

    pub(crate) fn with_tuns(mut self, tuns: Vec<NativeTunPlan>) -> Self {
        self.tuns = tuns.into_boxed_slice();
        self
    }

    pub(crate) fn with_network_namespaces(
        mut self,
        network_namespaces: Vec<crate::native::NativeNetworkNamespacePlan>,
    ) -> Self {
        self.network_namespaces = network_namespaces.into_boxed_slice();
        self
    }

    #[must_use]
    pub fn network_namespaces(&self) -> &[crate::native::NativeNetworkNamespacePlan] {
        &self.network_namespaces
    }

    #[must_use]
    pub const fn tun(&self) -> Option<&NativeTunPlan> {
        self.tuns.first()
    }

    #[must_use]
    pub const fn tuns(&self) -> &[NativeTunPlan] {
        &self.tuns
    }

    #[must_use]
    pub const fn max_streams_per_connection(&self) -> u32 {
        self.limits.max_streams_per_connection
    }

    /// The instance-wide concurrent application stream limit. Zero is unlimited.
    #[must_use]
    pub const fn max_streams(&self) -> u32 {
        self.limits.max_streams
    }

    #[must_use]
    pub const fn max_outbound_connections(&self) -> u32 {
        self.limits.max_outbound_connections
    }

    #[must_use]
    pub const fn limits(&self) -> GeneralLimits {
        self.limits
    }

    #[must_use]
    pub const fn max_connections(&self) -> u32 {
        self.limits.max_connections
    }

    #[must_use]
    pub const fn max_inbound_connections(&self) -> u32 {
        self.limits.max_inbound_connections
    }

    #[must_use]
    pub const fn max_connections_per_ip(&self) -> u32 {
        self.limits.max_connections_per_ip
    }

    #[must_use]
    pub const fn max_udp_sessions(&self) -> u32 {
        self.limits.max_udp_sessions
    }

    #[must_use]
    pub const fn max_udp_destinations_per_session(&self) -> u32 {
        self.limits.max_udp_destinations_per_session
    }

    #[must_use]
    pub const fn max_memory_bytes(&self) -> u64 {
        self.limits.max_memory_bytes
    }
}

/// Parses the legacy compatibility format into validated plans.
///
/// # Errors
///
/// Rejects malformed nested objects, removed global transports, and every
/// effective top-level module outside the current independent runtime surface.
pub fn parse_core_config_json(input: &str) -> Result<CoreConfigPlan, ConfigError> {
    parse_core_config_object(parse_root(input)?)
}

/// Loads native JSON or the legacy compatibility format used by the CLI.
///
/// # Errors
///
/// Returns a path-aware diagnostic for malformed or unsupported configuration.
pub fn load_core_config_json(input: &str) -> Result<CoreConfigPlan, ConfigError> {
    load_core_config(input, None)
}

/// Loads a CLI document with file-backed rule sets relative to its directory.
///
/// # Errors
/// Returns path-aware diagnostics for unreadable rule sets or invalid configuration.
pub fn load_core_config_json_at(
    input: &str,
    directory: &Path,
) -> Result<CoreConfigPlan, ConfigError> {
    load_core_config(input, Some(directory))
}

fn load_core_config(input: &str, directory: Option<&Path>) -> Result<CoreConfigPlan, ConfigError> {
    let (root, duplicate) = crate::native::strict_json::parse(input)?;
    if [
        "$schema",
        "general",
        "inbound",
        "outbound",
        "endpoints",
        "route",
        "ruleSets",
        "certificates",
    ]
    .iter()
    .any(|key| root.contains_key_ignore_case(key))
    {
        crate::native::compile(root, duplicate, directory)
    } else {
        parse_core_config_object(root)
    }
}

fn parse_core_config_object(mut object: JsonObject) -> Result<CoreConfigPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let transport = object.take("transport")?;
    let routing = take_optional_object(&mut object, "routing")?;
    let dns = take_optional_object(&mut object, "dns")?;
    let inbounds = take_object_array(&mut object, "inbounds")?;
    let outbounds = take_object_array(&mut object, "outbounds")?;

    let unsupported = [
        ("log", object.take("log")?),
        ("policy", object.take("policy")?),
        ("api", object.take("api")?),
        ("metrics", object.take("metrics")?),
        ("stats", object.take("stats")?),
        ("reverse", object.take("reverse")?),
        ("fakeDns", object.take("fakeDns")?),
        ("observatory", object.take("observatory")?),
        ("burstObservatory", object.take("burstObservatory")?),
        ("version", object.take("version")?),
        ("geodata", object.take("geodata")?),
    ];
    object.finish()?;

    reject_global_transport(transport, &source_path)?;
    for (field, value) in unsupported {
        if value.is_some_and(|value| !value.is_null()) {
            return Err(ConfigError::new(
                field_path(&source_path, field),
                ConfigErrorKind::UnsupportedField {
                    field: field.to_owned(),
                },
            ));
        }
    }

    let routing = routing.map(parse_routing_object).transpose()?;
    let dns = dns.map(parse_dns_object).transpose()?;
    let inbounds = inbounds
        .into_iter()
        .map(parse_inbound_handler_object)
        .collect::<Result<Vec<_>, _>>()?;
    let outbounds = outbounds
        .into_iter()
        .map(parse_outbound_handler_object)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(CoreConfigPlan {
        inbounds,
        outbounds,
        routing,
        dns,
        warnings: Vec::new(),
        tuns: Box::new([]),
        dns_inbounds: Vec::new(),
        rule_sets: None,
        stats: NativeStatsPlan::default(),
        trust: crate::native::NativeTrustPlan::default(),
        lifecycle: crate::native::NativeLifecyclePlan::default(),
        user_agent: crate::native::default_user_agent(),
        state: None,
        ntp: crate::native::NativeNtpPlan::default(),
        connection_policy: crate::native::NativeConnectionPolicyPlan::default(),
        log: crate::native::NativeLogPlan::default(),
        route_modes: None,
        api: crate::native::NativeApiPlan::default(),
        quic: crate::native::NativeQuicGeneralPlan::default(),
        network_namespaces: Box::new([]),
        system_proxy: None,
        certificate_providers: Box::new([]),
        endpoints: Box::new([]),
        limits: GeneralLimits::default(),
        default_outbound_escape: crate::OutboundDialOptions::default(),
    })
}

fn take_optional_object(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<JsonObject>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(value) => JsonObject::from_value(value, path).map(Some),
    }
}

fn take_object_array(object: &mut JsonObject, field: &str) -> Result<Vec<JsonObject>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| JsonObject::from_value(value, format!("{path}[{index}]")))
            .collect(),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn reject_global_transport(value: Option<Value>, parent: &str) -> Result<(), ConfigError> {
    let Some(value) = value else {
        return Ok(());
    };
    match value {
        Value::Null => Ok(()),
        Value::Object(fields) if fields.is_empty() => Ok(()),
        Value::Object(_) => Err(ConfigError::new(
            field_path(parent, "transport"),
            ConfigErrorKind::UnsupportedField {
                field: "transport".to_owned(),
            },
        )),
        _ => Err(ConfigError::new(
            field_path(parent, "transport"),
            ConfigErrorKind::WrongType { expected: "object" },
        )),
    }
}

/// Returns `true` when `source` JSON declares at least one `general.networkNamespaces`
/// entry with `"type": "unshare"` so CLI hosts can bootstrap `CLONE_NEWUSER` before spawning threads.
#[must_use]
pub fn config_declares_unshare_netns(source: &str) -> bool {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(source) else {
        return false;
    };
    let Some(Value::Object(general)) = root.get("general") else {
        return false;
    };
    let Some(Value::Array(entries)) = general.get("networkNamespaces") else {
        return false;
    };
    entries.iter().any(|entry| {
        entry
            .as_object()
            .and_then(|obj| obj.get("type"))
            .and_then(Value::as_str)
            == Some("unshare")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainStrategyPlan, OutboundProtocolPlan, RoutingDomainStrategy};

    const ID: &str = "b820ce30-20e4-423e-8647-372a872d614f";

    #[test]
    fn empty_null_and_empty_transport_have_no_components() {
        for source in [
            "{}",
            r#"{"inbounds":null,"outbounds":null,"routing":null,"dns":null,"transport":null}"#,
            r#"{"transport":{}}"#,
        ] {
            let plan = parse_core_config_json(source).unwrap();
            assert!(plan.inbounds().is_empty());
            assert!(plan.outbounds().is_empty());
            assert!(plan.routing().is_none());
            assert!(plan.dns().is_none());
        }
    }

    #[test]
    fn composes_supported_objects_without_reordering_handlers() {
        let plan = parse_core_config_json(&format!(
            r#"{{
                "inbounds":[
                    {{"protocol":"vless","tag":"first","port":443,"settings":{{"clients":[],"decryption":"none"}}}},
                    {{"protocol":"vless","tag":"second","port":8443,"settings":{{"clients":[],"decryption":"none"}}}}
                ],
                "outbounds":[
                    {{"protocol":"vless","tag":"proxy","settings":{{"address":"proxy.example","port":443,"id":"{ID}","encryption":"none"}}}},
                    {{"protocol":"direct","tag":"direct","settings":{{}}}},
                    {{"protocol":"block","tag":"blocked","settings":{{}}}}
                ],
                "routing":{{"domainStrategy":"IPIfNonMatch","rules":[{{"type":"field","outboundTag":"direct","domain":["full:example.com"]}}]}},
                "dns":{{"servers":["1.1.1.1"]}}
            }}"#
        ))
        .unwrap();

        assert_eq!(
            plan.inbounds()
                .iter()
                .map(InboundHandlerPlan::tag)
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert_eq!(
            plan.outbounds()
                .iter()
                .map(OutboundHandlerPlan::tag)
                .collect::<Vec<_>>(),
            ["proxy", "direct", "blocked"]
        );
        assert_eq!(
            plan.routing().unwrap().strategy(),
            RoutingDomainStrategy::IpIfNonMatch
        );
        assert_eq!(plan.dns().unwrap().servers().len(), 1);
        assert!(matches!(
            plan.outbounds()[0].protocol(),
            OutboundProtocolPlan::Vless(_)
        ));
        let OutboundProtocolPlan::Freedom(freedom) = plan.outbounds()[1].protocol() else {
            panic!("direct must select Freedom");
        };
        assert_eq!(freedom.domain_strategy(), DomainStrategyPlan::AsIs);
    }

    #[test]
    fn composes_vmess_without_reordering_outbounds() {
        let plan = parse_core_config_json(&format!(
            r#"{{
                "outbounds":[
                    {{"protocol":"vmess","tag":"vmess-first","settings":{{"address":"vmess.example","port":443,"id":"{ID}","security":"aes-128-gcm"}}}},
                    {{"protocol":"vless","tag":"vless-second","settings":{{"address":"vless.example","port":443,"id":"{ID}","encryption":"none"}}}},
                    {{"protocol":"direct","tag":"direct-third","settings":{{}}}},
                    {{"protocol":"block","tag":"block-fourth","settings":{{}}}}
                ]
            }}"#
        ))
        .unwrap();

        assert_eq!(
            plan.outbounds()
                .iter()
                .map(OutboundHandlerPlan::tag)
                .collect::<Vec<_>>(),
            [
                "vmess-first",
                "vless-second",
                "direct-third",
                "block-fourth"
            ]
        );
        assert!(matches!(
            plan.outbounds()[0].protocol(),
            OutboundProtocolPlan::Vmess(_)
        ));
        assert!(matches!(
            plan.outbounds()[1].protocol(),
            OutboundProtocolPlan::Vless(_)
        ));
        assert!(matches!(
            plan.outbounds()[2].protocol(),
            OutboundProtocolPlan::Freedom(_)
        ));
        assert!(matches!(
            plan.outbounds()[3].protocol(),
            OutboundProtocolPlan::Blackhole
        ));
    }

    #[test]
    fn array_element_errors_retain_their_top_level_index() {
        let error = parse_core_config_json(
            r#"{"inbounds":[{"protocol":"vless","port":443,"settings":{"clients":[],"decryption":"none"}},false]}"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.inbounds[1]");
    }

    #[test]
    fn removed_transport_and_unimplemented_modules_fail_closed() {
        let error = parse_core_config_json(r#"{"transport":{"tcp":{}}}"#).unwrap_err();
        assert_eq!(error.path(), "$.transport");

        for (field, source) in [
            ("log", r#"{"log":{}}"#),
            ("policy", r#"{"policy":{}}"#),
            ("stats", r#"{"stats":{}}"#),
            ("api", r#"{"api":{}}"#),
        ] {
            let error = parse_core_config_json(source).unwrap_err();
            assert_eq!(error.path(), format!("$.{field}"));
        }
    }
}
