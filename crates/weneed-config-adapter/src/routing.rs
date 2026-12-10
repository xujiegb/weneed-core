// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use serde_json::{Map, Value};
use weneed_routing_core::{
    DomainPattern, IpPrefix, Network, PortRange, Resolver, RouteConditions, RouteRule, Router,
    RoutingStrategy,
};

use crate::json::{JsonObject, field_path, parse_root};
use crate::{ConfigError, ConfigErrorKind};

/// Public routing-DNS policy after official JSON compatibility conversion.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RoutingDomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl RoutingDomainStrategy {
    const fn runtime(self) -> RoutingStrategy {
        match self {
            Self::AsIs => RoutingStrategy::AsIs,
            Self::IpIfNonMatch => RoutingStrategy::IpIfNonMatch,
            Self::IpOnDemand => RoutingStrategy::IpOnDemand,
        }
    }
}

/// Implemented destination network condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingNetwork {
    Tcp,
    Udp,
}

impl RoutingNetwork {
    const fn runtime(self) -> Network {
        match self {
            Self::Tcp => Network::Tcp,
            Self::Udp => Network::Udp,
        }
    }
}

/// Implemented official domain rule kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingDomainKind {
    Full,
    Suffix,
    Substring,
}

/// One validated domain condition, preserving its official source value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingDomainPlan {
    kind: RoutingDomainKind,
    value: String,
}

impl RoutingDomainPlan {
    #[must_use]
    pub const fn kind(&self) -> RoutingDomainKind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One validated literal IP or CIDR condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingIpPlan {
    address: IpAddr,
    prefix: u8,
}

impl RoutingIpPlan {
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }
}

/// One inclusive destination-port condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingPortPlan {
    from: u16,
    to: u16,
}

impl RoutingPortPlan {
    #[must_use]
    pub const fn from(self) -> u16 {
        self.from
    }

    #[must_use]
    pub const fn to(self) -> u16 {
        self.to
    }
}

/// One ordered, validated official routing rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingRulePlan {
    outbound_tag: String,
    rule_tag: Option<String>,
    networks: Vec<RoutingNetwork>,
    ports: Vec<RoutingPortPlan>,
    domains: Vec<RoutingDomainPlan>,
    ips: Vec<RoutingIpPlan>,
    runtime_rule: RouteRule,
}

impl RoutingRulePlan {
    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    #[must_use]
    pub fn rule_tag(&self) -> Option<&str> {
        self.rule_tag.as_deref()
    }

    #[must_use]
    pub fn networks(&self) -> &[RoutingNetwork] {
        &self.networks
    }

    #[must_use]
    pub fn ports(&self) -> &[RoutingPortPlan] {
        &self.ports
    }

    #[must_use]
    pub fn domains(&self) -> &[RoutingDomainPlan] {
        &self.domains
    }

    #[must_use]
    pub fn ips(&self) -> &[RoutingIpPlan] {
        &self.ips
    }
}

/// Local process, Android package, and OS user/UID collection policy (`route.findProcess`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FindProcessMode {
    #[default]
    Auto,
    Always,
    Off,
}

/// Validated routing plan with an explicit conversion into the routing core.
#[derive(Clone, Debug, Default)]
pub struct RoutingPlan {
    strategy: RoutingDomainStrategy,
    rules: Vec<RoutingRulePlan>,
    final_outbound: Option<String>,
    native_rules: Option<Vec<weneed_routing_core::NativeRouteRule>>,
    hijacks_dns: bool,
    find_process: FindProcessMode,
    process_static: bool,
    process_live_sets: Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
    route_modes: Option<std::sync::Arc<weneed_routing_core::RouteModeState>>,
}

impl PartialEq for RoutingPlan {
    fn eq(&self, other: &Self) -> bool {
        self.strategy == other.strategy
            && self.rules == other.rules
            && self.final_outbound == other.final_outbound
            && self.native_rules == other.native_rules
            && self.hijacks_dns == other.hijacks_dns
            && self.find_process == other.find_process
            && self.process_static == other.process_static
            && self.process_live_sets == other.process_live_sets
            && self
                .route_modes
                .as_ref()
                .map(|m| (m.modes(), m.default_index()))
                == other
                    .route_modes
                    .as_ref()
                    .map(|m| (m.modes(), m.default_index()))
    }
}

impl Eq for RoutingPlan {}

impl RoutingPlan {
    pub(crate) fn native(
        final_outbound: Option<String>,
        native_rules: Vec<weneed_routing_core::NativeRouteRule>,
        hijacks_dns: bool,
    ) -> Self {
        let mut plan = Self {
            final_outbound,
            native_rules: Some(native_rules),
            hijacks_dns,
            ..Self::default()
        };
        let static_uses = plan.uses_static_process_predicate();
        let live_sets = plan.live_rule_sets();
        plan.set_process_gate(FindProcessMode::Auto, static_uses, live_sets);
        plan
    }

    pub(crate) fn with_route_modes(
        mut self,
        route_modes: Option<std::sync::Arc<weneed_routing_core::RouteModeState>>,
    ) -> Self {
        self.route_modes = route_modes;
        self
    }

    pub(crate) fn with_find_process(mut self, find_process: FindProcessMode) -> Self {
        self.find_process = find_process;
        self
    }

    pub(crate) fn set_process_gate(
        &mut self,
        find_process: FindProcessMode,
        static_uses: bool,
        live_sets: Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
    ) {
        self.find_process = find_process;
        self.process_static = static_uses;
        self.process_live_sets = live_sets;
    }

    /// Configured `route.findProcess` policy (`auto` when omitted).
    #[must_use]
    pub const fn find_process(&self) -> FindProcessMode {
        self.find_process
    }

    /// Reports whether any static route rule (excluding dynamic `LiveRuleSet`s) uses a process predicate.
    #[must_use]
    pub fn uses_static_process_predicate(&self) -> bool {
        self.native_rules
            .as_deref()
            .is_some_and(route_rules_use_static_process_predicate)
    }

    /// Reports whether any reachable native route rule (or referenced live rule set)
    /// currently evaluates a process, Android package, or OS user/UID predicate.
    #[must_use]
    pub fn uses_process_predicate(&self) -> bool {
        self.native_rules
            .as_deref()
            .is_some_and(route_rules_use_process_predicate)
    }

    /// Reports whether runtime process/owner lookup should execute under `route.findProcess`
    /// across both static predicates and live rule sets.
    #[must_use]
    pub fn should_collect_process(&self) -> bool {
        match self.find_process {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Auto => {
                self.process_static
                    || self
                        .process_live_sets
                        .iter()
                        .any(|live| live.uses_process_predicate())
            }
        }
    }

    /// Returns all live rule sets referenced by reachable native route rules or sub-rules.
    #[must_use]
    pub fn live_rule_sets(&self) -> Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>> {
        let mut out = Vec::new();
        if let Some(rules) = self.native_rules.as_deref() {
            collect_route_live_rule_sets(rules, &mut out);
        }
        out
    }

    /// Runtime `route.modes` selector state, when configured.
    #[must_use]
    pub const fn route_modes(
        &self,
    ) -> Option<&std::sync::Arc<weneed_routing_core::RouteModeState>> {
        self.route_modes.as_ref()
    }

    /// Outbound selected when no rule matches a native configuration.
    #[must_use]
    pub fn final_outbound(&self) -> Option<&str> {
        self.final_outbound.as_deref()
    }

    /// Whether a reachable native rule transfers traffic to the DNS frontend.
    #[must_use]
    pub const fn hijacks_dns(&self) -> bool {
        self.hijacks_dns
    }

    #[must_use]
    pub const fn strategy(&self) -> RoutingDomainStrategy {
        self.strategy
    }

    #[must_use]
    pub fn rules(&self) -> &[RoutingRulePlan] {
        &self.rules
    }

    /// Native typed routing rules when parsed from a native JSON document.
    #[must_use]
    pub fn native_rules(&self) -> Option<&[weneed_routing_core::NativeRouteRule]> {
        self.native_rules.as_deref()
    }

    /// Builds an R3 router without reinterpreting public JSON.
    #[must_use]
    pub fn build_router<R: Resolver>(&self, resolver: R) -> Router<R> {
        let router = Router::new(
            self.strategy.runtime(),
            self.rules
                .iter()
                .map(|rule| rule.runtime_rule.clone())
                .collect(),
            resolver,
        );
        let router = if let Some(rules) = &self.native_rules {
            router.with_native_rules(rules.clone())
        } else {
            router
        };
        match self.final_outbound() {
            Some(tag) => router.with_final_outbound(tag),
            None => router,
        }
    }
}

pub(crate) fn condition_uses_static_process_predicate(
    condition: &weneed_routing_core::Condition,
) -> bool {
    match condition {
        weneed_routing_core::Condition::ProcessName(_)
        | weneed_routing_core::Condition::ProcessNameRegex(_)
        | weneed_routing_core::Condition::ProcessPath(_)
        | weneed_routing_core::Condition::ProcessPathRegex(_)
        | weneed_routing_core::Condition::PackageName(_)
        | weneed_routing_core::Condition::PackageNameRegex(_)
        | weneed_routing_core::Condition::OsUser(_)
        | weneed_routing_core::Condition::OsUid(_) => true,
        weneed_routing_core::Condition::All(children)
        | weneed_routing_core::Condition::Any(children) => {
            children.iter().any(condition_uses_static_process_predicate)
        }
        weneed_routing_core::Condition::Not(inner) => condition_uses_static_process_predicate(inner),
        weneed_routing_core::Condition::RuleSets(sets) => sets
            .iter()
            .any(|set| condition_uses_static_process_predicate(set)),
        _ => false,
    }
}

pub(crate) fn route_rules_use_static_process_predicate(
    rules: &[weneed_routing_core::NativeRouteRule],
) -> bool {
    rules.iter().any(|rule| {
        rule.when
            .as_ref()
            .is_some_and(condition_uses_static_process_predicate)
            || match &rule.action {
                weneed_routing_core::NativeRouteAction::SubRule { rules, .. } => {
                    route_rules_use_static_process_predicate(rules)
                }
                _ => false,
            }
    })
}

pub(crate) fn route_rules_use_process_predicate(rules: &[weneed_routing_core::NativeRouteRule]) -> bool {
    rules.iter().any(|rule| {
        rule.when
            .as_ref()
            .is_some_and(weneed_routing_core::Condition::uses_process_predicate)
            || match &rule.action {
                weneed_routing_core::NativeRouteAction::SubRule { rules, .. } => {
                    route_rules_use_process_predicate(rules)
                }
                _ => false,
            }
    })
}

pub(crate) fn collect_condition_live_rule_sets(
    condition: &weneed_routing_core::Condition,
    out: &mut Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
) {
    match condition {
        weneed_routing_core::Condition::Live(live) => {
            if !out.iter().any(|existing| std::sync::Arc::ptr_eq(existing, live)) {
                out.push(std::sync::Arc::clone(live));
            }
        }
        weneed_routing_core::Condition::All(items)
        | weneed_routing_core::Condition::Any(items) => {
            for item in items {
                collect_condition_live_rule_sets(item, out);
            }
        }
        weneed_routing_core::Condition::Not(inner) => {
            collect_condition_live_rule_sets(inner, out);
        }
        weneed_routing_core::Condition::RuleSets(sets)
        | weneed_routing_core::Condition::SourceRuleSets(sets)
        | weneed_routing_core::Condition::DnsResponseRuleSets(sets) => {
            for set in sets {
                collect_condition_live_rule_sets(set, out);
            }
        }
        _ => {}
    }
}

fn collect_route_live_rule_sets(
    rules: &[weneed_routing_core::NativeRouteRule],
    out: &mut Vec<std::sync::Arc<weneed_routing_core::LiveRuleSet>>,
) {
    for rule in rules {
        if let Some(when) = &rule.when {
            collect_condition_live_rule_sets(when, out);
        }
        if let weneed_routing_core::NativeRouteAction::SubRule { rules, .. } = &rule.action {
            collect_route_live_rule_sets(rules, out);
        }
    }
}

/// Parses one official routing object into the implemented R3 surface.
///
/// # Errors
///
/// Returns a path-aware error for malformed values, ambiguous aliases, or an
/// effective rule feature that the independent runtime has not implemented.
pub fn parse_routing_json(input: &str) -> Result<RoutingPlan, ConfigError> {
    parse_routing_object(parse_root(input)?)
}

pub(crate) fn parse_routing_object(mut object: JsonObject) -> Result<RoutingPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let strategy = parse_domain_strategy(
        &take_string_or_empty(&mut object, "domainStrategy")?,
        &object.field_path("domainStrategy"),
    )?;
    let rules = take_optional_array(&mut object, "rules")?.unwrap_or_default();
    let balancers = take_optional_array(&mut object, "balancers")?.unwrap_or_default();
    object.finish()?;

    if !balancers.is_empty() {
        return Err(unsupported_field(&source_path, "balancers"));
    }

    let rules_path = field_path(&source_path, "rules");
    let rules = rules
        .into_iter()
        .enumerate()
        .map(|(index, value)| parse_rule(value, &format!("{rules_path}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RoutingPlan {
        strategy,
        rules,
        ..RoutingPlan::default()
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "legacy routing rule parser validates all official rule fields and alias precedence in one pass"
)]
fn parse_rule(value: Value, path: &str) -> Result<RoutingRulePlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let rule_type = take_string_or_empty(&mut object, "type")?;
    let rule_tag = take_string_or_empty(&mut object, "ruleTag")?;
    let outbound_tag = take_string_or_empty(&mut object, "outboundTag")?;
    let balancer_tag = take_string_or_empty(&mut object, "balancerTag")?;

    let domain = take_string_list(&mut object, "domain")?;
    let domains = take_string_list(&mut object, "domains")?;
    let ip = take_string_list(&mut object, "ip")?;
    let port = take_port_list(&mut object, "port")?;
    let network = take_string_list(&mut object, "network")?;

    let source_ip = take_string_list(&mut object, "sourceIP")?;
    let source = take_string_list(&mut object, "source")?;
    let source_port = take_port_list(&mut object, "sourcePort")?;
    let user = take_string_list(&mut object, "user")?;
    let vless_route = take_port_list(&mut object, "vlessRoute")?;
    let inbound_tag = take_string_list(&mut object, "inboundTag")?;
    let protocols = take_string_list(&mut object, "protocol")?;
    let attributes = take_string_map(&mut object, "attrs")?;
    let local_ip = take_string_list(&mut object, "localIP")?;
    let local_port = take_port_list(&mut object, "localPort")?;
    let process = take_string_list(&mut object, "process")?;
    let webhook = take_optional_value(&mut object, "webhook")?;
    object.finish()?;

    if !rule_type.is_empty() && rule_type != "field" {
        return Err(invalid_value(
            &field_path(path, "type"),
            "only field routing rules are implemented",
        ));
    }

    if outbound_tag.is_empty() {
        if !balancer_tag.is_empty() {
            return Err(unsupported_field(path, "balancerTag"));
        }
        return Err(invalid_value(
            &field_path(path, "outboundTag"),
            "routing rule requires a non-empty outboundTag",
        ));
    }

    let effective_source = source_ip.as_ref().map_or(source.as_ref(), Some);
    let effective_source_field = if source_ip.is_some() {
        "sourceIP"
    } else {
        "source"
    };
    reject_non_empty_list(path, effective_source_field, effective_source)?;
    reject_non_empty_ports(path, "sourcePort", source_port.as_deref())?;
    reject_non_empty_list(path, "user", user.as_ref())?;
    reject_non_empty_ports(path, "vlessRoute", vless_route.as_deref())?;
    reject_non_empty_list(path, "inboundTag", inbound_tag.as_ref())?;
    reject_non_empty_list(path, "protocol", protocols.as_ref())?;
    if attributes.as_ref().is_some_and(|values| !values.is_empty()) {
        return Err(unsupported_field(path, "attrs"));
    }
    reject_non_empty_list(path, "localIP", local_ip.as_ref())?;
    reject_non_empty_ports(path, "localPort", local_port.as_deref())?;
    reject_non_empty_list(path, "process", process.as_ref())?;
    if webhook
        .map(|value| webhook_has_effect(value, &field_path(path, "webhook")))
        .transpose()?
        .unwrap_or(false)
    {
        return Err(unsupported_field(path, "webhook"));
    }

    let domains_is_present = domains.is_some();
    let effective_domains = domains.or(domain).unwrap_or_default();
    let domains_path = if domains_is_present {
        field_path(path, "domains")
    } else {
        field_path(path, "domain")
    };
    let (domains, runtime_domains): (Vec<_>, Vec<_>) = effective_domains
        .into_iter()
        .enumerate()
        .map(|(index, value)| parse_domain(&value, &format!("{domains_path}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .unzip();

    let ip_path = field_path(path, "ip");
    let (ips, runtime_ips): (Vec<_>, Vec<_>) = ip
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, value)| parse_ip(&value, &format!("{ip_path}[{index}]")))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .unzip();

    let ports = port.unwrap_or_default();
    let runtime_ports = ports
        .iter()
        .map(|value| {
            PortRange::new(value.from, value.to).map_err(|_| {
                invalid_value(
                    &field_path(path, "port"),
                    "destination port range cannot be inverted",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let networks = parse_networks(network.unwrap_or_default(), &field_path(path, "network"))?;
    let conditions = RouteConditions::new()
        .with_networks(networks.iter().copied().map(RoutingNetwork::runtime))
        .with_ports(runtime_ports)
        .with_domains(runtime_domains)
        .with_ips(runtime_ips);
    let normalized_rule_tag = (!rule_tag.is_empty()).then_some(rule_tag.clone());
    let runtime_rule = RouteRule::new(
        outbound_tag.clone().into_boxed_str(),
        normalized_rule_tag
            .as_ref()
            .map(|value| value.clone().into_boxed_str()),
        conditions,
    )
    .map_err(|_| {
        invalid_value(
            path,
            "routing rule must contain at least one implemented effective condition",
        )
    })?;

    Ok(RoutingRulePlan {
        outbound_tag,
        rule_tag: normalized_rule_tag,
        networks,
        ports,
        domains,
        ips,
        runtime_rule,
    })
}

fn parse_domain_strategy(value: &str, path: &str) -> Result<RoutingDomainStrategy, ConfigError> {
    match value.to_ascii_lowercase().as_str() {
        "" | "asis" => Ok(RoutingDomainStrategy::AsIs),
        "ipifnonmatch" => Ok(RoutingDomainStrategy::IpIfNonMatch),
        "ipondemand" => Ok(RoutingDomainStrategy::IpOnDemand),
        _ => Err(invalid_value(
            path,
            "domainStrategy is outside the implemented routing surface",
        )),
    }
}

fn parse_domain(
    source: &str,
    path: &str,
) -> Result<(RoutingDomainPlan, DomainPattern), ConfigError> {
    if source.starts_with("regexp:")
        || source.starts_with("dotless:")
        || source.starts_with("geosite:")
        || source.starts_with("ext:")
        || source.starts_with("ext-domain:")
        || source.starts_with("ext-site:")
    {
        return Err(invalid_value(
            path,
            "domain rule kind is outside the implemented routing surface",
        ));
    }
    let (kind, value) = if let Some(value) = source.strip_prefix("full:") {
        (RoutingDomainKind::Full, value)
    } else if let Some(value) = source.strip_prefix("domain:") {
        (RoutingDomainKind::Suffix, value)
    } else if let Some(value) = source.strip_prefix("keyword:") {
        (RoutingDomainKind::Substring, value)
    } else {
        (RoutingDomainKind::Substring, source)
    };
    let runtime = match kind {
        RoutingDomainKind::Full => DomainPattern::full(value.to_owned()),
        RoutingDomainKind::Suffix => DomainPattern::suffix(value.to_owned()),
        RoutingDomainKind::Substring => DomainPattern::substring(value.to_owned()),
    }
    .map_err(|_| {
        invalid_value(
            path,
            "domain rule must be non-empty, bounded, and contain no whitespace or controls",
        )
    })?;
    Ok((
        RoutingDomainPlan {
            kind,
            value: value.to_owned(),
        },
        runtime,
    ))
}

fn parse_ip(source: &str, path: &str) -> Result<(RoutingIpPlan, IpPrefix), ConfigError> {
    if source.starts_with('!')
        || source.starts_with("geoip:")
        || source.starts_with("ext:")
        || source.starts_with("ext-ip:")
    {
        return Err(invalid_value(
            path,
            "IP rule kind is outside the implemented routing surface",
        ));
    }
    let (address_text, prefix_text) = source
        .split_once('/')
        .map_or((source, None), |(address, prefix)| (address, Some(prefix)));
    let address = address_text
        .parse::<IpAddr>()
        .map_err(|_| invalid_value(path, "IP rule must contain a literal IPv4 or IPv6 address"))?;
    let maximum = if address.is_ipv4() { 32 } else { 128 };
    let prefix = prefix_text.map_or(Ok(maximum), |value| {
        value
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= maximum)
            .ok_or_else(|| invalid_value(path, "CIDR prefix exceeds its address family"))
    })?;
    let runtime = IpPrefix::new(address, prefix)
        .map_err(|_| invalid_value(path, "CIDR prefix exceeds its address family"))?;
    Ok((RoutingIpPlan { address, prefix }, runtime))
}

fn parse_networks(values: Vec<String>, path: &str) -> Result<Vec<RoutingNetwork>, ConfigError> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| match value.to_ascii_lowercase().as_str() {
            "tcp" => Ok(RoutingNetwork::Tcp),
            "udp" => Ok(RoutingNetwork::Udp),
            _ => Err(invalid_value(
                &format!("{path}[{index}]"),
                "network must be tcp or udp",
            )),
        })
        .collect()
}

fn take_optional_array(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<Vec<Value>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => Ok(Some(values)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn take_optional_value(object: &mut JsonObject, field: &str) -> Result<Option<Value>, ConfigError> {
    Ok(object.take(field)?.filter(|value| !value.is_null()))
}

fn take_string_or_empty(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_string_list(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<Vec<String>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.split(',').map(str::to_owned).collect())),
        Some(Value::Array(values)) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| match value {
                Value::String(value) => Ok(value),
                _ => Err(ConfigError::new(
                    format!("{path}[{index}]"),
                    ConfigErrorKind::WrongType { expected: "string" },
                )),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "string or string array",
            },
        )),
    }
}

fn take_port_list(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<Vec<RoutingPortPlan>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => {
            let value = value.as_u64().ok_or_else(|| {
                invalid_value(&path, "port must be an unsigned integer or range string")
            })?;
            if value == 0 {
                return Ok(Some(Vec::new()));
            }
            let port =
                u16::try_from(value).map_err(|_| invalid_value(&path, "port exceeds 65535"))?;
            Ok(Some(vec![RoutingPortPlan {
                from: port,
                to: port,
            }]))
        }
        Some(Value::String(value)) => value
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| parse_port_component(value, &path))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned integer or range string",
            },
        )),
    }
}

fn parse_port_component(value: &str, path: &str) -> Result<RoutingPortPlan, ConfigError> {
    if value.starts_with("env:") {
        return Err(invalid_value(
            path,
            "environment-expanded port ranges are not implemented",
        ));
    }
    let (from, to) = if let Some((from, to)) = value.split_once('-') {
        (parse_range_port(from, path)?, parse_range_port(to, path)?)
    } else {
        let parsed = serde_json::from_str::<u32>(value)
            .ok()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| invalid_value(path, "port must be from 0 to 65535"))?;
        (parsed, parsed)
    };
    if from > to {
        return Err(invalid_value(path, "port range cannot be inverted"));
    }
    Ok(RoutingPortPlan { from, to })
}

fn parse_range_port(value: &str, path: &str) -> Result<u16, ConfigError> {
    value
        .parse::<u32>()
        .ok()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| invalid_value(path, "port range endpoint must be from 0 to 65535"))
}

fn take_string_map(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<Map<String, Value>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(values)) => {
            for (key, value) in &values {
                if !value.is_string() {
                    return Err(ConfigError::new(
                        field_path(&path, key),
                        ConfigErrorKind::WrongType { expected: "string" },
                    ));
                }
            }
            Ok(Some(values))
        }
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "object" },
        )),
    }
}

fn webhook_has_effect(value: Value, path: &str) -> Result<bool, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let url = take_string_or_empty(&mut object, "url")?;
    let deduplication = take_u32_or_zero(&mut object, "deduplication")?;
    let headers = take_string_map(&mut object, "headers")?;
    object.finish()?;
    let _ = (deduplication, headers);
    Ok(!url.is_empty())
}

fn take_u32_or_zero(object: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u32" })
            }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 32-bit integer",
            },
        )),
    }
}

fn reject_non_empty_list(
    parent: &str,
    field: &str,
    values: Option<&Vec<String>>,
) -> Result<(), ConfigError> {
    if values.is_some_and(|values| !values.is_empty()) {
        return Err(unsupported_field(parent, field));
    }
    Ok(())
}

fn reject_non_empty_ports(
    parent: &str,
    field: &str,
    values: Option<&[RoutingPortPlan]>,
) -> Result<(), ConfigError> {
    if values.is_some_and(|values| !values.is_empty()) {
        return Err(unsupported_field(parent, field));
    }
    Ok(())
}

fn unsupported_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use weneed_routing_core::{
        Destination, DomainName, Host, ResolveError, ResolveQuery, Resolver,
    };

    use super::*;

    struct NeverResolver;

    impl Resolver for NeverResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            panic!("route must not resolve in this test")
        }
    }

    struct FixedResolver;

    impl Resolver for FixedResolver {
        fn lookup(
            &self,
            domain: &DomainName,
            query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            assert_eq!(domain.as_str(), "example.com");
            assert_eq!(query, ResolveQuery::BOTH);
            Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))])
        }
    }

    #[test]
    fn parses_supported_rules_and_builds_the_frozen_r3_router() {
        let plan = parse_routing_json(
            r#"{
                "domainStrategy":"IPIfNonMatch",
                "rules":[{
                    "type":"field","ruleTag":"web","outboundTag":"proxy",
                    "balancerTag":"ignored-by-official-precedence",
                    "domains":["full:example.com","domain:example.org","keyword:needle"],
                    "ip":["192.0.2.129/24","2001:db8::1"],
                    "port":"80, 443-445","network":"tcp,udp"
                }],
                "balancers":[]
            }"#,
        )
        .unwrap();
        assert_eq!(plan.strategy(), RoutingDomainStrategy::IpIfNonMatch);
        let rule = &plan.rules()[0];
        assert_eq!(rule.outbound_tag(), "proxy");
        assert_eq!(rule.rule_tag(), Some("web"));
        assert_eq!(rule.networks(), &[RoutingNetwork::Tcp, RoutingNetwork::Udp]);
        assert_eq!(rule.ports()[1], RoutingPortPlan { from: 443, to: 445 });
        assert_eq!(rule.domains()[1].kind(), RoutingDomainKind::Suffix);
        assert_eq!(rule.ips()[0].prefix(), 24);

        let target = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("example.com").unwrap()),
            80,
        );
        let decision = plan
            .build_router(FixedResolver)
            .pick_route(&target)
            .unwrap()
            .unwrap();
        assert_eq!(decision.outbound_tag(), "proxy");
        assert_eq!(decision.rule_tag(), Some("web"));
    }

    #[test]
    fn domains_presence_overrides_domain_even_when_empty() {
        let plan = parse_routing_json(
            r#"{"rules":[{
                "outboundTag":"direct","domain":["full:ignored.example"],
                "domains":[],"port":443
            }]}"#,
        )
        .unwrap();
        assert_eq!(plan.rules()[0].domains(), &[]);
        assert_eq!(
            plan.rules()[0].ports(),
            &[RoutingPortPlan { from: 443, to: 443 }]
        );
    }

    #[test]
    fn source_ip_presence_shadows_source_before_effective_support_check() {
        parse_routing_json(
            r#"{"rules":[{
                "outboundTag":"direct","port":443,
                "source":["192.0.2.1"],"sourceIP":[]
            }]}"#,
        )
        .unwrap();

        let error = parse_routing_json(
            r#"{"rules":[{
                "outboundTag":"direct","port":443,"source":["192.0.2.1"]
            }]}"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.rules[0].source");
    }

    #[test]
    fn empty_unsupported_fields_do_not_expand_the_runtime_surface() {
        parse_routing_json(
            r#"{"rules":[{
                "outboundTag":"direct","ip":"203.0.113.7",
                "sourcePort":"","user":[],"vlessRoute":0,"inboundTag":[],
                "protocol":[],"attrs":{},"localIP":[],"localPort":null,
                "process":[],"webhook":{"url":"","deduplication":1,"headers":{}}
            }]}"#,
        )
        .unwrap();
    }

    #[test]
    fn effective_unimplemented_conditions_fail_at_their_source_path() {
        let cases = [
            ("\"balancerTag\":\"pool\"", "$.rules[0].balancerTag"),
            ("\"sourcePort\":53", "$.rules[0].sourcePort"),
            ("\"protocol\":[\"bittorrent\"]", "$.rules[0].protocol"),
            (
                "\"webhook\":{\"url\":\"https://example.test\"}",
                "$.rules[0].webhook",
            ),
        ];
        for (field, expected_path) in cases {
            let source = if field.starts_with("\"balancerTag") {
                format!(r#"{{"rules":[{{{field},"port":443}}]}}"#)
            } else {
                format!(r#"{{"rules":[{{"outboundTag":"direct","port":443,{field}}}]}}"#)
            };
            let error = parse_routing_json(&source).unwrap_err();
            assert_eq!(error.path(), expected_path);
        }
    }

    #[test]
    fn unsupported_domain_and_ip_rule_kinds_fail_closed() {
        for (field, expected_path) in [
            (r#""domain":["regexp:.*"]"#, "$.rules[0].domain[0]"),
            (r#""ip":["!192.0.2.0/24"]"#, "$.rules[0].ip[0]"),
        ] {
            let source = format!(r#"{{"rules":[{{"outboundTag":"direct","port":443,{field}}}]}}"#);
            let error = parse_routing_json(&source).unwrap_err();
            assert_eq!(error.path(), expected_path);
        }
    }

    #[test]
    fn malformed_or_empty_effective_rules_are_rejected() {
        let error = parse_routing_json(r#"{"domainStrategy":"unexpected"}"#).unwrap_err();
        assert_eq!(error.path(), "$.domainStrategy");

        let error = parse_routing_json(r#"{"rules":[{"outboundTag":"direct"}]}"#).unwrap_err();
        assert_eq!(error.path(), "$.rules[0]");

        let error =
            parse_routing_json(r#"{"rules":[{"outboundTag":"direct","ip":["192.0.2.1/33"]}]}"#)
                .unwrap_err();
        assert_eq!(error.path(), "$.rules[0].ip[0]");
    }

    #[test]
    fn numeric_zero_and_string_zero_preserve_official_port_list_distinction() {
        let empty =
            parse_routing_json(r#"{"rules":[{"outboundTag":"direct","port":0,"network":"tcp"}]}"#)
                .unwrap();
        assert_eq!(empty.rules()[0].ports(), &[]);

        let zero = parse_routing_json(
            r#"{"rules":[{"outboundTag":"direct","port":"0","network":"tcp"}]}"#,
        )
        .unwrap();
        assert_eq!(
            zero.rules()[0].ports(),
            &[RoutingPortPlan { from: 0, to: 0 }]
        );
    }

    #[test]
    fn literal_ip_rule_routes_without_dns() {
        let plan =
            parse_routing_json(r#"{"rules":[{"outboundTag":"direct","ip":"192.0.2.129/24"}]}"#)
                .unwrap();
        let target = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            443,
        );
        assert_eq!(
            plan.build_router(NeverResolver)
                .pick_route(&target)
                .unwrap()
                .unwrap()
                .outbound_tag(),
            "direct"
        );
    }
}
