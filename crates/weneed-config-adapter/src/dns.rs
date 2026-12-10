// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use serde_json::Value;

use crate::json::{JsonObject, field_path, parse_root};
use crate::tls::supported_material_path;
use crate::vless::{AddressPlan, parse_address};
use crate::{ConfigError, ConfigErrorKind, NativeDnsPlan};

/// Address-family policy selected for one DNS query.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsQueryStrategy {
    /// Query both IPv4 and IPv6, matching Xray's `USE_IP` value.
    #[default]
    UseIp,
    /// Query IPv4 only.
    UseIpv4,
    /// Query IPv6 only.
    UseIpv6,
    /// Delegate address-family selection to the system resolver.
    UseSystem,
}

/// Implemented official DNS domain-rule kind.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DnsDomainKind {
    Full,
    Suffix,
    Substring,
}

/// One validated DNS domain rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsDomainRulePlan {
    kind: DnsDomainKind,
    value: String,
}

impl DnsDomainRulePlan {
    #[must_use]
    pub const fn kind(&self) -> DnsDomainKind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One validated literal IP or CIDR rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsIpRulePlan {
    address: IpAddr,
    prefix: u8,
}

impl DnsIpRulePlan {
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }
}

/// One validated upstream DNS server policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsNameServerPlan {
    address: AddressPlan,
    port: u16,
    root_certificates: Box<[Box<str>]>,
    client_ip: Option<IpAddr>,
    domains: Vec<DnsDomainRulePlan>,
    expected_ips: Vec<DnsIpRulePlan>,
    query_strategy: DnsQueryStrategy,
    tag: String,
    timeout_ms: u64,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    serve_expired_ttl: Option<u32>,
    unexpected_ips: Vec<DnsIpRulePlan>,
    flags: DnsNameServerFlags,
    policy_id: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DnsNameServerFlags(u8);

impl DnsNameServerFlags {
    const SKIP_FALLBACK: u8 = 1 << 0;
    const ACT_PRIOR: u8 = 1 << 1;
    const FINAL_QUERY: u8 = 1 << 2;
    const ACT_UNPRIOR: u8 = 1 << 3;

    const fn empty() -> Self {
        Self(0)
    }

    const fn with_flag(mut self, flag: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= flag;
        }
        self
    }

    const fn with_skip_fallback(self, enabled: bool) -> Self {
        self.with_flag(Self::SKIP_FALLBACK, enabled)
    }

    const fn with_act_prior(self, enabled: bool) -> Self {
        self.with_flag(Self::ACT_PRIOR, enabled)
    }

    const fn with_final_query(self, enabled: bool) -> Self {
        self.with_flag(Self::FINAL_QUERY, enabled)
    }

    const fn with_act_unprior(self, enabled: bool) -> Self {
        self.with_flag(Self::ACT_UNPRIOR, enabled)
    }

    const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl DnsNameServerPlan {
    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn root_certificates(&self) -> &[Box<str>] {
        &self.root_certificates
    }

    #[must_use]
    pub const fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    #[must_use]
    pub const fn skip_fallback(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::SKIP_FALLBACK)
    }

    #[must_use]
    pub fn domains(&self) -> &[DnsDomainRulePlan] {
        &self.domains
    }

    #[must_use]
    pub fn expected_ips(&self) -> &[DnsIpRulePlan] {
        &self.expected_ips
    }

    #[must_use]
    pub const fn query_strategy(&self) -> DnsQueryStrategy {
        self.query_strategy
    }

    #[must_use]
    pub const fn act_prior(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::ACT_PRIOR)
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    #[must_use]
    pub const fn disable_cache(&self) -> Option<bool> {
        self.disable_cache
    }

    #[must_use]
    pub const fn serve_stale(&self) -> Option<bool> {
        self.serve_stale
    }

    #[must_use]
    pub const fn serve_expired_ttl(&self) -> Option<u32> {
        self.serve_expired_ttl
    }

    #[must_use]
    pub const fn final_query(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::FINAL_QUERY)
    }

    #[must_use]
    pub fn unexpected_ips(&self) -> &[DnsIpRulePlan] {
        &self.unexpected_ips
    }

    #[must_use]
    pub const fn act_unprior(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::ACT_UNPRIOR)
    }

    #[must_use]
    pub const fn policy_id(&self) -> u32 {
        self.policy_id
    }
}

/// One deterministic static-host mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsHostMappingPlan {
    domain: DnsDomainRulePlan,
    ips: Vec<IpAddr>,
    proxied_domain: Option<String>,
}

impl DnsHostMappingPlan {
    #[must_use]
    pub const fn domain(&self) -> &DnsDomainRulePlan {
        &self.domain
    }

    #[must_use]
    pub fn ips(&self) -> &[IpAddr] {
        &self.ips
    }

    #[must_use]
    pub fn proxied_domain(&self) -> Option<&str> {
        self.proxied_domain.as_deref()
    }
}

/// Validated official DNS configuration, without resolver or filesystem side effects.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsPlan {
    servers: Vec<DnsNameServerPlan>,
    hosts: Vec<DnsHostMappingPlan>,
    client_ip: Option<IpAddr>,
    tag: String,
    query_strategy: DnsQueryStrategy,
    serve_expired_ttl: u32,
    flags: DnsGlobalFlags,
    native: Option<NativeDnsPlan>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DnsGlobalFlags(u8);

impl DnsGlobalFlags {
    const DISABLE_CACHE: u8 = 1 << 0;
    const SERVE_STALE: u8 = 1 << 1;
    const DISABLE_FALLBACK: u8 = 1 << 2;
    const DISABLE_FALLBACK_IF_MATCH: u8 = 1 << 3;
    const ENABLE_PARALLEL_QUERY: u8 = 1 << 4;

    const fn empty() -> Self {
        Self(0)
    }

    const fn with_flag(mut self, flag: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= flag;
        }
        self
    }

    const fn with_disable_cache(self, enabled: bool) -> Self {
        self.with_flag(Self::DISABLE_CACHE, enabled)
    }

    const fn with_serve_stale(self, enabled: bool) -> Self {
        self.with_flag(Self::SERVE_STALE, enabled)
    }

    const fn with_disable_fallback(self, enabled: bool) -> Self {
        self.with_flag(Self::DISABLE_FALLBACK, enabled)
    }

    const fn with_disable_fallback_if_match(self, enabled: bool) -> Self {
        self.with_flag(Self::DISABLE_FALLBACK_IF_MATCH, enabled)
    }

    const fn with_enable_parallel_query(self, enabled: bool) -> Self {
        self.with_flag(Self::ENABLE_PARALLEL_QUERY, enabled)
    }

    const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl DnsPlan {
    pub(crate) fn from_native(native: NativeDnsPlan) -> Self {
        Self {
            native: Some(native),
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&NativeDnsPlan> {
        self.native.as_ref()
    }

    #[must_use]
    pub fn servers(&self) -> &[DnsNameServerPlan] {
        &self.servers
    }

    #[must_use]
    pub fn hosts(&self) -> &[DnsHostMappingPlan] {
        &self.hosts
    }

    #[must_use]
    pub const fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn query_strategy(&self) -> DnsQueryStrategy {
        self.query_strategy
    }

    #[must_use]
    pub const fn disable_cache(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::DISABLE_CACHE)
    }

    #[must_use]
    pub const fn serve_stale(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::SERVE_STALE)
    }

    #[must_use]
    pub const fn serve_expired_ttl(&self) -> u32 {
        self.serve_expired_ttl
    }

    #[must_use]
    pub const fn disable_fallback(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::DISABLE_FALLBACK)
    }

    #[must_use]
    pub const fn disable_fallback_if_match(&self) -> bool {
        self.flags
            .contains(DnsGlobalFlags::DISABLE_FALLBACK_IF_MATCH)
    }

    #[must_use]
    pub const fn enable_parallel_query(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::ENABLE_PARALLEL_QUERY)
    }
}

struct NameServerDraft {
    plan: DnsNameServerPlan,
    policy_key: String,
}

/// Parses one official DNS object into a side-effect-free typed plan.
///
/// # Errors
///
/// Returns a path-aware error for malformed values, ambiguous aliases, or an
/// effective geodata/environment/system-host feature that this slice cannot
/// safely evaluate without runtime ownership.
pub fn parse_dns_json(input: &str) -> Result<DnsPlan, ConfigError> {
    parse_dns_object(parse_root(input)?)
}

pub(crate) fn parse_dns_object(mut object: JsonObject) -> Result<DnsPlan, ConfigError> {
    let root = object.path().to_owned();
    let servers = take_array_or_empty(&mut object, "servers")?;
    let hosts = take_optional_value(&mut object, "hosts")?;
    let client_ip = take_optional_ip_address(&mut object, "clientIp")?;
    let tag = take_string_or_empty(&mut object, "tag")?;
    let query_strategy = parse_query_strategy(&take_string_or_empty(&mut object, "queryStrategy")?);
    let disable_cache = take_bool_or_false(&mut object, "disableCache")?;
    let serve_stale = take_bool_or_false(&mut object, "serveStale")?;
    let serve_expired_ttl = take_u32_or_zero(&mut object, "serveExpiredTTL")?;
    let disable_fallback = take_bool_or_false(&mut object, "disableFallback")?;
    let disable_fallback_if_match = take_bool_or_false(&mut object, "disableFallbackIfMatch")?;
    let enable_parallel_query = take_bool_or_false(&mut object, "enableParallelQuery")?;
    let use_system_hosts = take_bool_or_false(&mut object, "useSystemHosts")?;
    object.finish()?;

    if use_system_hosts {
        return Err(unsupported_field(&root, "useSystemHosts"));
    }

    let mut policy_ids = BTreeMap::<String, u32>::new();
    let mut next_policy_id = 1_u32;
    let servers_path = field_path(&root, "servers");
    let mut parsed_servers = Vec::with_capacity(servers.len());
    for (index, value) in servers.into_iter().enumerate() {
        let mut draft = parse_name_server(value, &format!("{servers_path}[{index}]"))?;
        let policy_id = if let Some(policy_id) = policy_ids.get(&draft.policy_key) {
            *policy_id
        } else {
            let policy_id = next_policy_id;
            next_policy_id = next_policy_id.checked_add(1).ok_or_else(|| {
                invalid_value(&servers_path, "too many distinct DNS server policies")
            })?;
            policy_ids.insert(draft.policy_key, policy_id);
            policy_id
        };
        draft.plan.policy_id = policy_id;
        parsed_servers.push(draft.plan);
    }

    Ok(DnsPlan {
        servers: parsed_servers,
        hosts: parse_hosts(hosts, &field_path(&root, "hosts"))?,
        native: None,
        client_ip,
        tag,
        query_strategy,
        serve_expired_ttl,
        flags: DnsGlobalFlags::empty()
            .with_disable_cache(disable_cache)
            .with_serve_stale(serve_stale)
            .with_disable_fallback(disable_fallback)
            .with_disable_fallback_if_match(disable_fallback_if_match)
            .with_enable_parallel_query(enable_parallel_query),
    })
}

fn parse_name_server(value: Value, path: &str) -> Result<NameServerDraft, ConfigError> {
    if let Value::String(address) = value {
        let address = parse_address(address, path)?;
        return Ok(NameServerDraft {
            plan: DnsNameServerPlan {
                address,
                port: 0,
                root_certificates: Box::default(),
                client_ip: None,
                domains: Vec::new(),
                expected_ips: Vec::new(),
                query_strategy: DnsQueryStrategy::UseIp,
                tag: String::new(),
                timeout_ms: 0,
                disable_cache: None,
                serve_stale: None,
                serve_expired_ttl: None,
                unexpected_ips: Vec::new(),
                flags: DnsNameServerFlags::default(),
                policy_id: 0,
            },
            policy_key: policy_key(&PolicyKeySource::default()),
        });
    }

    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let address = take_required_address(&mut object, "address")?;
    let client_ip = take_optional_ip_address(&mut object, "clientIp")?;
    let port = take_u16_or_zero(&mut object, "port")?;
    let skip_fallback = take_bool_or_false(&mut object, "skipFallback")?;
    let domains_source = take_string_list_or_empty(&mut object, "domains")?;
    let expected_source = take_string_list_or_empty(&mut object, "expectedIPs")?;
    let expect_source = take_string_list_or_empty(&mut object, "expectIPs")?;
    let query_strategy_source = take_string_or_empty(&mut object, "queryStrategy")?;
    let tag = take_string_or_empty(&mut object, "tag")?;
    let timeout_ms = take_u64_or_zero(&mut object, "timeoutMs")?;
    let disable_cache = take_optional_bool(&mut object, "disableCache")?;
    let serve_stale = take_optional_bool(&mut object, "serveStale")?;
    let serve_expired_ttl = take_optional_u32(&mut object, "serveExpiredTTL")?;
    let final_query = take_bool_or_false(&mut object, "finalQuery")?;
    let unexpected_source = take_string_list_or_empty(&mut object, "unexpectedIPs")?;
    let root_certificates = take_root_certificates(&mut object)?;
    object.finish()?;

    let domains = parse_domain_rules(
        &domains_source,
        DnsDomainKind::Substring,
        &field_path(path, "domains"),
    )?;
    let expected_is_fallback = expected_source.is_empty();
    let effective_expected = if expected_is_fallback {
        expect_source.clone()
    } else {
        expected_source.clone()
    };
    let expected_path = field_path(
        path,
        if expected_is_fallback {
            "expectIPs"
        } else {
            "expectedIPs"
        },
    );
    let (expected_ips, act_prior) = parse_ip_rules(&effective_expected, &expected_path)?;
    let (unexpected_ips, act_unprior) =
        parse_ip_rules(&unexpected_source, &field_path(path, "unexpectedIPs"))?;
    let policy_key = policy_key(&PolicyKeySource {
        client_ip,
        skip_fallback,
        query_strategy: &query_strategy_source,
        tag: &tag,
        domains: &domains_source,
        expected: &effective_expected,
        expect: &expect_source,
        unexpected: &unexpected_source,
    });

    Ok(NameServerDraft {
        plan: DnsNameServerPlan {
            address,
            port,
            root_certificates,
            client_ip,
            domains,
            expected_ips,
            query_strategy: parse_query_strategy(&query_strategy_source),
            tag,
            timeout_ms,
            disable_cache,
            serve_stale,
            serve_expired_ttl,
            unexpected_ips,
            flags: DnsNameServerFlags::empty()
                .with_skip_fallback(skip_fallback)
                .with_act_prior(act_prior)
                .with_final_query(final_query)
                .with_act_unprior(act_unprior),
            policy_id: 0,
        },
        policy_key,
    })
}

#[derive(Default)]
struct PolicyKeySource<'a> {
    client_ip: Option<IpAddr>,
    skip_fallback: bool,
    query_strategy: &'a str,
    tag: &'a str,
    domains: &'a [String],
    expected: &'a [String],
    expect: &'a [String],
    unexpected: &'a [String],
}

fn policy_key(source: &PolicyKeySource<'_>) -> String {
    let mut key = String::new();
    match source.client_ip {
        Some(address) => {
            let _ = write!(&mut key, "client={address}|");
        }
        None => key.push_str("client=none|"),
    }
    key.push_str(if source.skip_fallback {
        "skip=1|"
    } else {
        "skip=0|"
    });
    key.push_str("qs=");
    key.push_str(&source.query_strategy.trim().to_lowercase());
    key.push('|');
    key.push_str("tag=");
    key.push_str(&source.tag.trim().to_lowercase());
    key.push('|');
    append_policy_list(&mut key, "domains", source.domains);
    append_policy_list(&mut key, "expected", source.expected);
    append_policy_list(&mut key, "expect", source.expect);
    append_policy_list(&mut key, "unexpected", source.unexpected);
    key
}

fn append_policy_list(key: &mut String, name: &str, values: &[String]) {
    if values.is_empty() {
        key.push_str(name);
        key.push_str("=[]|");
        return;
    }
    let mut normalized = values
        .iter()
        .map(|value| value.trim().to_lowercase())
        .collect::<Vec<_>>();
    normalized.sort_unstable();
    key.push_str(name);
    key.push('=');
    key.push_str(&normalized.join(","));
    key.push('|');
}

fn parse_hosts(value: Option<Value>, path: &str) -> Result<Vec<DnsHostMappingPlan>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Value::Object(entries) = value else {
        return Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "object" },
        ));
    };

    let mut mappings = entries
        .into_iter()
        .map(|(rule, target)| {
            let rule_path = field_path(path, &rule);
            let host_rule = parse_domain_rule(&rule, DnsDomainKind::Full, &rule_path)?;
            let addresses = parse_host_addresses(target, &rule_path)?;
            let mut ips = Vec::new();
            for address in addresses {
                match address {
                    AddressPlan::Ip(address) => ips.push(address),
                    AddressPlan::Domain(proxied_domain) => {
                        return Ok(DnsHostMappingPlan {
                            domain: host_rule,
                            ips: Vec::new(),
                            proxied_domain: Some(proxied_domain),
                        });
                    }
                }
            }
            Ok(DnsHostMappingPlan {
                domain: host_rule,
                ips,
                proxied_domain: None,
            })
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    mappings.sort_by(|left, right| {
        (
            domain_kind_order(left.domain.kind),
            left.domain.value.as_str(),
        )
            .cmp(&(
                domain_kind_order(right.domain.kind),
                right.domain.value.as_str(),
            ))
    });
    Ok(mappings)
}

const fn domain_kind_order(kind: DnsDomainKind) -> u8 {
    // Match the frozen oracle's lexicographic protobuf enum-name order:
    // Domain, Full, Substr.
    match kind {
        DnsDomainKind::Suffix => 0,
        DnsDomainKind::Full => 1,
        DnsDomainKind::Substring => 2,
    }
}

fn parse_host_addresses(value: Value, path: &str) -> Result<Vec<AddressPlan>, ConfigError> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(value) => parse_address(value, path).map(|address| vec![address]),
        Value::Array(values) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| match value {
                Value::String(value) => parse_address(value, &format!("{path}[{index}]")),
                _ => Err(ConfigError::new(
                    format!("{path}[{index}]"),
                    ConfigErrorKind::WrongType { expected: "string" },
                )),
            })
            .collect(),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "string or string array",
            },
        )),
    }
}

fn parse_domain_rules(
    values: &[String],
    default_kind: DnsDomainKind,
    path: &str,
) -> Result<Vec<DnsDomainRulePlan>, ConfigError> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| parse_domain_rule(value, default_kind, &format!("{path}[{index}]")))
        .collect()
}

fn parse_domain_rule(
    source: &str,
    default_kind: DnsDomainKind,
    path: &str,
) -> Result<DnsDomainRulePlan, ConfigError> {
    if source.starts_with("regexp:")
        || source.starts_with("dotless:")
        || source.starts_with("geosite:")
        || source.starts_with("ext:")
        || source.starts_with("ext-domain:")
        || source.starts_with("ext-site:")
    {
        return Err(invalid_value(
            path,
            "DNS domain rule kind requires an unsupported regex or geodata runtime",
        ));
    }
    let (kind, value) = if let Some(value) = source.strip_prefix("full:") {
        (DnsDomainKind::Full, value)
    } else if let Some(value) = source.strip_prefix("domain:") {
        (DnsDomainKind::Suffix, value)
    } else if let Some(value) = source.strip_prefix("keyword:") {
        (DnsDomainKind::Substring, value)
    } else {
        (default_kind, source)
    };
    Ok(DnsDomainRulePlan {
        kind,
        value: value.to_owned(),
    })
}

fn parse_ip_rules(
    values: &[String],
    path: &str,
) -> Result<(Vec<DnsIpRulePlan>, bool), ConfigError> {
    let mut wildcard = false;
    let mut rules = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        if value == "*" {
            wildcard = true;
        } else {
            rules.push(parse_ip_rule(value, &format!("{path}[{index}]"))?);
        }
    }
    Ok((rules, wildcard))
}

fn parse_ip_rule(source: &str, path: &str) -> Result<DnsIpRulePlan, ConfigError> {
    if source.starts_with('!')
        || source.starts_with("geoip:")
        || source.starts_with("ext:")
        || source.starts_with("ext-ip:")
    {
        return Err(invalid_value(
            path,
            "DNS IP rule requires unsupported reverse matching or geodata",
        ));
    }
    let (address, prefix_text) = source.split_once('/').unwrap_or((source, ""));
    let address = parse_address(address.to_owned(), path)?;
    let AddressPlan::Ip(address) = address else {
        return Err(invalid_value(
            path,
            "DNS IP rule must contain a literal IP address",
        ));
    };
    let maximum = if address.is_ipv4() { 32_u8 } else { 128_u8 };
    let prefix = if prefix_text.is_empty() {
        maximum
    } else {
        prefix_text
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= maximum)
            .ok_or_else(|| invalid_value(path, "DNS CIDR prefix exceeds its address family"))?
    };
    Ok(DnsIpRulePlan { address, prefix })
}

fn parse_query_strategy(value: &str) -> DnsQueryStrategy {
    match value.to_ascii_lowercase().as_str() {
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => DnsQueryStrategy::UseIpv4,
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => DnsQueryStrategy::UseIpv6,
        "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => {
            DnsQueryStrategy::UseSystem
        }
        _ => DnsQueryStrategy::UseIp,
    }
}

fn take_required_address(object: &mut JsonObject, field: &str) -> Result<AddressPlan, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        Some(Value::String(value)) => parse_address(value, &path),
        None | Some(Value::Null) => Err(ConfigError::new(
            path,
            ConfigErrorKind::MissingField {
                field: field.to_owned(),
            },
        )),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_optional_ip_address(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<IpAddr>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => match parse_address(value, &path)? {
            AddressPlan::Ip(address) => Ok(Some(address)),
            AddressPlan::Domain(_) => Err(invalid_value(&path, "clientIp must be a literal IP")),
        },
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_optional_value(object: &mut JsonObject, field: &str) -> Result<Option<Value>, ConfigError> {
    Ok(object.take(field)?.filter(|value| !value.is_null()))
}

fn take_array_or_empty(object: &mut JsonObject, field: &str) -> Result<Vec<Value>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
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

fn take_string_list_or_empty(
    object: &mut JsonObject,
    field: &str,
) -> Result<Vec<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) => Ok(value.split(',').map(str::to_owned).collect()),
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
            .collect(),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "string or string array",
            },
        )),
    }
}

fn take_root_certificates(object: &mut JsonObject) -> Result<Box<[Box<str>]>, ConfigError> {
    let path = object.field_path("rootCertificates");
    match object.take("rootCertificates")? {
        None => Ok(Box::default()),
        Some(Value::Array(values)) if !values.is_empty() && values.len() <= 8 => {
            let files = values
                .into_iter()
                .enumerate()
                .map(|(index, value)| {
                    let item_path = format!("{path}[{index}]");
                    let Value::String(value) = value else {
                        return Err(ConfigError::new(
                            item_path,
                            ConfigErrorKind::WrongType { expected: "string" },
                        ));
                    };
                    if !supported_material_path(&value) {
                        return Err(invalid_value(
                            &item_path,
                            "DNS root certificate paths must be absolute and cannot use UNC or device namespaces",
                        ));
                    }
                    Ok(value.into_boxed_str())
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(files.into_boxed_slice())
        }
        Some(_) => Err(invalid_value(
            &path,
            "rootCertificates must contain 1..8 absolute PEM paths",
        )),
    }
}

fn take_bool_or_false(object: &mut JsonObject, field: &str) -> Result<bool, ConfigError> {
    Ok(take_optional_bool(object, field)?.unwrap_or(false))
}

fn take_optional_bool(object: &mut JsonObject, field: &str) -> Result<Option<bool>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(value)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "boolean",
            },
        )),
    }
}

fn take_u16_or_zero(object: &mut JsonObject, field: &str) -> Result<u16, ConfigError> {
    take_unsigned(object, field, "u16").and_then(|value| {
        u16::try_from(value).map_err(|_| {
            ConfigError::new(
                object.field_path(field),
                ConfigErrorKind::IntegerOutOfRange { target: "u16" },
            )
        })
    })
}

fn take_u32_or_zero(object: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    take_unsigned(object, field, "u32").and_then(|value| {
        u32::try_from(value).map_err(|_| {
            ConfigError::new(
                object.field_path(field),
                ConfigErrorKind::IntegerOutOfRange { target: "u32" },
            )
        })
    })
}

fn take_optional_u32(object: &mut JsonObject, field: &str) -> Result<Option<u32>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(Some)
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

fn take_u64_or_zero(object: &mut JsonObject, field: &str) -> Result<u64, ConfigError> {
    take_unsigned(object, field, "u64")
}

fn take_unsigned(
    object: &mut JsonObject,
    field: &str,
    target: &'static str,
) -> Result<u64, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .ok_or_else(|| ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target })),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned integer",
            },
        )),
    }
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

    use super::*;

    #[test]
    fn empty_document_has_official_defaults() {
        assert_eq!(parse_dns_json("{}").unwrap(), DnsPlan::default());
    }

    #[test]
    fn expected_ips_fall_back_only_when_empty() {
        let plan = parse_dns_json(
            r#"{"servers":[
                {"address":"1.1.1.1","expectedIPs":[],"expectIPs":["192.0.2.0/24"]},
                {"address":"1.0.0.1","expectedIPs":["198.51.100.0/24"],"expectIPs":["192.0.2.0/24"]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            plan.servers()[0].expected_ips(),
            &[DnsIpRulePlan {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                prefix: 24,
            }]
        );
        assert_eq!(
            plan.servers()[1].expected_ips(),
            &[DnsIpRulePlan {
                address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                prefix: 24,
            }]
        );
    }

    #[test]
    fn policy_ids_ignore_endpoint_but_preserve_policy_sources() {
        let plan = parse_dns_json(
            r#"{"servers":[
                {"address":"9.9.9.9","domains":["domain:B.example","full:a.example"],"tag":"EDGE"},
                {"address":"149.112.112.112","domains":["full:A.EXAMPLE","domain:b.example"],"tag":"edge"},
                {"address":"1.1.1.1","expectedIPs":[],"expectIPs":["192.0.2.0/24"]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(plan.servers()[0].policy_id(), 1);
        assert_eq!(plan.servers()[1].policy_id(), 1);
        assert_eq!(plan.servers()[2].policy_id(), 2);
    }

    #[test]
    fn policy_keys_preserve_unicode_and_empty_list_markers() {
        let plan = parse_dns_json(
            r#"{"servers":[
                {"address":"9.9.9.9","tag":"Ä"},
                {"address":"149.112.112.112","tag":"ä","domains":["[]"]},
                {"address":"1.1.1.1"},
                {"address":"1.0.0.1","domains":[""]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            plan.servers()
                .iter()
                .map(DnsNameServerPlan::policy_id)
                .collect::<Vec<_>>(),
            [1, 1, 2, 3]
        );
        assert_eq!(plan.servers()[3].domains()[0].value(), "");
    }

    #[test]
    fn star_is_capability_state_not_an_ip_rule() {
        let plan = parse_dns_json(
            r#"{"servers":[{"address":"8.8.8.8","expectedIPs":["*","192.0.2.1"],"unexpectedIPs":["*"]}]}"#,
        )
        .unwrap();
        let server = &plan.servers()[0];
        assert!(server.act_prior());
        assert!(server.act_unprior());
        assert_eq!(server.expected_ips().len(), 1);
        assert_eq!(server.unexpected_ips(), &[]);
    }

    #[test]
    fn first_domain_in_host_array_discards_all_ips() {
        let plan = parse_dns_json(
            r#"{"hosts":{"full:example":["192.0.2.1","alias.example","192.0.2.2"]}}"#,
        )
        .unwrap();
        assert_eq!(plan.hosts()[0].ips(), &[] as &[IpAddr]);
        assert_eq!(plan.hosts()[0].proxied_domain(), Some("alias.example"));
    }

    #[test]
    fn optional_server_flags_preserve_false_presence() {
        let plan = parse_dns_json(
            r#"{"servers":[{"address":"1.1.1.1","disableCache":false,"serveStale":false,"serveExpiredTTL":0}]}"#,
        )
        .unwrap();
        let server = &plan.servers()[0];
        assert_eq!(server.disable_cache(), Some(false));
        assert_eq!(server.serve_stale(), Some(false));
        assert_eq!(server.serve_expired_ttl(), Some(0));
    }

    #[test]
    fn unknown_query_strategy_uses_official_default() {
        let plan = parse_dns_json(r#"{"queryStrategy":"future-value"}"#).unwrap();
        assert_eq!(plan.query_strategy(), DnsQueryStrategy::UseIp);
    }

    #[test]
    fn client_ip_rejects_domains() {
        let error = parse_dns_json(r#"{"clientIp":"example.com"}"#).unwrap_err();
        assert_eq!(error.path(), "$.clientIp");
    }

    #[test]
    fn effective_external_sources_fail_closed() {
        for source in [
            r#"{"servers":[{"address":"1.1.1.1","domains":["geosite:cn"]}]}"#,
            r#"{"servers":[{"address":"1.1.1.1","expectedIPs":["geoip:cn"]}]}"#,
            r#"{"servers":["env:DNS_SERVER"]}"#,
            r#"{"useSystemHosts":true}"#,
        ] {
            assert!(parse_dns_json(source).is_err(), "{source}");
        }
    }

    #[test]
    fn doh_root_certificate_paths_are_explicit_and_bounded() {
        let root = if cfg!(windows) {
            r"C:\doh-root.pem"
        } else {
            "/doh-root.pem"
        };
        let source = serde_json::json!({
            "servers": [{"address": "https://192.0.2.53/dns-query", "rootCertificates": [root]}]
        })
        .to_string();
        let plan = parse_dns_json(&source).unwrap();
        assert_eq!(plan.servers()[0].root_certificates(), &[root.into()]);
        for source in [
            r#"{"servers":[{"address":"https://192.0.2.53/dns-query","rootCertificates":[]}]}"#,
            r#"{"servers":[{"address":"https://192.0.2.53/dns-query","rootCertificates":["relative.pem"]}]}"#,
            r#"{"servers":[{"address":"https://192.0.2.53/dns-query","rootCertificates":[1]}]}"#,
        ] {
            assert!(parse_dns_json(source).is_err(), "{source}");
        }
    }

    #[test]
    fn malformed_host_element_is_not_hidden_after_a_domain() {
        let error =
            parse_dns_json(r#"{"hosts":{"full:example":["alias.example",{"invalid":true}]}}"#)
                .unwrap_err();
        assert_eq!(error.path(), "$.hosts[\"full:example\"][1]");
    }
}
