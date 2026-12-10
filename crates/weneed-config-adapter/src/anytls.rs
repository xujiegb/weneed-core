// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::{JsonObject, field_path, parse_root};
use crate::vless::parse_address;
use crate::{AddressPlan, ConfigError, ConfigErrorKind};

const DEFAULT_IDLE_SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_DURATION_NANOS: u128 = i64::MAX as u128;

/// Validated `AnyTLS` client endpoint and session-reuse policy.
///
/// Transport security is deliberately kept in the outbound's `streamSettings`
/// plan. The password is zeroized on drop and redacted from debug output.
pub struct AnyTlsOutboundPlan {
    address: AddressPlan,
    port: u16,
    password: Zeroizing<String>,
    idle_session_check_interval: Duration,
    idle_session_timeout: Duration,
    min_idle_session: usize,
    native: Option<crate::native::NativeAnyTlsOutboundPlan>,
}

impl AnyTlsOutboundPlan {
    #[must_use]
    pub fn from_native(native: crate::native::NativeAnyTlsOutboundPlan) -> Self {
        let (address, port) = match native.tcp_endpoint() {
            Some((addr, port)) => (addr.clone(), port),
            None => (
                AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                0,
            ),
        };
        Self {
            address,
            port,
            password: Zeroizing::new(native.password().to_owned()),
            idle_session_check_interval: Duration::from_secs(
                native.session_pool().check_interval_secs,
            ),
            idle_session_timeout: Duration::from_secs(native.session_pool().idle_timeout_secs),
            min_idle_session: native.session_pool().min_idle_sessions,
            native: Some(native),
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeAnyTlsOutboundPlan> {
        self.native.as_ref()
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.tcp_relay(),
            None => true,
        }
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.udp_relay(),
            None => false,
        }
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        match &self.native {
            Some(native) => native.udp_association_mode(),
            None => crate::UdpAssociationMode::Auto,
        }
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.native.as_ref().and_then(|n| n.unix_path())
    }

    #[must_use]
    pub fn is_unix(&self) -> bool {
        self.unix_path().is_some()
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        match &self.native {
            Some(native) => native.discovery(),
            None => None,
        }
    }

    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn idle_session_check_interval(&self) -> Duration {
        self.idle_session_check_interval
    }

    #[must_use]
    pub const fn idle_session_timeout(&self) -> Duration {
        self.idle_session_timeout
    }

    #[must_use]
    pub const fn min_idle_session(&self) -> usize {
        self.min_idle_session
    }
}

impl fmt::Debug for AnyTlsOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .field(
                "idle_session_check_interval",
                &self.idle_session_check_interval,
            )
            .field("idle_session_timeout", &self.idle_session_timeout)
            .field("min_idle_session", &self.min_idle_session)
            .finish_non_exhaustive()
    }
}

/// Parses one `AnyTLS` outbound `settings` object.
///
/// Duration fields accept Go `time.ParseDuration` syntax or non-negative JSON
/// integer seconds. Omitted durations default to 30 seconds, and an omitted
/// `minIdleSession` defaults to zero.
///
/// # Errors
///
/// Returns a path-aware error for malformed JSON, missing or unknown fields,
/// invalid endpoints, empty passwords, invalid durations, and numeric overflow.
pub fn parse_anytls_outbound_json(input: &str) -> Result<AnyTlsOutboundPlan, ConfigError> {
    parse_anytls_outbound_object(parse_root(input)?)
}

pub(crate) fn parse_anytls_outbound_object(
    mut object: JsonObject,
) -> Result<AnyTlsOutboundPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let address = take_required_string(&mut object, "address")?;
    let port = take_required_port(&mut object, "port")?;
    let password = Zeroizing::new(take_required_string(&mut object, "password")?);
    let idle_session_check_interval = take_duration_or_default(
        &mut object,
        "idleSessionCheckInterval",
        DEFAULT_IDLE_SESSION_CHECK_INTERVAL,
    )?;
    let idle_session_timeout = take_duration_or_default(
        &mut object,
        "idleSessionTimeout",
        DEFAULT_IDLE_SESSION_TIMEOUT,
    )?;
    let min_idle_session = take_usize_or_default(&mut object, "minIdleSession", 0)?;
    object.finish()?;

    if password.is_empty() {
        return Err(invalid_value(
            &field_path(&source_path, "password"),
            "AnyTLS password must be non-empty",
        ));
    }
    if idle_session_check_interval.is_zero() {
        return Err(invalid_value(
            &field_path(&source_path, "idleSessionCheckInterval"),
            "AnyTLS idle session check interval must be non-zero",
        ));
    }

    Ok(AnyTlsOutboundPlan {
        address: parse_address(address, &field_path(&source_path, "address"))?,
        port,
        password,
        idle_session_check_interval,
        idle_session_timeout,
        min_idle_session,
        native: None,
    })
}

fn take_required_string(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None => Err(missing_field(&path, field)),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_required_port(object: &mut JsonObject, field: &str) -> Result<u16, ConfigError> {
    let path = object.field_path(field);
    let port = match object.take(field)? {
        None => return Err(missing_field(&path, field)),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
            })?,
        Some(_) => {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::WrongType {
                    expected: "unsigned 16-bit integer",
                },
            ));
        }
    };
    if port == 0 {
        return Err(invalid_value(
            &object.field_path(field),
            "AnyTLS endpoint port must be non-zero",
        ));
    }
    Ok(port)
}

fn take_duration_or_default(
    object: &mut JsonObject,
    field: &str,
    default: Duration,
) -> Result<Duration, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None => Ok(default),
        Some(Value::String(value)) => parse_go_duration(&value, &path),
        Some(Value::Number(value)) => {
            if value.as_i64().is_some_and(|value| value < 0) {
                return Err(invalid_value(&path, "AnyTLS duration cannot be negative"));
            }
            let seconds = value.as_u64().ok_or_else(|| {
                ConfigError::new(
                    path.clone(),
                    ConfigErrorKind::IntegerOutOfRange {
                        target: "non-negative duration seconds",
                    },
                )
            })?;
            duration_from_nanos(u128::from(seconds) * NANOS_PER_SECOND, &path)
        }
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "non-negative integer seconds or Go duration string",
            },
        )),
    }
}

fn take_usize_or_default(
    object: &mut JsonObject,
    field: &str,
    default: usize,
) -> Result<usize, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None => Ok(default),
        Some(Value::Number(value)) => {
            if value.as_i64().is_some_and(|value| value < 0) {
                return Err(invalid_value(&path, "minIdleSession cannot be negative"));
            }
            value
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| {
                    ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "usize" })
                })
        }
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "non-negative integer",
            },
        )),
    }
}

fn parse_go_duration(input: &str, path: &str) -> Result<Duration, ConfigError> {
    if input.starts_with('-') {
        return Err(invalid_value(path, "AnyTLS duration cannot be negative"));
    }
    let input = input.strip_prefix('+').unwrap_or(input);
    if input == "0" {
        return Ok(Duration::ZERO);
    }
    if input.is_empty() {
        return Err(invalid_value(
            path,
            "AnyTLS duration string cannot be empty",
        ));
    }

    let mut rest = input;
    let mut total_nanos = 0_u128;
    while !rest.is_empty() {
        let bytes = rest.as_bytes();
        let mut cursor = 0;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let whole_text = &rest[..cursor];
        let mut fraction_text = "";
        if bytes.get(cursor) == Some(&b'.') {
            cursor += 1;
            let fraction_start = cursor;
            while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                cursor += 1;
            }
            fraction_text = &rest[fraction_start..cursor];
        }
        if whole_text.is_empty() && fraction_text.is_empty() {
            return Err(invalid_value(
                path,
                "AnyTLS duration components must contain a number",
            ));
        }

        let unit_start = cursor;
        while bytes
            .get(cursor)
            .is_some_and(|byte| !byte.is_ascii_digit() && *byte != b'.')
        {
            cursor += 1;
        }
        if unit_start == cursor {
            return Err(invalid_value(
                path,
                "AnyTLS duration components must include a Go time unit",
            ));
        }
        let unit = duration_unit_nanos(&rest[unit_start..cursor]).ok_or_else(|| {
            invalid_value(path, "AnyTLS duration contains an unknown Go time unit")
        })?;
        let whole = if whole_text.is_empty() {
            0
        } else {
            whole_text.parse::<u128>().map_err(|_| {
                invalid_value(path, "AnyTLS duration exceeds the Go time.Duration range")
            })?
        };
        let mut component_nanos = whole.checked_mul(unit).ok_or_else(|| {
            invalid_value(path, "AnyTLS duration exceeds the Go time.Duration range")
        })?;

        if !fraction_text.is_empty() {
            component_nanos = component_nanos
                .checked_add(fractional_duration_nanos(fraction_text, unit))
                .ok_or_else(|| {
                    invalid_value(path, "AnyTLS duration exceeds the Go time.Duration range")
                })?;
        }
        total_nanos = total_nanos.checked_add(component_nanos).ok_or_else(|| {
            invalid_value(path, "AnyTLS duration exceeds the Go time.Duration range")
        })?;
        if total_nanos > MAX_DURATION_NANOS {
            return Err(invalid_value(
                path,
                "AnyTLS duration exceeds the Go time.Duration range",
            ));
        }
        rest = &rest[cursor..];
    }
    duration_from_nanos(total_nanos, path)
}

/// Returns `floor(fraction * unit)` exactly, without a fixed precision limit.
fn fractional_duration_nanos(fraction: &str, unit: u128) -> u128 {
    // Little-endian decimal digits make multiplication and division by 10^N
    // straightforward even when the source fraction is arbitrarily long.
    let mut product = fraction
        .bytes()
        .rev()
        .map(|digit| digit - b'0')
        .collect::<Vec<_>>();
    let mut carry = 0_u128;
    for digit in &mut product {
        let value = u128::from(*digit) * unit + carry;
        *digit = u8::try_from(value % 10).unwrap_or(0);
        carry = value / 10;
    }
    while carry != 0 {
        product.push(u8::try_from(carry % 10).unwrap_or(0));
        carry /= 10;
    }
    let Some(whole_digits) = product.get(fraction.len()..) else {
        return 0;
    };
    whole_digits
        .iter()
        .rev()
        .fold(0_u128, |value, digit| value * 10 + u128::from(*digit))
}

fn duration_unit_nanos(unit: &str) -> Option<u128> {
    match unit {
        "ns" => Some(1),
        "us" | "µs" | "μs" => Some(1_000),
        "ms" => Some(1_000_000),
        "s" => Some(NANOS_PER_SECOND),
        "m" => Some(60 * NANOS_PER_SECOND),
        "h" => Some(60 * 60 * NANOS_PER_SECOND),
        _ => None,
    }
}

fn duration_from_nanos(nanos: u128, path: &str) -> Result<Duration, ConfigError> {
    if nanos > MAX_DURATION_NANOS {
        return Err(invalid_value(
            path,
            "AnyTLS duration exceeds the Go time.Duration range",
        ));
    }
    let seconds = u64::try_from(nanos / NANOS_PER_SECOND)
        .map_err(|_| invalid_value(path, "AnyTLS duration seconds overflow"))?;
    let subsecond_nanos = u32::try_from(nanos % NANOS_PER_SECOND)
        .map_err(|_| invalid_value(path, "AnyTLS duration subsecond nanoseconds overflow"))?;
    Ok(Duration::new(seconds, subsecond_nanos))
}

fn missing_field(path: &str, field: &str) -> ConfigError {
    ConfigError::new(
        path,
        ConfigErrorKind::MissingField {
            field: field.to_owned(),
        },
    )
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn parses_minimal_settings_with_documented_defaults() {
        let plan = parse_anytls_outbound_json(
            r#"{"address":"edge.example","port":443,"password":"correct horse"}"#,
        )
        .unwrap();

        assert_eq!(
            plan.address(),
            &AddressPlan::Domain("edge.example".to_owned())
        );
        assert_eq!(plan.port(), 443);
        assert_eq!(plan.password(), "correct horse");
        assert_eq!(plan.idle_session_check_interval(), Duration::from_secs(30));
        assert_eq!(plan.idle_session_timeout(), Duration::from_secs(30));
        assert_eq!(plan.min_idle_session(), 0);
    }

    #[test]
    fn parses_ipv6_go_durations_and_integer_seconds() {
        let plan = parse_anytls_outbound_json(
            r#"{
                "address":"[2001:db8::1]","port":8443,"password":"secret",
                "idleSessionCheckInterval":"1m30s","idleSessionTimeout":90,
                "minIdleSession":2
            }"#,
        )
        .unwrap();
        assert_eq!(
            plan.address(),
            &AddressPlan::Ip("2001:db8::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(plan.idle_session_check_interval(), Duration::from_secs(90));
        assert_eq!(plan.idle_session_timeout(), Duration::from_secs(90));
        assert_eq!(plan.min_idle_session(), 2);

        let fractional = parse_anytls_outbound_json(
            r#"{
                "address":"192.0.2.1","port":443,"password":"secret",
                "idleSessionCheckInterval":"1h2m3.004005006s",
                "idleSessionTimeout":"500ms"
            }"#,
        )
        .unwrap();
        assert_eq!(
            fractional.idle_session_check_interval(),
            Duration::new(3_723, 4_005_006)
        );
        assert_eq!(
            fractional.idle_session_timeout(),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn accepts_go_duration_boundaries_and_zero_idle_timeout() {
        let maximum = parse_anytls_outbound_json(
            r#"{
                "address":"edge.example","port":443,"password":"secret",
                "idleSessionTimeout":"2562047h47m16.854775807000000000000000000000s"
            }"#,
        )
        .unwrap();
        assert_eq!(
            maximum.idle_session_timeout(),
            Duration::new(9_223_372_036, 854_775_807)
        );

        for timeout in ["0", "0s", "+0.0s"] {
            let input = format!(
                r#"{{"address":"edge.example","port":443,"password":"secret","idleSessionTimeout":"{timeout}"}}"#
            );
            assert_eq!(
                parse_anytls_outbound_json(&input)
                    .unwrap()
                    .idle_session_timeout(),
                Duration::ZERO
            );
        }
    }

    #[test]
    fn password_is_redacted_from_debug_output() {
        let plan = parse_anytls_outbound_json(
            r#"{"address":"edge.example","port":443,"password":"do-not-print"}"#,
        )
        .unwrap();
        let debug = format!("{plan:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("do-not-print"));
    }

    #[test]
    fn rejects_missing_empty_unknown_and_invalid_endpoint_fields() {
        let cases = [
            (r#"{"port":443,"password":"secret"}"#, "$.address"),
            (
                r#"{"address":"edge.example","password":"secret"}"#,
                "$.port",
            ),
            (r#"{"address":"edge.example","port":443}"#, "$.password"),
            (
                r#"{"address":"","port":443,"password":"secret"}"#,
                "$.address",
            ),
            (
                r#"{"address":"bad address","port":443,"password":"secret"}"#,
                "$.address",
            ),
            (
                r#"{"address":"edge.example","port":0,"password":"secret"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":65536,"password":"secret"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":-1,"password":"secret"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":443,"password":""}"#,
                "$.password",
            ),
            (
                r#"{"address":"edge.example","port":443,"password":"secret","unknown":true}"#,
                "$.unknown",
            ),
        ];
        for (input, expected_path) in cases {
            let error = parse_anytls_outbound_json(input).unwrap_err();
            assert_eq!(error.path(), expected_path, "input={input}");
            assert!(!error.to_string().contains("secret"));
        }
    }

    #[test]
    fn rejects_negative_zero_overflowing_and_malformed_durations() {
        let cases = [
            (
                r#""idleSessionCheckInterval":0"#,
                "$.idleSessionCheckInterval",
            ),
            (
                r#""idleSessionCheckInterval":"0s""#,
                "$.idleSessionCheckInterval",
            ),
            (r#""idleSessionTimeout":-1"#, "$.idleSessionTimeout"),
            (r#""idleSessionTimeout":"-1s""#, "$.idleSessionTimeout"),
            (r#""idleSessionTimeout":"30""#, "$.idleSessionTimeout"),
            (r#""idleSessionTimeout":"1d""#, "$.idleSessionTimeout"),
            (r#""idleSessionTimeout":"1m-30s""#, "$.idleSessionTimeout"),
            (r#""idleSessionTimeout":9223372037"#, "$.idleSessionTimeout"),
            (
                r#""idleSessionTimeout":"2562047h47m16.854775808s""#,
                "$.idleSessionTimeout",
            ),
        ];
        for (field, expected_path) in cases {
            let input =
                format!(r#"{{"address":"edge.example","port":443,"password":"secret",{field}}}"#);
            let error = parse_anytls_outbound_json(&input).unwrap_err();
            assert_eq!(error.path(), expected_path, "field={field}");
        }
    }

    #[test]
    fn rejects_invalid_minimum_idle_session_counts() {
        for value in ["-1", "1.5", "18446744073709551616", "null", "\"1\""] {
            let input = format!(
                r#"{{"address":"edge.example","port":443,"password":"secret","minIdleSession":{value}}}"#
            );
            let error = parse_anytls_outbound_json(&input).unwrap_err();
            assert_eq!(error.path(), "$.minIdleSession", "value={value}");
        }
    }
}
