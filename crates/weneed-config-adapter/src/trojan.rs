// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::{JsonObject, field_path, parse_root};
use crate::sha224::hex_digest;
use crate::vless::parse_address;
use crate::{AddressPlan, ConfigError, ConfigErrorKind};

const AUTHENTICATION_HASH_LEN: usize = 56;

/// Validated Trojan outbound endpoint and account.
///
/// The authentication hash is the lower-case hexadecimal SHA-224 digest of the
/// password, exactly as sent in the Trojan request header. Both secrets are
/// zeroized on drop and redacted from `Debug` output.
pub struct TrojanOutboundPlan {
    address: AddressPlan,
    port: u16,
    password: Zeroizing<String>,
    authentication_hash: Zeroizing<[u8; AUTHENTICATION_HASH_LEN]>,
    level: u32,
    email: String,
    native: Option<crate::native::NativeTrojanOutboundPlan>,
}

impl TrojanOutboundPlan {
    #[must_use]
    pub fn from_native(native: crate::native::NativeTrojanOutboundPlan) -> Self {
        let (address, port) = match native.tcp_endpoint() {
            Some((addr, port)) => (addr.clone(), port),
            None => (
                AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                0,
            ),
        };
        let password = Zeroizing::new(native.password().to_owned());
        let authentication_hash = Zeroizing::new(*native.password_sha224_hex());
        Self {
            address,
            port,
            password,
            authentication_hash,
            level: 0,
            email: String::new(),
            native: Some(native),
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeTrojanOutboundPlan> {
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
            None => true,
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

    /// Returns the 56 ASCII bytes of the lower-case hexadecimal SHA-224 digest.
    #[must_use]
    pub fn authentication_hash(&self) -> &[u8; AUTHENTICATION_HASH_LEN] {
        &self.authentication_hash
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }
}

impl fmt::Debug for TrojanOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .field("authentication_hash", &"[redacted]")
            .field("level", &self.level)
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .finish_non_exhaustive()
    }
}

/// Parses one official Trojan outbound `settings` object.
///
/// Both the simplified flat form and a single `servers` element are accepted,
/// but the two forms are mutually exclusive even when their values match.
///
/// # Errors
///
/// Returns a path-aware error for malformed JSON, missing or invalid endpoint
/// credentials, conflicting forms, non-empty flow values, and unknown fields.
pub fn parse_trojan_outbound_json(input: &str) -> Result<TrojanOutboundPlan, ConfigError> {
    parse_trojan_outbound_object(parse_root(input)?)
}

pub(crate) fn parse_trojan_outbound_object(
    mut object: JsonObject,
) -> Result<TrojanOutboundPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let address = take_string_or_empty(&mut object, "address")?;
    let port = take_u16_or_zero(&mut object, "port")?;
    let password = take_string_or_empty(&mut object, "password")?;
    let level = take_u32_or_zero(&mut object, "level")?;
    let email = take_string_or_empty(&mut object, "email")?;
    let flow = take_string_or_empty(&mut object, "flow")?;
    let servers = take_array_or_empty(&mut object, "servers")?;
    object.finish()?;

    let first_flat_field = [
        ("address", address.present),
        ("port", port.present),
        ("password", password.present),
        ("level", level.present),
        ("email", email.present),
        ("flow", flow.present),
    ]
    .into_iter()
    .find_map(|(field, present)| present.then_some(field));

    if let Some(first) = first_flat_field
        && servers.present
    {
        return Err(ConfigError::new(
            field_path(&source_path, "servers"),
            ConfigErrorKind::ConflictingFields {
                first,
                second: "servers",
            },
        ));
    }

    if servers.present {
        let mut iter = servers.value.into_iter();
        let (Some(single), None) = (iter.next(), iter.next()) else {
            return Err(invalid_value(
                &field_path(&source_path, "servers"),
                "Trojan servers must contain exactly one endpoint",
            ));
        };
        let path = format!("{}[0]", field_path(&source_path, "servers"));
        return parse_server(single, &path);
    }

    if first_flat_field.is_none() {
        return Err(invalid_value(
            &field_path(&source_path, "servers"),
            "Trojan servers must contain exactly one endpoint",
        ));
    }

    build_plan(&source_path, address, &port, password, &level, email, &flow)
}

fn parse_server(value: Value, path: &str) -> Result<TrojanOutboundPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let address = take_string_or_empty(&mut object, "address")?;
    let port = take_u16_or_zero(&mut object, "port")?;
    let password = take_string_or_empty(&mut object, "password")?;
    let level = take_u32_or_zero(&mut object, "level")?;
    let email = take_string_or_empty(&mut object, "email")?;
    let flow = take_string_or_empty(&mut object, "flow")?;
    object.finish()?;
    build_plan(path, address, &port, password, &level, email, &flow)
}

fn build_plan(
    path: &str,
    address: ParsedField<String>,
    port: &ParsedField<u16>,
    password: ParsedField<String>,
    level: &ParsedField<u32>,
    email: ParsedField<String>,
    flow: &ParsedField<String>,
) -> Result<TrojanOutboundPlan, ConfigError> {
    if !address.present {
        return Err(missing_field(path, "address"));
    }
    if port.value == 0 {
        return Err(invalid_value(
            &field_path(path, "port"),
            "Trojan endpoint port must be non-zero",
        ));
    }
    if !password.present {
        return Err(missing_field(path, "password"));
    }
    if password.value.is_empty() {
        return Err(invalid_value(
            &field_path(path, "password"),
            "Trojan password must be non-empty",
        ));
    }
    if !flow.value.is_empty() {
        return Err(invalid_value(
            &field_path(path, "flow"),
            "Trojan flow is not implemented",
        ));
    }

    let password = Zeroizing::new(password.value);
    let authentication_hash = Zeroizing::new(hex_digest(password.as_bytes()));
    Ok(TrojanOutboundPlan {
        address: parse_address(address.value, &field_path(path, "address"))?,
        port: port.value,
        password,
        authentication_hash,
        level: level.value,
        email: email.value,
        native: None,
    })
}

struct ParsedField<T> {
    value: T,
    present: bool,
}

fn take_string_or_empty(
    object: &mut JsonObject,
    field: &str,
) -> Result<ParsedField<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(ParsedField {
            value: String::new(),
            present: false,
        }),
        Some(Value::String(value)) => Ok(ParsedField {
            value,
            present: true,
        }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_u16_or_zero(object: &mut JsonObject, field: &str) -> Result<ParsedField<u16>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(ParsedField {
            value: 0,
            present: false,
        }),
        Some(Value::Number(value)) => Ok(ParsedField {
            value: value
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .ok_or_else(|| {
                    ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
                })?,
            present: true,
        }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 16-bit integer",
            },
        )),
    }
}

fn take_u32_or_zero(object: &mut JsonObject, field: &str) -> Result<ParsedField<u32>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(ParsedField {
            value: 0,
            present: false,
        }),
        Some(Value::Number(value)) => Ok(ParsedField {
            value: value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| {
                    ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u32" })
                })?,
            present: true,
        }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 32-bit integer",
            },
        )),
    }
}

fn take_array_or_empty(
    object: &mut JsonObject,
    field: &str,
) -> Result<ParsedField<Vec<Value>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(ParsedField {
            value: Vec::new(),
            present: false,
        }),
        Some(Value::Array(value)) => Ok(ParsedField {
            value,
            present: true,
        }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn missing_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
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
    use super::*;
    use crate::parse_core_config_json;

    const ABC_SHA224: &[u8; 56] = b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";

    #[test]
    fn parses_flat_settings_and_derives_xray_authentication_hash() {
        let plan = parse_trojan_outbound_json(
            r#"{
                "address":"edge.example","port":443,"password":"abc",
                "level":7,"email":"private@example.com","flow":""
            }"#,
        )
        .unwrap();
        assert_eq!(
            plan.address(),
            &AddressPlan::Domain("edge.example".to_owned())
        );
        assert_eq!(plan.port(), 443);
        assert_eq!(plan.password(), "abc");
        assert_eq!(plan.authentication_hash(), ABC_SHA224);
        assert_eq!(plan.level(), 7);
        assert_eq!(plan.email(), "private@example.com");
    }

    #[test]
    fn parses_one_server_and_accepts_only_empty_flow() {
        let plan = parse_trojan_outbound_json(
            r#"{"servers":[{
                "address":"[2001:db8::1]","port":8443,"password":"secret",
                "level":3,"email":"server@example.com","flow":null
            }]}"#,
        )
        .unwrap();
        assert_eq!(
            plan.address(),
            &AddressPlan::Ip("2001:db8::1".parse().unwrap())
        );
        assert_eq!(plan.port(), 8443);
        assert_eq!(plan.level(), 3);
        assert_eq!(plan.email(), "server@example.com");

        for (source, path) in [
            (
                r#"{"address":"edge.example","port":443,"password":"secret","flow":"xtls-rprx-vision"}"#,
                "$.flow",
            ),
            (
                r#"{"servers":[{"address":"edge.example","port":443,"password":"secret","flow":"removed"}]}"#,
                "$.servers[0].flow",
            ),
        ] {
            let error = parse_trojan_outbound_json(source).unwrap_err();
            assert_eq!(error.path(), path);
        }
    }

    #[test]
    fn flat_and_servers_forms_conflict_even_when_values_match() {
        let error = parse_trojan_outbound_json(
            r#"{
                "address":"edge.example","port":443,"password":"same",
                "level":0,"email":"","flow":"",
                "servers":[{"address":"edge.example","port":443,"password":"same"}]
            }"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.servers");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::ConflictingFields {
                first: "address",
                second: "servers"
            }
        ));

        let error = parse_trojan_outbound_json(
            r#"{"email":"flat@example.com","servers":[{"address":"edge.example","port":443,"password":"same"}]}"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.servers");
    }

    #[test]
    fn missing_empty_and_zero_fields_report_their_form_specific_paths() {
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
                r#"{"address":"edge.example","port":0,"password":"secret"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":443,"password":""}"#,
                "$.password",
            ),
            (
                r#"{"servers":[{"port":443,"password":"secret"}]}"#,
                "$.servers[0].address",
            ),
            (
                r#"{"servers":[{"address":"edge.example","password":"secret"}]}"#,
                "$.servers[0].port",
            ),
            (
                r#"{"servers":[{"address":"edge.example","port":443}]}"#,
                "$.servers[0].password",
            ),
        ];
        for (source, expected_path) in cases {
            let error = parse_trojan_outbound_json(source).unwrap_err();
            assert_eq!(error.path(), expected_path, "source={source}");
        }
    }

    #[test]
    fn servers_requires_exactly_one_object_and_unknown_fields_fail_closed() {
        for source in [
            r"{}",
            r#"{"servers":[]}"#,
            r#"{"servers":[{"address":"a","port":443,"password":"one"},{"address":"b","port":443,"password":"two"}]}"#,
        ] {
            let error = parse_trojan_outbound_json(source).unwrap_err();
            assert_eq!(error.path(), "$.servers");
        }
        let error = parse_trojan_outbound_json(r#"{"servers":[false]}"#).unwrap_err();
        assert_eq!(error.path(), "$.servers[0]");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::WrongType { expected: "object" }
        ));

        let error = parse_trojan_outbound_json(
            r#"{"servers":[{"address":"edge.example","port":443,"password":"secret","extra":true}]}"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.servers[0].extra");
    }

    #[test]
    fn top_level_and_core_array_paths_remain_precise() {
        let error = parse_trojan_outbound_json("[]").unwrap_err();
        assert_eq!(error.path(), "$");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::WrongType { expected: "object" }
        ));

        let error = parse_core_config_json(
            r#"{"outbounds":[{
                "protocol":"trojan",
                "settings":{"servers":[{"address":"edge.example","port":443}]},
                "streamSettings":{"security":"tls","tlsSettings":{"serverName":"edge.example"}}
            }]}"#,
        )
        .unwrap_err();
        assert_eq!(error.path(), "$.outbounds[0].settings.servers[0].password");
    }

    #[test]
    fn debug_redacts_password_hash_and_email_at_every_wrapper() {
        let plan = parse_trojan_outbound_json(
            r#"{"address":"edge.example","port":443,"password":"abc","email":"private@example.com"}"#,
        )
        .unwrap();
        let hash = std::str::from_utf8(ABC_SHA224).unwrap();
        let debug = format!("{plan:?}");
        assert!(!debug.contains("abc"));
        assert!(!debug.contains(hash));
        assert!(!debug.contains("private@example.com"));
        assert!(debug.contains("[redacted]"));

        let handler = crate::parse_outbound_handler_json(
            r#"{
                "protocol":"trojan",
                "settings":{"address":"edge.example","port":443,"password":"abc"},
                "streamSettings":{"security":"tls","tlsSettings":{"serverName":"edge.example"}}
            }"#,
        )
        .unwrap();
        let debug = format!("{handler:?}");
        assert!(!debug.contains("abc"));
        assert!(!debug.contains(hash));
    }

    #[test]
    fn sha224_covers_empty_multi_block_and_standard_vectors() {
        assert_eq!(
            hex_digest(b""),
            *b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(hex_digest(b"abc"), *ABC_SHA224);
        assert_eq!(
            hex_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            *b"75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
        assert_eq!(
            hex_digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            *b"c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3"
        );
    }
}
