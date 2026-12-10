// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![allow(clippy::doc_markdown, reason = "VMess is the canonical protocol name")]

use std::fmt;

use serde_json::Value;

use crate::json::{JsonObject, field_path, parse_root};
use crate::vless::parse_address;
use crate::{AddressPlan, ConfigError, ConfigErrorKind};

/// VMess AEAD cipher selected for one outbound account.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessSecurity {
    /// Select the cipher using Xray's normal AEAD default behavior.
    #[default]
    Auto,
    /// AES-128-GCM AEAD.
    Aes128Gcm,
    /// ChaCha20-Poly1305 AEAD.
    ChaCha20Poly1305,
}

/// One validated outbound VMess account.
pub struct VmessOutboundUserPlan {
    id: [u8; 16],
    security: VmessSecurity,
    email: String,
    level: u32,
}

impl VmessOutboundUserPlan {
    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub const fn security(&self) -> VmessSecurity {
        self.security
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }
}

impl fmt::Debug for VmessOutboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmessOutboundUserPlan")
            .field("id", &"[redacted]")
            .field("security", &self.security)
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .finish()
    }
}

/// Validated VMess AEAD outbound endpoint and account.
#[derive(Debug)]
pub struct VmessOutboundPlan {
    address: AddressPlan,
    port: u16,
    user: VmessOutboundUserPlan,
    native: Option<crate::native::NativeVmessOutboundPlan>,
}

impl VmessOutboundPlan {
    #[must_use]
    pub(crate) fn from_native(native: crate::native::NativeVmessOutboundPlan) -> Self {
        let user = VmessOutboundUserPlan {
            id: native.uuid(),
            security: native.cipher().to_legacy_security(),
            email: String::new(),
            level: 0,
        };
        Self {
            address: native.address().clone(),
            port: native.port(),
            user,
            native: Some(native),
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
    pub const fn user(&self) -> &VmessOutboundUserPlan {
        &self.user
    }

    /// Returns native JSON VMess outbound plan when constructed from native config.
    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeVmessOutboundPlan> {
        self.native.as_ref()
    }

    /// Reports whether this outbound supports TCP relay.
    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.tcp_relay(),
            None => true,
        }
    }

    /// Reports whether this outbound supports UDP relay.
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.udp_relay(),
            None => true,
        }
    }

    /// Returns the configured node-level UDP association isolation mode.
    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        match &self.native {
            Some(native) => native.udp_association_mode(),
            None => crate::UdpAssociationMode::Auto,
        }
    }

    /// Reports whether this outbound connects to a Unix domain socket.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(&self.native, Some(native) if native.is_unix())
    }

    /// Returns the Unix domain socket path when configured with `server.unixPath`.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.native
            .as_ref()
            .and_then(crate::native::NativeVmessOutboundPlan::unix_path)
    }

    /// Returns optional `server.discovery` settings.
    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        match &self.native {
            Some(native) => native.discovery(),
            None => None,
        }
    }

    /// Returns TCP/UDP `(address, port)` unless this outbound dials a Unix domain socket.
    #[must_use]
    pub const fn native_tcp_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        if self.is_unix() {
            None
        } else {
            Some((&self.address, self.port))
        }
    }

    /// Returns configured physical dial sources (default when legacy).
    #[must_use]
    pub const fn dial_sources(&self) -> crate::DirectDialSources {
        match &self.native {
            Some(native) => native.dial_sources(),
            None => crate::DirectDialSources {
                ipv4: None,
                ipv6: None,
            },
        }
    }
}

/// Parses one official VMess outbound `settings` object.
///
/// Both Xray's simplified fields and one `vnext` endpoint containing one user
/// are accepted. The two forms are mutually exclusive.
///
/// # Errors
///
/// Returns a path-aware error for malformed JSON, invalid endpoint/account
/// fields, ambiguous composition, and unsupported legacy or extension fields.
pub fn parse_vmess_outbound_json(input: &str) -> Result<VmessOutboundPlan, ConfigError> {
    parse_vmess_outbound_object(parse_root(input)?)
}

#[derive(Default)]
struct UserFields {
    id: Option<Value>,
    security: Option<Value>,
    alter_id: Option<Value>,
    email: Option<Value>,
    level: Option<Value>,
    experiments: Option<Value>,
}

impl UserFields {
    fn take(object: &mut JsonObject) -> Result<Self, ConfigError> {
        Ok(Self {
            id: object.take("id")?,
            security: object.take("security")?,
            alter_id: object.take("alterId")?,
            email: object.take("email")?,
            level: object.take("level")?,
            experiments: object.take("experiments")?,
        })
    }

    fn is_present(&self) -> bool {
        [
            &self.id,
            &self.security,
            &self.alter_id,
            &self.email,
            &self.level,
            &self.experiments,
        ]
        .into_iter()
        .any(is_present)
    }

    fn parse(self, path: &str) -> Result<VmessOutboundUserPlan, ConfigError> {
        let id = required_string(self.id, path, "id")?;
        let id = parse_uuid(&id, &field_path(path, "id"))?;
        let security = parse_security(self.security, &field_path(path, "security"))?;
        reject_nonzero_alter_id(self.alter_id, &field_path(path, "alterId"))?;
        let email = parse_string_or_empty(self.email, &field_path(path, "email"))?;
        let level = parse_u32_or_zero(self.level, &field_path(path, "level"))?;
        let experiments =
            parse_string_or_empty(self.experiments, &field_path(path, "experiments"))?;
        if !experiments.is_empty() {
            return Err(unsupported_field(path, "experiments"));
        }

        Ok(VmessOutboundUserPlan {
            id,
            security,
            email,
            level,
        })
    }
}

#[derive(Default)]
struct SimplifiedFields {
    address: Option<Value>,
    port: Option<Value>,
    user: UserFields,
}

impl SimplifiedFields {
    fn is_present(&self) -> bool {
        is_present(&self.address) || is_present(&self.port) || self.user.is_present()
    }

    fn parse(self, path: &str) -> Result<VmessOutboundPlan, ConfigError> {
        let address = required_string(self.address, path, "address")?;
        let address = parse_address(address, &field_path(path, "address"))?;
        let port = parse_required_port(self.port, path)?;
        let user = self.user.parse(path)?;
        Ok(VmessOutboundPlan {
            address,
            port,
            user,
            native: None,
        })
    }
}

pub(crate) fn parse_vmess_outbound_object(
    mut object: JsonObject,
) -> Result<VmessOutboundPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let simplified = SimplifiedFields {
        address: object.take("address")?,
        port: object.take("port")?,
        user: UserFields::take(&mut object)?,
    };
    let vnext = object.take("vnext")?;
    object.finish()?;

    let vnext_present = is_present(&vnext);
    if simplified.is_present() && vnext_present {
        return Err(ConfigError::new(
            field_path(&source_path, "vnext"),
            ConfigErrorKind::ConflictingFields {
                first: "simplified settings",
                second: "vnext",
            },
        ));
    }

    if vnext_present {
        parse_vnext(vnext, &source_path)
    } else {
        simplified.parse(&source_path)
    }
}

fn parse_vnext(value: Option<Value>, path: &str) -> Result<VmessOutboundPlan, ConfigError> {
    let vnext_path = field_path(path, "vnext");
    let endpoints = parse_array_or_empty(value, &vnext_path)?;
    let mut ep_iter = endpoints.into_iter();
    let (Some(value), None) = (ep_iter.next(), ep_iter.next()) else {
        return Err(invalid_value(
            &vnext_path,
            "VMess vnext must contain exactly one endpoint",
        ));
    };
    let endpoint_path = format!("{vnext_path}[0]");
    let mut object = JsonObject::from_value(value, endpoint_path.clone())?;
    let address = object.take("address")?;
    let port = object.take("port")?;
    let users = object.take("users")?;
    object.finish()?;

    let address = required_string(address, &endpoint_path, "address")?;
    let address = parse_address(address, &field_path(&endpoint_path, "address"))?;
    let port = parse_required_port(port, &endpoint_path)?;
    let users_path = field_path(&endpoint_path, "users");
    let users = parse_array_or_empty(users, &users_path)?;
    let mut user_iter = users.into_iter();
    let (Some(user), None) = (user_iter.next(), user_iter.next()) else {
        return Err(invalid_value(
            &users_path,
            "VMess vnext users must contain exactly one account",
        ));
    };
    let user_path = format!("{users_path}[0]");
    let mut object = JsonObject::from_value(user, user_path.clone())?;
    let user = UserFields::take(&mut object)?;
    object.finish()?;
    let user = user.parse(&user_path)?;

    Ok(VmessOutboundPlan {
        address,
        port,
        user,
        native: None,
    })
}

fn parse_security(value: Option<Value>, path: &str) -> Result<VmessSecurity, ConfigError> {
    let value = parse_string_or_empty(value, path)?;
    match value.to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(VmessSecurity::Auto),
        "aes-128-gcm" => Ok(VmessSecurity::Aes128Gcm),
        "chacha20-poly1305" => Ok(VmessSecurity::ChaCha20Poly1305),
        _ => Err(invalid_value(
            path,
            "VMess security must be auto, aes-128-gcm, or chacha20-poly1305; none and zero are unsupported",
        )),
    }
}

fn reject_nonzero_alter_id(value: Option<Value>, path: &str) -> Result<(), ConfigError> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(number)) if number.as_u64() == Some(0) => Ok(()),
        Some(Value::Number(_)) => Err(invalid_value(
            path,
            "VMess alterId must be numeric zero; legacy alteration IDs are unsupported",
        )),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer",
            },
        )),
    }
}

fn parse_uuid(input: &str, path: &str) -> Result<[u8; 16], ConfigError> {
    let source = input.as_bytes();
    if !matches!(source.len(), 32 | 36) {
        return Err(invalid_value(path, "invalid VMess UUID"));
    }

    let mut digits = [0_u8; 32];
    let mut offset = 0;
    for (index, byte) in source.iter().copied().enumerate() {
        if source.len() == 36 && matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return Err(invalid_value(path, "invalid VMess UUID"));
            }
            continue;
        }
        let Some(slot) = digits.get_mut(offset) else {
            return Err(invalid_value(path, "invalid VMess UUID"));
        };
        *slot = hex_value(byte).ok_or_else(|| invalid_value(path, "invalid VMess UUID"))?;
        offset += 1;
    }

    let mut id = [0_u8; 16];
    let (pairs, _) = digits.as_chunks::<2>();
    for (output, &[high, low]) in id.iter_mut().zip(pairs) {
        *output = (high << 4) | low;
    }
    Ok(id)
}

const fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn required_string(
    value: Option<Value>,
    parent: &str,
    field: &'static str,
) -> Result<String, ConfigError> {
    let path = field_path(parent, field);
    match value {
        None | Some(Value::Null) => Err(ConfigError::new(
            path,
            ConfigErrorKind::MissingField {
                field: field.to_owned(),
            },
        )),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn parse_required_port(value: Option<Value>, parent: &str) -> Result<u16, ConfigError> {
    let path = field_path(parent, "port");
    let port = match value {
        None | Some(Value::Null) => {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::MissingField {
                    field: "port".to_owned(),
                },
            ));
        }
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(&path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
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
        Err(invalid_value(&path, "VMess endpoint port must be non-zero"))
    } else {
        Ok(port)
    }
}

fn parse_string_or_empty(value: Option<Value>, path: &str) -> Result<String, ConfigError> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn parse_u32_or_zero(value: Option<Value>, path: &str) -> Result<u32, ConfigError> {
    match value {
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

fn parse_array_or_empty(value: Option<Value>, path: &str) -> Result<Vec<Value>, ConfigError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

#[allow(
    clippy::ref_option,
    reason = "JSON presence is inspected without moving values"
)]
fn is_present(value: &Option<Value>) -> bool {
    value.as_ref().is_some_and(|value| !value.is_null())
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
    use super::*;

    const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    #[test]
    fn parses_simplified_outbound_with_default_auto_and_redacted_debug() {
        let plan = parse_vmess_outbound_json(&format!(
            r#"{{
                "address":"edge.example","port":443,"id":"{UUID}",
                "email":"private@example.com","level":7,"experiments":""
            }}"#
        ))
        .unwrap();

        assert_eq!(
            plan.address(),
            &AddressPlan::Domain("edge.example".to_owned())
        );
        assert_eq!(plan.port(), 443);
        assert_eq!(plan.user().id(), ID);
        assert_eq!(plan.user().security(), VmessSecurity::Auto);
        assert_eq!(plan.user().email(), "private@example.com");
        assert_eq!(plan.user().level(), 7);
        let debug = format!("{plan:?}");
        assert!(!debug.contains(UUID));
        assert!(!debug.contains("private@example.com"));
    }

    #[test]
    fn parses_single_vnext_user_with_all_supported_account_fields() {
        let plan = parse_vmess_outbound_json(&format!(
            r#"{{
                "vnext":[{{
                    "address":"2001:db8::1","port":8443,
                    "users":[{{
                        "id":"{UUID}","security":"ChAcHa20-PoLy1305","alterId":0,
                        "email":"nested@example.com","level":3,"experiments":""
                    }}]
                }}]
            }}"#
        ))
        .unwrap();

        assert_eq!(
            plan.address(),
            &AddressPlan::Ip("2001:db8::1".parse().unwrap())
        );
        assert_eq!(plan.port(), 8443);
        assert_eq!(plan.user().id(), ID);
        assert_eq!(plan.user().security(), VmessSecurity::ChaCha20Poly1305);
        assert_eq!(plan.user().email(), "nested@example.com");
        assert_eq!(plan.user().level(), 3);
    }

    #[test]
    fn security_defaults_and_official_spellings_are_ascii_case_insensitive() {
        for (security, expected) in [
            ("", VmessSecurity::Auto),
            ("AUTO", VmessSecurity::Auto),
            ("AeS-128-GcM", VmessSecurity::Aes128Gcm),
            ("CHACHA20-POLY1305", VmessSecurity::ChaCha20Poly1305),
        ] {
            let plan = parse_vmess_outbound_json(&format!(
                r#"{{"address":"edge.example","port":443,"id":"{UUID}","security":"{security}"}}"#
            ))
            .unwrap();
            assert_eq!(plan.user().security(), expected, "security={security}");
        }
    }

    #[test]
    fn unknown_and_legacy_security_values_fail_at_their_source_paths() {
        for security in ["none", "zero", "unknown"] {
            let simplified = parse_vmess_outbound_json(&format!(
                r#"{{"address":"edge.example","port":443,"id":"{UUID}","security":"{security}"}}"#
            ))
            .unwrap_err();
            assert_eq!(simplified.path(), "$.security");
            assert!(matches!(
                simplified.kind(),
                ConfigErrorKind::InvalidValue { .. }
            ));

            let nested = parse_vmess_outbound_json(&format!(
                r#"{{"vnext":[{{"address":"edge.example","port":443,"users":[{{"id":"{UUID}","security":"{security}"}}]}}]}}"#
            ))
            .unwrap_err();
            assert_eq!(nested.path(), "$.vnext[0].users[0].security");
        }
    }

    #[test]
    fn alter_id_accepts_only_numeric_zero() {
        for (alter_id, expected_path) in [
            ("1", "$.alterId"),
            ("-1", "$.alterId"),
            (r#""0""#, "$.alterId"),
            ("null", "$.alterId"),
        ] {
            let result = parse_vmess_outbound_json(&format!(
                r#"{{"address":"edge.example","port":443,"id":"{UUID}","alterId":{alter_id}}}"#
            ));
            if alter_id == "null" {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().path(), expected_path);
            }
        }

        let nested = parse_vmess_outbound_json(&format!(
            r#"{{"vnext":[{{"address":"edge.example","port":443,"users":[{{"id":"{UUID}","alterId":1}}]}}]}}"#
        ))
        .unwrap_err();
        assert_eq!(nested.path(), "$.vnext[0].users[0].alterId");
    }

    #[test]
    fn nonempty_experiments_are_explicitly_unsupported() {
        let simplified = parse_vmess_outbound_json(&format!(
            r#"{{"address":"edge.example","port":443,"id":"{UUID}","experiments":"AuthenticatedLength"}}"#
        ))
        .unwrap_err();
        assert_eq!(simplified.path(), "$.experiments");
        assert!(matches!(
            simplified.kind(),
            ConfigErrorKind::UnsupportedField { field } if field == "experiments"
        ));

        let nested = parse_vmess_outbound_json(&format!(
            r#"{{"vnext":[{{"address":"edge.example","port":443,"users":[{{"id":"{UUID}","experiments":"AuthenticatedLength"}}]}}]}}"#
        ))
        .unwrap_err();
        assert_eq!(nested.path(), "$.vnext[0].users[0].experiments");
    }

    #[test]
    fn simplified_fields_and_vnext_conflict_instead_of_shadowing() {
        for shorthand in [
            r#""address":"simple.example""#,
            r#""id":"00112233-4455-6677-8899-aabbccddeeff""#,
            r#""alterId":0"#,
        ] {
            let error = parse_vmess_outbound_json(&format!(
                r#"{{{shorthand},"vnext":[{{"address":"edge.example","port":443,"users":[{{"id":"{UUID}"}}]}}]}}"#
            ))
            .unwrap_err();
            assert_eq!(error.path(), "$.vnext");
            assert!(matches!(
                error.kind(),
                ConfigErrorKind::ConflictingFields {
                    first: "simplified settings",
                    second: "vnext"
                }
            ));
        }
    }

    #[test]
    fn vnext_and_users_require_exactly_one_element() {
        for (vnext, expected_path) in [
            ("[]", "$.vnext"),
            (
                r#"[{"address":"one.example","port":443,"users":[]},{"address":"two.example","port":443,"users":[]}]"#,
                "$.vnext",
            ),
        ] {
            let error = parse_vmess_outbound_json(&format!(r#"{{"vnext":{vnext}}}"#)).unwrap_err();
            assert_eq!(error.path(), expected_path);
        }

        for users in [
            "[]".to_owned(),
            format!(r#"[{{"id":"{UUID}"}},{{"id":"{UUID}"}}]"#),
        ] {
            let error = parse_vmess_outbound_json(&format!(
                r#"{{"vnext":[{{"address":"edge.example","port":443,"users":{users}}}]}}"#
            ))
            .unwrap_err();
            assert_eq!(error.path(), "$.vnext[0].users");
        }
    }

    #[test]
    fn missing_and_invalid_ids_have_exact_paths() {
        for (id, expected_path) in [
            (None, "$.id"),
            (Some(r#""""#), "$.id"),
            (Some(r#""not-a-uuid""#), "$.id"),
            (
                Some(r#""00112233-4455-6677-8899-aabbccddeeffjunk""#),
                "$.id",
            ),
        ] {
            let id = id.map_or_else(String::new, |id| format!(r#","id":{id}"#));
            let error = parse_vmess_outbound_json(&format!(
                r#"{{"address":"edge.example","port":443{id}}}"#
            ))
            .unwrap_err();
            assert_eq!(error.path(), expected_path);
        }

        let compact = parse_vmess_outbound_json(
            r#"{"address":"edge.example","port":443,"id":"00112233445566778899aabbccddeeff"}"#,
        )
        .unwrap();
        assert_eq!(compact.user().id(), ID);

        let nested = parse_vmess_outbound_json(
            r#"{"vnext":[{"address":"edge.example","port":443,"users":[{}]}]}"#,
        )
        .unwrap_err();
        assert_eq!(nested.path(), "$.vnext[0].users[0].id");
        assert!(matches!(
            nested.kind(),
            ConfigErrorKind::MissingField { field } if field == "id"
        ));
    }

    #[test]
    fn invalid_addresses_ports_and_unknown_fields_fail_closed() {
        let cases = [
            (
                r#"{"port":443,"id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.address",
            ),
            (
                r#"{"address":"","port":443,"id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.address",
            ),
            (
                r#"{"address":"bad address","port":443,"id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.address",
            ),
            (
                r#"{"address":"edge.example","id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":0,"id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":65536,"id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":"443","id":"00112233-4455-6677-8899-aabbccddeeff"}"#,
                "$.port",
            ),
            (
                r#"{"address":"edge.example","port":443,"id":"00112233-4455-6677-8899-aabbccddeeff","unknown":true}"#,
                "$.unknown",
            ),
        ];
        for (source, expected_path) in cases {
            let error = parse_vmess_outbound_json(source).unwrap_err();
            assert_eq!(error.path(), expected_path, "source={source}");
        }

        let nested_unknown = parse_vmess_outbound_json(&format!(
            r#"{{"vnext":[{{"address":"edge.example","port":443,"users":[{{"id":"{UUID}","flow":"xtls-rprx-vision"}}]}}]}}"#
        ))
        .unwrap_err();
        assert_eq!(nested_unknown.path(), "$.vnext[0].users[0].flow");
    }

    #[test]
    fn account_metadata_uses_existing_json_type_conventions() {
        let error = parse_vmess_outbound_json(&format!(
            r#"{{"address":"edge.example","port":443,"id":"{UUID}","email":7}}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.email");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::WrongType { expected: "string" }
        ));

        let error = parse_vmess_outbound_json(&format!(
            r#"{{"address":"edge.example","port":443,"id":"{UUID}","level":-1}}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.level");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::IntegerOutOfRange { target: "u32" }
        ));
    }
}
