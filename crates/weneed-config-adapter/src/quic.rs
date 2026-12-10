// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigErrorKind};

/// Optional UDP fake packet header obfuscation shared by `quic` and `mkcp`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum UdpFakeHeaderPlan {
    #[default]
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
    Dns {
        domain: Box<str>,
        wire_header: Box<[u8]>,
    },
}

impl UdpFakeHeaderPlan {
    #[must_use]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp | Self::Utp | Self::Wireguard => 4,
            Self::WechatVideo | Self::Dtls => 13,
            Self::Dns { wire_header, .. } => wire_header.len(),
        }
    }

    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub(crate) fn encode_dns_wire_header(domain: &str, path: &str) -> Result<Box<[u8]>, ConfigError> {
        let trimmed = domain.strip_suffix('.').unwrap_or(domain);
        if trimmed.is_empty()
            || trimmed.len() > 253
            || !trimmed.is_ascii()
            || trimmed
                .bytes()
                .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'\\')
        {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::InvalidValue {
                    reason: "invalid DNS fake header domain",
                },
            ));
        }
        let mut wire = Vec::with_capacity(12 + trimmed.len() + 2 + 4);
        wire.extend_from_slice(&[
            0x00, 0x00, // transaction id (filled per datagram)
            0x01, 0x00, // standard query
            0x00, 0x01, // questions = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let qname_start = wire.len();
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(ConfigError::new(
                    path,
                    ConfigErrorKind::InvalidValue {
                        reason: "invalid DNS fake header domain label",
                    },
                ));
            }
            let label_len = u8::try_from(label.len()).map_err(|_| {
                ConfigError::new(
                    path,
                    ConfigErrorKind::InvalidValue {
                        reason: "invalid DNS fake header domain label",
                    },
                )
            })?;
            wire.push(label_len);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0x00);
        if wire.len() - qname_start > 255 {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::InvalidValue {
                    reason: "DNS fake header domain exceeds 255 wire bytes",
                },
            ));
        }
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        Ok(wire.into_boxed_slice())
    }
}

/// Optional `V2Ray` protection around each UDP payload, outside QUIC/TLS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QuicPacketSecurity {
    #[default]
    None,
    Aes128Gcm,
    ChaCha20Poly1305,
}

#[derive(Clone)]
pub struct QuicPlan {
    security: QuicPacketSecurity,
    key: Option<Zeroizing<String>>,
    header: UdpFakeHeaderPlan,
    keep_alive_secs: u32,
    max_idle_timeout_secs: u32,
    max_incoming_streams: u32,
    disable_path_mtu_discovery: bool,
    max_streams_per_connection: u32,
    windows: crate::NativeQuicWindowPlan,
    congestion: crate::NativeQuicCongestion,
    initial_packet_size_bytes: u16,
    gso: bool,
    disable_stateless_reset: bool,
}

impl Default for QuicPlan {
    fn default() -> Self {
        Self {
            security: QuicPacketSecurity::None,
            key: None,
            header: UdpFakeHeaderPlan::None,
            keep_alive_secs: 15,
            max_idle_timeout_secs: 30,
            max_incoming_streams: 100,
            disable_path_mtu_discovery: false,
            max_streams_per_connection: 0,
            windows: crate::NativeQuicWindowPlan::default(),
            congestion: crate::NativeQuicCongestion::default(),
            initial_packet_size_bytes: 1200,
            gso: true,
            disable_stateless_reset: false,
        }
    }
}

impl fmt::Debug for QuicPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicPlan")
            .field("security", &self.security)
            .field("header", &self.header)
            .field("keep_alive_secs", &self.keep_alive_secs)
            .field("max_idle_timeout_secs", &self.max_idle_timeout_secs)
            .field("max_incoming_streams", &self.max_incoming_streams)
            .field(
                "disable_path_mtu_discovery",
                &self.disable_path_mtu_discovery,
            )
            .field(
                "max_streams_per_connection",
                &self.max_streams_per_connection,
            )
            .field("windows", &self.windows)
            .field("congestion", &self.congestion)
            .field("initial_packet_size_bytes", &self.initial_packet_size_bytes)
            .field("gso", &self.gso)
            .field("disable_stateless_reset", &self.disable_stateless_reset)
            .finish_non_exhaustive()
    }
}

pub(crate) struct NativeQuicParams {
    pub(crate) security: QuicPacketSecurity,
    pub(crate) key: Option<Zeroizing<String>>,
    pub(crate) header: UdpFakeHeaderPlan,
    pub(crate) keep_alive_secs: u32,
    pub(crate) max_idle_timeout_secs: u32,
    pub(crate) max_incoming_streams: u32,
    pub(crate) disable_path_mtu_discovery: bool,
    pub(crate) max_streams_per_connection: u32,
    pub(crate) windows: crate::NativeQuicWindowPlan,
    pub(crate) congestion: crate::NativeQuicCongestion,
    pub(crate) initial_packet_size_bytes: u16,
    pub(crate) gso: bool,
    pub(crate) disable_stateless_reset: bool,
}

impl QuicPlan {
    pub(crate) fn from_native(params: NativeQuicParams) -> Self {
        Self {
            security: params.security,
            key: params.key,
            header: params.header,
            keep_alive_secs: params.keep_alive_secs,
            max_idle_timeout_secs: params.max_idle_timeout_secs,
            max_incoming_streams: params.max_incoming_streams,
            disable_path_mtu_discovery: params.disable_path_mtu_discovery,
            max_streams_per_connection: params.max_streams_per_connection,
            windows: params.windows,
            congestion: params.congestion,
            initial_packet_size_bytes: params.initial_packet_size_bytes,
            gso: params.gso,
            disable_stateless_reset: params.disable_stateless_reset,
        }
    }

    #[must_use]
    pub const fn security(&self) -> QuicPacketSecurity {
        self.security
    }

    #[must_use]
    pub fn key(&self) -> Option<&str> {
        self.key.as_ref().map(|key| key.as_str())
    }

    #[must_use]
    pub const fn header(&self) -> &UdpFakeHeaderPlan {
        &self.header
    }

    #[must_use]
    pub const fn keep_alive_secs(&self) -> u32 {
        self.keep_alive_secs
    }

    #[must_use]
    pub const fn max_idle_timeout_secs(&self) -> u32 {
        self.max_idle_timeout_secs
    }

    #[must_use]
    pub const fn max_incoming_streams(&self) -> u32 {
        self.max_incoming_streams
    }

    #[must_use]
    pub const fn effective_max_incoming_streams(&self) -> u32 {
        match (self.max_incoming_streams, self.max_streams_per_connection) {
            (0, 0) => 100,
            (a, 0) => a,
            (0, b) => b,
            (a, b) => {
                if a < b {
                    a
                } else {
                    b
                }
            }
        }
    }

    #[must_use]
    pub const fn disable_path_mtu_discovery(&self) -> bool {
        self.disable_path_mtu_discovery
    }

    #[must_use]
    pub const fn max_streams_per_connection(&self) -> u32 {
        self.max_streams_per_connection
    }

    #[must_use]
    pub const fn windows(&self) -> crate::NativeQuicWindowPlan {
        self.windows
    }

    #[must_use]
    pub const fn congestion(&self) -> crate::NativeQuicCongestion {
        self.congestion
    }

    #[must_use]
    pub const fn initial_packet_size_bytes(&self) -> u16 {
        self.initial_packet_size_bytes
    }

    #[must_use]
    pub const fn gso(&self) -> bool {
        self.gso
    }

    #[must_use]
    pub const fn disable_stateless_reset(&self) -> bool {
        self.disable_stateless_reset
    }
}

pub(crate) fn parse_quic_value(value: Value, path: String) -> Result<QuicPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path)?;
    let security = match object.take("security")? {
        None | Some(Value::Null) => QuicPacketSecurity::None,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("none") => {
            QuicPacketSecurity::None
        }
        Some(Value::String(value)) if value.eq_ignore_ascii_case("aes-128-gcm") => {
            QuicPacketSecurity::Aes128Gcm
        }
        Some(Value::String(value)) if value.eq_ignore_ascii_case("chacha20-poly1305") => {
            QuicPacketSecurity::ChaCha20Poly1305
        }
        _ => {
            return Err(invalid(
                &object,
                "security",
                "unsupported V2Ray QUIC packet security",
            ));
        }
    };
    let key = match object.take("key")? {
        None | Some(Value::Null) => Zeroizing::new(String::new()),
        Some(Value::String(key)) => Zeroizing::new(key),
        _ => return Err(invalid(&object, "key", "V2Ray QUIC key must be a string")),
    };
    if security == QuicPacketSecurity::None {
        if !key.is_empty() {
            return Err(invalid(
                &object,
                "key",
                "V2Ray QUIC key requires packet encryption",
            ));
        }
    } else if key.is_empty() || key.len() > 1024 {
        return Err(invalid(
            &object,
            "key",
            "V2Ray QUIC key requires 1 to 1024 UTF-8 bytes",
        ));
    }
    if let Some(value) = object.take("header")?.filter(|value| !value.is_null()) {
        let mut header = JsonObject::from_value(value, object.field_path("header"))?;
        match header.take("type")? {
            None | Some(Value::Null) => {}
            Some(Value::String(value)) if value.eq_ignore_ascii_case("none") => {}
            _ => {
                return Err(invalid(
                    &header,
                    "type",
                    "V2Ray QUIC header type must be none",
                ));
            }
        }
        header.finish()?;
    }
    object.finish()?;
    Ok(QuicPlan {
        security,
        key: (!key.is_empty()).then_some(key),
        windows: crate::NativeQuicWindowPlan::default(),
        ..QuicPlan::default()
    })
}

fn invalid(object: &JsonObject, field: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(
        object.field_path(field),
        ConfigErrorKind::InvalidValue { reason },
    )
}

#[cfg(test)]
mod tests {
    use crate::{QuicPacketSecurity, StreamNetwork, parse_stream_json};

    #[test]
    fn keeps_tls_and_packet_protection_separate() {
        let plan = parse_stream_json(
            r#"{"network":"quic","security":"tls","tlsSettings":{"serverName":"quic.test","alpn":["h3"]},"quicSettings":{"security":"aes-128-gcm","key":"synthetic-secret","header":{"type":"none"}}}"#,
        ).unwrap();
        assert_eq!(plan.network(), StreamNetwork::Quic);
        let quic = plan.quic().unwrap();
        assert_eq!(quic.security(), QuicPacketSecurity::Aes128Gcm);
        assert_eq!(quic.key(), Some("synthetic-secret"));
        assert!(!format!("{plan:?}").contains("synthetic-secret"));
        let crate::StreamSecurityPlan::Tls(tls) = plan.security() else {
            panic!("expected TLS");
        };
        assert_eq!(tls.alpn()[0].as_ref(), "h3");
        assert!(!tls.has_h3_capability());
    }
}
