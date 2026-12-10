// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::quic::UdpFakeHeaderPlan;
use crate::{ConfigError, ConfigErrorKind};

/// Outer UDP packet obfuscation layer for `mkcp` (`Xray` `salamander` finalmask).
#[derive(Clone, Default, Eq, PartialEq)]
pub enum MkcpObfsPlan {
    #[default]
    None,
    Salamander {
        password: Zeroizing<String>,
    },
}

impl fmt::Debug for MkcpObfsPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("MkcpObfsPlan::None"),
            Self::Salamander { .. } => f
                .debug_struct("MkcpObfsPlan::Salamander")
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

impl MkcpObfsPlan {
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Salamander { .. } => 8,
        }
    }

    #[must_use]
    pub fn password(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Salamander { password } => Some(password.as_str()),
        }
    }
}

/// UDP packet framing for the VLESS mKCP reliable stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MkcpMode {
    /// `V2Ray` packet framing, with optional seed-based AES-128-GCM.
    #[default]
    Legacy,
    /// Current Xray mKCP segments directly in UDP.
    Xray,
}

/// Validated mKCP wire settings.
#[derive(Clone)]
pub struct MkcpPlan {
    mode: MkcpMode,
    seed: Option<Zeroizing<String>>,
    header: UdpFakeHeaderPlan,
    obfs: MkcpObfsPlan,
    mtu: u16,
    tti: u16,
    uplink_capacity_mbps: u32,
    downlink_capacity_mbps: u32,
    congestion: bool,
    read_buffer_bytes: u32,
    write_buffer_bytes: u32,
    cwnd_multiplier: u32,
    max_sending_window_bytes: u32,
}

impl Default for MkcpPlan {
    fn default() -> Self {
        Self {
            mode: MkcpMode::Legacy,
            seed: None,
            header: UdpFakeHeaderPlan::None,
            obfs: MkcpObfsPlan::None,
            mtu: 1350,
            tti: 50,
            uplink_capacity_mbps: 5,
            downlink_capacity_mbps: 20,
            congestion: false,
            read_buffer_bytes: 2_097_152,
            write_buffer_bytes: 2_097_152,
            cwnd_multiplier: 1,
            max_sending_window_bytes: 2_097_152,
        }
    }
}

impl fmt::Debug for MkcpPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MkcpPlan")
            .field("mode", &self.mode)
            .field("header", &self.header)
            .field("obfs", &self.obfs)
            .field("mtu", &self.mtu)
            .field("tti", &self.tti)
            .field("uplink_capacity_mbps", &self.uplink_capacity_mbps)
            .field("downlink_capacity_mbps", &self.downlink_capacity_mbps)
            .field("congestion", &self.congestion)
            .field("read_buffer_bytes", &self.read_buffer_bytes)
            .field("write_buffer_bytes", &self.write_buffer_bytes)
            .field("cwnd_multiplier", &self.cwnd_multiplier)
            .field("max_sending_window_bytes", &self.max_sending_window_bytes)
            .finish_non_exhaustive()
    }
}

pub(crate) struct NativeMkcpParams {
    pub(crate) mode: MkcpMode,
    pub(crate) seed: Option<Zeroizing<String>>,
    pub(crate) header: UdpFakeHeaderPlan,
    pub(crate) obfs: MkcpObfsPlan,
    pub(crate) mtu: u16,
    pub(crate) tti: u16,
    pub(crate) uplink_capacity_mbps: u32,
    pub(crate) downlink_capacity_mbps: u32,
    pub(crate) congestion: bool,
    pub(crate) read_buffer_bytes: u32,
    pub(crate) write_buffer_bytes: u32,
    pub(crate) cwnd_multiplier: u32,
    pub(crate) max_sending_window_bytes: u32,
}

impl MkcpPlan {
    pub(crate) fn from_native(params: NativeMkcpParams) -> Self {
        Self {
            mode: params.mode,
            seed: params.seed,
            header: params.header,
            obfs: params.obfs,
            mtu: params.mtu,
            tti: params.tti,
            uplink_capacity_mbps: params.uplink_capacity_mbps,
            downlink_capacity_mbps: params.downlink_capacity_mbps,
            congestion: params.congestion,
            read_buffer_bytes: params.read_buffer_bytes,
            write_buffer_bytes: params.write_buffer_bytes,
            cwnd_multiplier: params.cwnd_multiplier,
            max_sending_window_bytes: params.max_sending_window_bytes,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> MkcpMode {
        self.mode
    }

    #[must_use]
    pub fn seed(&self) -> Option<&str> {
        self.seed.as_ref().map(|seed| seed.as_str())
    }

    #[must_use]
    pub const fn header(&self) -> &UdpFakeHeaderPlan {
        &self.header
    }

    #[must_use]
    pub const fn obfs(&self) -> &MkcpObfsPlan {
        &self.obfs
    }

    /// Local send limit on the complete UDP payload.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Local send and retransmission timer interval in milliseconds.
    #[must_use]
    pub const fn tti(&self) -> u16 {
        self.tti
    }

    #[must_use]
    pub const fn uplink_capacity_mbps(&self) -> u32 {
        self.uplink_capacity_mbps
    }

    #[must_use]
    pub const fn downlink_capacity_mbps(&self) -> u32 {
        self.downlink_capacity_mbps
    }

    #[must_use]
    pub const fn congestion(&self) -> bool {
        self.congestion
    }

    #[must_use]
    pub const fn read_buffer_bytes(&self) -> u32 {
        self.read_buffer_bytes
    }

    #[must_use]
    pub const fn write_buffer_bytes(&self) -> u32 {
        self.write_buffer_bytes
    }

    #[must_use]
    pub const fn cwnd_multiplier(&self) -> u32 {
        self.cwnd_multiplier
    }

    #[must_use]
    pub const fn max_sending_window_bytes(&self) -> u32 {
        self.max_sending_window_bytes
    }
}

pub(crate) fn parse_mkcp_value(value: Value, path: String) -> Result<MkcpPlan, ConfigError> {
    let mut input = JsonObject::from_value(value, path)?;
    let mode = match input.take("mode")? {
        None | Some(Value::Null) => MkcpMode::Legacy,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("legacy") => MkcpMode::Legacy,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("xray") => MkcpMode::Xray,
        _ => return Err(invalid(&input, "mode", "mKCP mode must be legacy or xray")),
    };
    let mut plan = MkcpPlan {
        mode,
        ..MkcpPlan::default()
    };
    if let Some(value) = input.take("seed")?.filter(|value| !value.is_null()) {
        let Value::String(seed) = value else {
            return Err(invalid(&input, "seed", "mKCP seed must be a string"));
        };
        let seed = Zeroizing::new(seed);
        if plan.mode != MkcpMode::Legacy || seed.is_empty() || seed.len() > 1024 {
            return Err(invalid(
                &input,
                "seed",
                "mKCP seed requires legacy mode and 1 to 1024 UTF-8 bytes",
            ));
        }
        plan.seed = Some(seed);
    }
    if let Some(header) = input.take("header")?.filter(|value| !value.is_null()) {
        let mut header = JsonObject::from_value(header, input.field_path("header"))?;
        match header.take("type")? {
            None | Some(Value::Null) => {}
            Some(Value::String(value)) if value.eq_ignore_ascii_case("none") => {}
            _ => return Err(invalid(&header, "type", "mKCP header type must be none")),
        }
        header.finish()?;
    }
    plan.mtu = take_range(
        &mut input,
        "mtu",
        plan.mtu,
        576..=1460,
        "mKCP MTU must be 576 to 1460",
    )?;
    plan.tti = take_range(
        &mut input,
        "tti",
        plan.tti,
        10..=100,
        "mKCP TTI must be 10 to 100 ms",
    )?;
    input.finish()?;
    Ok(plan)
}

fn take_range(
    input: &mut JsonObject,
    field: &str,
    default: u16,
    range: std::ops::RangeInclusive<u16>,
    reason: &'static str,
) -> Result<u16, ConfigError> {
    let Some(value) = input.take(field)?.filter(|value| !value.is_null()) else {
        return Ok(default);
    };
    value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| range.contains(value))
        .ok_or_else(|| invalid(input, field, reason))
}

fn invalid(input: &JsonObject, field: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(
        input.field_path(field),
        ConfigErrorKind::InvalidValue { reason },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StreamNetwork, parse_stream_json};

    #[test]
    fn defaults_and_legacy_seed_are_explicitly_distinct() {
        let legacy = parse_stream_json(r#"{"network":"kcp"}"#).unwrap();
        let xray =
            parse_stream_json(r#"{"network":"mkcp","kcpSettings":{"mode":"xray"}}"#).unwrap();
        let seeded = parse_stream_json(
            r#"{"network":"mkcp","kcpSettings":{"mode":"legacy","seed":"secret-test","header":{"type":"none"},"mtu":1200,"tti":20}}"#,
        ).unwrap();
        assert_eq!(legacy.network(), StreamNetwork::Mkcp);
        let legacy = legacy.mkcp().unwrap();
        assert_eq!(
            (legacy.mode(), legacy.seed(), legacy.mtu(), legacy.tti()),
            (MkcpMode::Legacy, None, 1350, 50)
        );
        assert_eq!(xray.mkcp().unwrap().mode(), MkcpMode::Xray);
        let seeded = seeded.mkcp().unwrap();
        assert_eq!(
            (seeded.seed(), seeded.mtu(), seeded.tti()),
            (Some("secret-test"), 1200, 20)
        );
        assert!(!format!("{seeded:?}").contains("secret-test"));
    }

    #[test]
    fn unsupported_combinations_have_specific_paths() {
        for (input, path) in [
            (r#"{"network":"mkcp","security":"tls"}"#, "$.security"),
            (r#"{"network":"mkcp","tlsSettings":{}}"#, "$.tlsSettings"),
            (
                r#"{"network":"mkcp","kcpSettings":{"mode":"xray","seed":"secret-test"}}"#,
                "$.kcpSettings.seed",
            ),
            (
                r#"{"network":"mkcp","kcpSettings":{"seed":""}}"#,
                "$.kcpSettings.seed",
            ),
            (
                r#"{"network":"mkcp","kcpSettings":{"header":{"type":"srtp"}}}"#,
                "$.kcpSettings.header.type",
            ),
            (
                r#"{"network":"mkcp","kcpSettings":{"tti":0}}"#,
                "$.kcpSettings.tti",
            ),
            (
                r#"{"network":"mkcp","kcpSettings":{"mtu":1500}}"#,
                "$.kcpSettings.mtu",
            ),
            (
                r#"{"network":"mkcp","kcpSettings":{"header":{"extra":false}}}"#,
                "$.kcpSettings.header.extra",
            ),
            (
                r#"{"network":"tcp","kcpSettings":{"seed":"secret-test"}}"#,
                "$.kcpSettings",
            ),
        ] {
            let error = parse_stream_json(input).unwrap_err();
            assert_eq!(error.path(), path);
            assert!(!error.to_string().contains("secret-test"));
        }
    }
}
