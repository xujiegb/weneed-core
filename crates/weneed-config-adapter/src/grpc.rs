// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;

use serde_json::Value;

use crate::config::GeneralLimits;
use crate::json::{JsonObject, parse_root};
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

const MAX_PATH_BYTES: usize = 8 * 1024;
const MAX_AUTHORITY_BYTES: usize = 1024;
const MAX_USER_AGENT_BYTES: usize = 1024;
const DEFAULT_USER_AGENT: &str = "grpc-go/1.68.0";

/// Optional HTTP/2 multi-connection pool configuration for native outbound gRPC (`SSoT:L1503`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcPoolPlan {
    pub max_connections: u32,
    pub scale_up_streams: u32,
    pub max_streams_per_connection: u32,
}

/// The protobuf message used by one gRPC tunnel RPC.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GrpcMode {
    /// A `Hunk` with one singular bytes field.
    #[default]
    Tun,
    /// Xray's `MultiHunk` with an ordered repeated bytes field.
    TunMulti,
}

/// Validated Weneed Core gRPC settings, independent of security and physical dial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrpcPlan {
    service_name: String,
    tun_path_opt: Option<String>,
    tun_multi_path_opt: Option<String>,
    mode: GrpcMode,
    authority: Option<String>,
    idle_timeout: u32,
    health_check_timeout: u32,
    permit_without_stream: bool,
    initial_windows_size: u32,
    user_agent: String,
    is_native: bool,
    pool: Option<GrpcPoolPlan>,
    effective_max_streams_per_connection: u32,
    effective_max_outbound_connections: u32,
}

impl GrpcPlan {
    /// Configured `serviceName`, before applying Xray-compatible path-segment escaping.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Optional escaped ordinary Tun method path (`None` on pure-TunMulti structured inbound).
    #[must_use]
    pub fn tun_path_opt(&self) -> Option<&str> {
        self.tun_path_opt.as_deref()
    }

    /// Optional escaped Xray `TunMulti` method path (`None` on single-mode custom path inbound).
    #[must_use]
    pub fn tun_multi_path_opt(&self) -> Option<&str> {
        self.tun_multi_path_opt.as_deref()
    }

    /// Escaped ordinary Tun method path; never URL-decode it before transmission.
    #[must_use]
    pub fn tun_path(&self) -> &str {
        self.tun_path_opt.as_deref().unwrap_or("")
    }

    /// Escaped Xray `TunMulti` method path.
    #[must_use]
    pub fn tun_multi_path(&self) -> &str {
        self.tun_multi_path_opt.as_deref().unwrap_or("")
    }

    /// Outbound method path selected by `multiMode`.
    ///
    /// Weneed Core registers both paths. Coincident custom names select
    /// `TunMulti`, matching the fixed Xray interop peer.
    #[must_use]
    pub fn path(&self) -> &str {
        match self.mode {
            GrpcMode::Tun => self.tun_path(),
            GrpcMode::TunMulti => self.tun_multi_path(),
        }
    }

    #[must_use]
    pub const fn mode(&self) -> GrpcMode {
        self.mode
    }

    /// Explicit HTTP/2 authority, independent of TLS identity and physical dial.
    #[must_use]
    pub fn authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    /// Seconds without transport activity before a connection-level H2 PING.
    /// Zero preserves gRPC's role-specific handling; it is not an RPC timeout.
    /// If other client keepalive fields enable PING, its minimum interval is 10s (legacy legacy Xray).
    #[must_use]
    pub const fn idle_timeout(&self) -> u32 {
        self.idle_timeout
    }

    /// Seconds allowed for a connection-level PING acknowledgement.
    /// Zero preserves the gRPC default when keepalive has otherwise been enabled.
    #[must_use]
    pub const fn health_check_timeout(&self) -> u32 {
        self.health_check_timeout
    }

    #[must_use]
    pub const fn permit_without_stream(&self) -> bool {
        self.permit_without_stream
    }

    /// Requested client receive-stream window in bytes; zero selects the default.
    /// Legacy legacy Xray clamps smaller positive windows to 65535; native preserves explicit positive values.
    #[must_use]
    pub const fn initial_windows_size(&self) -> u32 {
        self.initial_windows_size
    }

    /// Literal validated User-Agent; empty means omit it.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Whether this plan originated from native JSON configuration.
    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    /// Optional native gRPC multi-connection pool configuration.
    #[must_use]
    pub const fn pool(&self) -> Option<GrpcPoolPlan> {
        self.pool
    }

    /// Resolved single-connection H2 concurrency cap (`minNonZero(general, pool)`).
    #[must_use]
    pub const fn effective_max_streams_per_connection(&self) -> u32 {
        self.effective_max_streams_per_connection
    }

    /// Resolved maximum physical connections (`0` when `pool.maxConnections: 0` and global limit `0`).
    #[must_use]
    pub const fn effective_max_outbound_connections(&self) -> u32 {
        self.effective_max_outbound_connections
    }
}

/// Parses Weneed Core outbound gRPC settings with Xray-compatible tunnel paths.
///
/// # Errors
///
/// Rejects unknown settings, wrong JSON types, invalid authorities, unbounded
/// paths/headers, and browser User-Agent aliases at their original field paths.
pub fn parse_grpc_json(input: &str) -> Result<GrpcPlan, ConfigError> {
    parse_grpc_object(parse_root(input)?, false)
}

pub(crate) fn parse_grpc_value(
    value: Value,
    path: String,
    inbound: bool,
) -> Result<GrpcPlan, ConfigError> {
    parse_grpc_object(JsonObject::from_value(value, path)?, inbound)
}

fn parse_grpc_object(mut object: JsonObject, inbound: bool) -> Result<GrpcPlan, ConfigError> {
    let service_name = take_string(&mut object, "serviceName")?;
    let authority = take_string(&mut object, "authority")?;
    let multi_mode = take_bool(&mut object, "multiMode")?;
    let idle_timeout = take_nonnegative_i32(&mut object, "idle_timeout")?;
    let health_check_timeout = take_nonnegative_i32(&mut object, "health_check_timeout")?;
    let permit_without_stream = take_bool(&mut object, "permit_without_stream")?;
    let initial_windows_size = take_nonnegative_i32(&mut object, "initial_windows_size")?;
    let user_agent = take_string(&mut object, "user_agent")?;

    let path_field = object.field_path("serviceName");
    let authority_field = object.field_path("authority");
    let user_agent_field = object.field_path("user_agent");
    if inbound {
        // These settings only affect the client. Reject effective inbound
        // values so a successful parse implies the settings are applied.
        for (field, effective) in [
            ("authority", !authority.is_empty()),
            ("permit_without_stream", permit_without_stream),
            ("initial_windows_size", initial_windows_size > 0),
            ("user_agent", !user_agent.is_empty()),
        ] {
            if effective {
                return Err(ConfigError::new(
                    object.field_path(field),
                    ConfigErrorKind::UnsupportedField {
                        field: field.to_owned(),
                    },
                ));
            }
        }
    }
    object.finish()?;

    let (tun_path, tun_multi_path) = compile_paths(&service_name, &path_field)?;
    validate_authority(&authority, &authority_field)?;
    let user_agent = compile_user_agent(user_agent, &user_agent_field)?;
    Ok(GrpcPlan {
        service_name,
        tun_path_opt: Some(tun_path),
        tun_multi_path_opt: Some(tun_multi_path),
        mode: if multi_mode {
            GrpcMode::TunMulti
        } else {
            GrpcMode::Tun
        },
        authority: (!authority.is_empty()).then_some(authority),
        idle_timeout,
        health_check_timeout,
        permit_without_stream,
        initial_windows_size,
        user_agent,
        is_native: false,
        pool: None,
        effective_max_streams_per_connection: 0,
        effective_max_outbound_connections: 1,
    })
}

impl GrpcPlan {
    #[allow(
        clippy::too_many_lines,
        reason = "native gRPC transport parser validates inbound/outbound schema fields, warnings, and pool settings cohesively"
    )]
    pub(crate) fn from_native(
        mut settings: JsonObject,
        inbound: bool,
        default_authority: Option<&str>,
        limits: GeneralLimits,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let path_field = settings.field_path("serviceName");
        let (service_name, tun_path_opt, tun_multi_path_opt) =
            parse_native_service_name(settings.take_exact("serviceName"), &path_field, inbound, warnings)?;

        let idle_timeout = take_native_optional_u32(&mut settings, "idleTimeoutSecs")?
            .unwrap_or(0);
        let ping_path = settings.field_path("pingTimeoutSecs");
        let explicit_ping = take_native_optional_u32(&mut settings, "pingTimeoutSecs")?;
        if explicit_ping == Some(0) {
            return Err(invalid(&ping_path, "pingTimeoutSecs must be greater than 0"));
        }
        if idle_timeout == 0 && explicit_ping.is_some() {
            warnings.push(ConfigWarning {
                path: ping_path,
                message: "pingTimeoutSecs has no effect while idleTimeoutSecs is 0".into(),
            });
        }
        let health_check_timeout = explicit_ping.unwrap_or(20);

        if inbound {
            // #4: inbound gRPC rejects multiMode and all outbound-only fields (even zero values).
            settings.finish()?;
            return Ok(Self {
                service_name,
                tun_path_opt,
                tun_multi_path_opt,
                mode: GrpcMode::Tun,
                authority: None,
                idle_timeout,
                health_check_timeout,
                permit_without_stream: false,
                initial_windows_size: 0,
                user_agent: String::new(),
                is_native: true,
                pool: None,
                effective_max_streams_per_connection: 0,
                effective_max_outbound_connections: 1,
            });
        }

        let multi_mode = take_native_optional_bool(&mut settings, "multiMode")?.unwrap_or(false);
        let auth_path = settings.field_path("authority");
        let explicit_auth = take_native_optional_string(&mut settings, "authority")?;
        let authority = if let Some(raw) = explicit_auth.or_else(|| default_authority.map(str::to_owned)) {
            Some(crate::native::transport::normalize_authority(&raw, &auth_path)?)
        } else {
            None
        };

        let permit_path = settings.field_path("permitWithoutStream");
        let permit_without_stream =
            take_native_optional_bool(&mut settings, "permitWithoutStream")?.unwrap_or(false);
        if idle_timeout == 0 && permit_without_stream {
            warnings.push(ConfigWarning {
                path: permit_path,
                message: "permitWithoutStream has no effect while idleTimeoutSecs is 0".into(),
            });
        }

        let ua_path = settings.field_path("userAgent");
        let user_agent = match settings.take_exact("userAgent") {
            None => DEFAULT_USER_AGENT.to_owned(),
            Some(Value::Null) => {
                return Err(invalid(&ua_path, "null is not a native configuration value"));
            }
            Some(Value::String(s)) => {
                // #5: explicit "" omits User-Agent; literal strings including "chrome"/"firefox"/"edge"/"golang" are kept literally.
                if !s.is_empty()
                    && (s.len() > MAX_USER_AGENT_BYTES || !crate::tcp_header::is_valid_h1_header_value(&s))
                {
                    return Err(invalid(&ua_path, "gRPC userAgent must be a bounded ASCII HTTP header"));
                }
                s
            }
            Some(_) => return Err(wrong_type(ua_path, "string")),
        };

        let win_path = settings.field_path("initialWindowBytes");
        let initial_windows_size = take_native_optional_u32(&mut settings, "initialWindowBytes")?
            .unwrap_or(0);
        if initial_windows_size > i32::MAX as u32 {
            return Err(invalid(
                &win_path,
                "initialWindowBytes exceeds HTTP/2 2^31 - 1 window limit",
            ));
        }

        let pool = match settings.take_exact("pool") {
            None => None,
            Some(Value::Null) => {
                return Err(invalid(
                    &settings.field_path("pool"),
                    "null is not a native configuration value",
                ));
            }
            Some(Value::Object(map)) => {
                let pool_obj = JsonObject::from_value(Value::Object(map), settings.field_path("pool"))?;
                Some(parse_native_grpc_pool(pool_obj, limits)?)
            }
            Some(_) => return Err(wrong_type(settings.field_path("pool"), "object")),
        };

        settings.finish()?;

        let (eff_spc, eff_conns) = match pool {
            None => (
                limits.max_streams_per_connection,
                if limits.max_outbound_connections > 0 {
                    limits.max_outbound_connections.min(1)
                } else {
                    1
                },
            ),
            Some(p) => (
                min_non_zero(limits.max_streams_per_connection, p.max_streams_per_connection),
                min_non_zero(limits.max_outbound_connections, p.max_connections),
            ),
        };

        Ok(Self {
            service_name,
            tun_path_opt,
            tun_multi_path_opt,
            mode: if multi_mode {
                GrpcMode::TunMulti
            } else {
                GrpcMode::Tun
            },
            authority,
            idle_timeout,
            health_check_timeout,
            permit_without_stream,
            initial_windows_size,
            user_agent,
            is_native: true,
            pool,
            effective_max_streams_per_connection: eff_spc,
            effective_max_outbound_connections: eff_conns,
        })
    }
}

const fn min_non_zero(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, v) | (v, 0) => v,
        (x, y) if x <= y => x,
        (_, y) => y,
    }
}

fn take_native_optional_string(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::Null) => Err(invalid(&path, "null is not a native configuration value")),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(wrong_type(path, "string")),
    }
}

fn take_native_optional_bool(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<bool>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::Null) => Err(invalid(&path, "null is not a native configuration value")),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(_) => Err(wrong_type(path, "boolean")),
    }
}

fn take_native_optional_u32(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<u32>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::Null) => Err(invalid(&path, "null is not a native configuration value")),
        Some(val) => {
            let raw = crate::native::integer(&path, &val)?;
            let parsed = u32::try_from(raw)
                .map_err(|_| invalid(&path, "integer value exceeds u32 range"))?;
            Ok(Some(parsed))
        }
    }
}

fn parse_native_grpc_pool(
    mut obj: JsonObject,
    limits: GeneralLimits,
) -> Result<GrpcPoolPlan, ConfigError> {
    let pool_path = obj.path().to_owned();
    let max_conns = take_native_optional_u32(&mut obj, "maxConnections")?;
    let scale_up_path = obj.field_path("scaleUpStreams");
    let scale_up = take_native_optional_u32(&mut obj, "scaleUpStreams")?;
    let max_spc = take_native_optional_u32(&mut obj, "maxStreamsPerConnection")?;
    obj.finish()?;

    if max_conns.is_none() && scale_up.is_none() && max_spc.is_none() {
        return Err(invalid(
            &pool_path,
            "gRPC pool object cannot be empty; omit pool for single-connection mode or specify at least one field",
        ));
    }

    let max_connections = max_conns.unwrap_or(4);
    let local_max_spc = max_spc.unwrap_or(0);
    let eff_max_spc = min_non_zero(limits.max_streams_per_connection, local_max_spc);

    let scale_up_streams = match scale_up {
        Some(0) => {
            return Err(invalid(&scale_up_path, "scaleUpStreams must be greater than 0"));
        }
        Some(v) => {
            if (local_max_spc > 0 && v > local_max_spc) || (eff_max_spc > 0 && v > eff_max_spc) {
                return Err(invalid(
                    &scale_up_path,
                    "scaleUpStreams cannot exceed maxStreamsPerConnection",
                ));
            }
            v
        }
        None => {
            if local_max_spc > 0 {
                local_max_spc
            } else if eff_max_spc > 0 {
                4.min(eff_max_spc)
            } else {
                4
            }
        }
    };

    Ok(GrpcPoolPlan {
        max_connections,
        scale_up_streams,
        max_streams_per_connection: local_max_spc,
    })
}

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_control())
}

fn validate_and_escape_custom_path(raw: &str, path_field: &str) -> Result<String, ConfigError> {
    if raw.len() > MAX_PATH_BYTES || has_control_char(raw) {
        return Err(invalid(
            path_field,
            "gRPC serviceName contains control characters or exceeds 8 KiB",
        ));
    }
    if !raw.starts_with('/') || raw == "/" || raw.ends_with('/') || raw.contains('|') {
        return Err(invalid(
            path_field,
            "custom gRPC path must be \"/<service>[/...]/<method>\" without trailing slash or '|'",
        ));
    }
    let segments: Vec<&str> = raw[1..].split('/').collect();
    if segments.len() < 2 || segments.iter().any(|seg| seg.is_empty()) {
        return Err(invalid(
            path_field,
            "custom gRPC path requires at least two non-empty segments",
        ));
    }
    let escaped = segments
        .into_iter()
        .map(escape_segment)
        .collect::<Vec<_>>()
        .join("/");
    let out = format!("/{escaped}");
    if out.len() > MAX_PATH_BYTES {
        return Err(invalid(path_field, "escaped gRPC method path exceeds 8 KiB"));
    }
    Ok(out)
}

fn parse_native_dual_method_service_name(
    s: String,
    path_field: &str,
) -> Result<(String, Option<String>, Option<String>), ConfigError> {
    let Some(last_slash) = s.rfind('/') else {
        return Err(invalid(
            path_field,
            "malformed custom dual-method gRPC serviceName path",
        ));
    };
    if last_slash == 0 || s[..last_slash].contains('|') {
        return Err(invalid(
            path_field,
            "dual-method gRPC path must place \"<a>|<b>\" in the final non-empty segment",
        ));
    }
    let prefix_segments: Vec<&str> = s[1..last_slash].split('/').collect();
    if prefix_segments.is_empty() || prefix_segments.iter().any(|seg| seg.is_empty()) {
        return Err(invalid(
            path_field,
            "custom gRPC serviceName cannot contain empty path segments",
        ));
    }
    let escaped_prefix = prefix_segments
        .into_iter()
        .map(escape_segment)
        .collect::<Vec<_>>()
        .join("/");
    let Some((tun_method, multi_method)) = s[last_slash + 1..].split_once('|') else {
        return Err(invalid(
            path_field,
            "malformed custom dual-method gRPC serviceName path",
        ));
    };
    if tun_method.is_empty() || multi_method.is_empty() {
        return Err(invalid(
            path_field,
            "dual-method gRPC path cannot have empty method names around '|'",
        ));
    }
    let tun_path = format!("/{escaped_prefix}/{}", escape_segment(tun_method));
    let multi_path = format!("/{escaped_prefix}/{}", escape_segment(multi_method));
    if tun_path.len() > MAX_PATH_BYTES || multi_path.len() > MAX_PATH_BYTES {
        return Err(invalid(
            path_field,
            "escaped gRPC method path exceeds 8 KiB",
        ));
    }
    if tun_path == multi_path {
        return Err(invalid(
            path_field,
            "gRPC Tun and TunMulti paths must be distinct (L03-10)",
        ));
    }
    Ok((s, Some(tun_path), Some(multi_path)))
}

fn parse_native_service_name(
    raw: Option<Value>,
    path_field: &str,
    inbound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(String, Option<String>, Option<String>), ConfigError> {
    let Some(val) = raw else {
        return Ok((
            "GunService".to_owned(),
            Some("/GunService/Tun".to_owned()),
            Some("/GunService/TunMulti".to_owned()),
        ));
    };
    match val {
        Value::Null => Err(invalid(path_field, "null is not a native configuration value")),
        Value::String(s) => {
            if s.len() > MAX_PATH_BYTES || has_control_char(&s) {
                return Err(invalid(
                    path_field,
                    "gRPC serviceName contains control characters or exceeds 8 KiB",
                ));
            }
            if s.is_empty() {
                warnings.push(ConfigWarning {
                    path: path_field.to_owned(),
                    message: "empty gRPC serviceName maps to \"//Tun\" and \"//TunMulti\"; prefer a non-empty serviceName when behind reverse proxies or CDNs".into(),
                });
                return Ok((
                    s,
                    Some("//Tun".to_owned()),
                    Some("//TunMulti".to_owned()),
                ));
            }
            if !s.starts_with('/') {
                let esc = escape_segment(&s);
                let tun = format!("/{esc}/Tun");
                let multi = format!("/{esc}/TunMulti");
                if tun.len() > MAX_PATH_BYTES || multi.len() > MAX_PATH_BYTES {
                    return Err(invalid(path_field, "escaped gRPC method path exceeds 8 KiB"));
                }
                return Ok((s, Some(tun), Some(multi)));
            }
            let pipe_count = s.bytes().filter(|&b| b == b'|').count();
            if pipe_count == 0 {
                let custom = validate_and_escape_custom_path(&s, path_field)?;
                let multi = (!inbound).then(|| custom.clone());
                return Ok((s, Some(custom), multi));
            }
            if !inbound {
                return Err(invalid(
                    path_field,
                    "outbound gRPC serviceName cannot use dual-method '|' shorthand",
                ));
            }
            if pipe_count > 1 || s == "/" || s.ends_with('/') {
                return Err(invalid(
                    path_field,
                    "malformed custom dual-method gRPC serviceName path",
                ));
            }
            parse_native_dual_method_service_name(s, path_field)
        }
        Value::Object(map) => {
            if !inbound {
                return Err(wrong_type(path_field.to_owned(), "string"));
            }
            let mut obj = JsonObject::from_value(Value::Object(map), path_field.to_owned())?;
            let tun_field = obj.field_path("tun");
            let tun_raw = take_native_optional_string(&mut obj, "tun")?;
            let multi_field = obj.field_path("tunMulti");
            let multi_raw = take_native_optional_string(&mut obj, "tunMulti")?;
            obj.finish()?;
            if tun_raw.is_none() && multi_raw.is_none() {
                return Err(invalid(
                    path_field,
                    "structured gRPC serviceName object must specify at least \"tun\" or \"tunMulti\"",
                ));
            }
            let tun_path = tun_raw
                .map(|raw| validate_and_escape_custom_path(&raw, &tun_field))
                .transpose()?;
            let multi_path = multi_raw
                .map(|raw| validate_and_escape_custom_path(&raw, &multi_field))
                .transpose()?;
            if let (Some(t), Some(m)) = (&tun_path, &multi_path)
                && t == m
            {
                return Err(invalid(
                    path_field,
                    "gRPC Tun and TunMulti paths must be distinct (L03-10)",
                ));
            }
            Ok((String::new(), tun_path, multi_path))
        }
        _ => Err(wrong_type(
            path_field.to_owned(),
            if inbound {
                "string or object"
            } else {
                "string"
            },
        )),
    }
}

fn take_string(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    match object.take(field)? {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(wrong_type(object.field_path(field), "string")),
    }
}

fn take_bool(object: &mut JsonObject, field: &str) -> Result<bool, ConfigError> {
    match object.take(field)? {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(value),
        Some(_) => Err(wrong_type(object.field_path(field), "boolean")),
    }
}

fn take_nonnegative_i32(object: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_i64()
            .and_then(|value| i32::try_from(value).ok())
            .map(|value| u32::try_from(value).unwrap_or_default())
            .ok_or_else(|| {
                ConfigError::new(
                    object.field_path(field),
                    ConfigErrorKind::IntegerOutOfRange { target: "i32" },
                )
            }),
        Some(_) => Err(wrong_type(
            object.field_path(field),
            "signed 32-bit integer",
        )),
    }
}

fn compile_paths(service_name: &str, path_field: &str) -> Result<(String, String), ConfigError> {
    if service_name.len() > MAX_PATH_BYTES {
        return Err(invalid(path_field, "gRPC serviceName exceeds 8 KiB"));
    }
    let (service, tun, multi) = if service_name.starts_with('/') {
        let last_slash = service_name.rfind('/').unwrap_or(0);
        let service_end = last_slash.max(1);
        let service = service_name[1..service_end]
            .split('/')
            .map(escape_segment)
            .collect::<Vec<_>>()
            .join("/");
        let mut names = service_name[last_slash + 1..].split('|');
        let tun = names.next().unwrap_or_default();
        let multi = names.next().unwrap_or(tun);
        (service, escape_segment(tun), escape_segment(multi))
    } else {
        (
            escape_segment(service_name),
            "Tun".to_owned(),
            "TunMulti".to_owned(),
        )
    };
    let tun_path = format!("/{service}/{tun}");
    let tun_multi_path = format!("/{service}/{multi}");
    if tun_path.len() > MAX_PATH_BYTES || tun_multi_path.len() > MAX_PATH_BYTES {
        return Err(invalid(
            path_field,
            "escaped gRPC method path exceeds 8 KiB",
        ));
    }
    Ok((tun_path, tun_multi_path))
}

// Go net/url.PathEscape semantics for a single segment. Literal '%' is escaped,
// '/' is escaped only within a segment, '+' remains '+', and UTF-8 is bytewise.
fn escape_segment(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@'
            )
        {
            result.push(char::from(byte));
        } else {
            let _ = write!(result, "%{byte:02X}");
        }
    }
    result
}

fn validate_authority(authority: &str, path: &str) -> Result<(), ConfigError> {
    if authority.is_empty() {
        return Ok(());
    }
    let valid = if let Some(ipv6) = authority.strip_prefix('[') {
        ipv6.split_once(']').is_some_and(|(address, suffix)| {
            address.parse::<std::net::Ipv6Addr>().is_ok()
                && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
        })
    } else {
        let (name, port) = authority
            .split_once(':')
            .map_or((authority, None), |(name, port)| (name, Some(port)));
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            && port.is_none_or(valid_port)
    };
    if authority.len() > MAX_AUTHORITY_BYTES || !valid {
        return Err(invalid(
            path,
            "gRPC authority must be a bounded HTTP authority",
        ));
    }
    Ok(())
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn compile_user_agent(value: String, path: &str) -> Result<String, ConfigError> {
    if matches!(value.as_str(), "chrome" | "firefox" | "edge") {
        return Err(invalid(
            path,
            "browser user_agent aliases are unsupported; supply a literal value or golang",
        ));
    }
    if value.len() > MAX_USER_AGENT_BYTES
        || !value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
    {
        return Err(invalid(
            path,
            "gRPC user_agent must be a bounded ASCII HTTP header",
        ));
    }
    Ok(match value.as_str() {
        "" => DEFAULT_USER_AGENT.to_owned(),
        "golang" => String::new(),
        _ => value,
    })
}

fn invalid(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

fn wrong_type(path: String, expected: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::WrongType { expected })
}
