// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use http::{
    Method,
    uri::{Authority, PathAndQuery},
};
use serde_json::Value;

use crate::json::JsonObject;
use crate::tcp_header::{
    H1HeaderEntry, H1_MAX_LINE_BYTES, H1_WARN_LINE_BYTES, flatten_headers, header_line_wire_len,
    parse_native_header_map, parse_nonempty_dedup_string_list, validate_h1_wire_budget,
    validate_h1_wire_budget_ex,
};
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

/// Allowed HTTP versions for `transport.type: "http"` (`LegacyHttpPlan`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyHttpVersions {
    H1Only,
    H2Only,
    H1AndH2,
}

impl LegacyHttpVersions {
    #[must_use]
    pub const fn allows_h1(self) -> bool {
        matches!(self, Self::H1Only | Self::H1AndH2)
    }

    #[must_use]
    pub const fn allows_h2(self) -> bool {
        matches!(self, Self::H2Only | Self::H1AndH2)
    }
}

/// The request metadata shared by the two legacy HTTP carriers.
#[derive(Clone, Debug)]
pub struct LegacyHttpPlan {
    authority: Authority,
    path: PathAndQuery,
    method: Method,
    versions: LegacyHttpVersions,
    check_authority: bool,
    is_native: bool,
    outbound_authorities: Vec<Authority>,
    inbound_hosts: Vec<String>,
    inbound_method_any: bool,
    ordered_headers: Vec<(String, String)>,
    request_headers: Vec<H1HeaderEntry>,
    response_headers: Vec<(String, String)>,
    idle_timeout_secs: u32,
    ping_timeout_secs: u32,
}

impl LegacyHttpPlan {
    #[must_use]
    pub const fn authority(&self) -> &Authority {
        &self.authority
    }

    #[must_use]
    pub const fn path(&self) -> &PathAndQuery {
        &self.path
    }

    #[must_use]
    pub const fn method(&self) -> &Method {
        &self.method
    }

    #[must_use]
    pub const fn versions(&self) -> LegacyHttpVersions {
        self.versions
    }

    #[must_use]
    pub const fn check_authority(&self) -> bool {
        self.check_authority
    }

    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    #[must_use]
    pub fn outbound_authorities(&self) -> &[Authority] {
        &self.outbound_authorities
    }

    #[must_use]
    pub fn inbound_hosts(&self) -> &[String] {
        &self.inbound_hosts
    }

    #[must_use]
    pub const fn inbound_method_any(&self) -> bool {
        self.inbound_method_any
    }

    #[must_use]
    pub fn ordered_headers(&self) -> &[(String, String)] {
        &self.ordered_headers
    }

    #[must_use]
    pub fn request_headers(&self) -> &[H1HeaderEntry] {
        &self.request_headers
    }

    #[must_use]
    pub fn response_headers(&self) -> &[(String, String)] {
        &self.response_headers
    }

    #[must_use]
    pub const fn idle_timeout_secs(&self) -> u32 {
        self.idle_timeout_secs
    }

    #[must_use]
    pub const fn ping_timeout_secs(&self) -> u32 {
        self.ping_timeout_secs
    }

    #[must_use]
    pub const fn with_versions(mut self, versions: LegacyHttpVersions) -> Self {
        self.versions = versions;
        self
    }

    #[must_use]
    pub const fn with_check_authority(mut self, check_authority: bool) -> Self {
        self.check_authority = check_authority;
        self
    }

    #[allow(
        clippy::too_many_lines,
        reason = "native legacy HTTP transport parser validates path, host, method, and header rules cohesively"
    )]
    pub(crate) fn from_native(
        mut settings: JsonObject,
        inbound: bool,
        versions: LegacyHttpVersions,
        default_authority: Option<&str>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let source = settings.path().to_owned();
        let path_field = settings.field_path("path");
        let path = match settings.take_exact("path") {
            None => PathAndQuery::from_static("/"),
            Some(Value::Null) => {
                return Err(invalid_path(&path_field, "null is not a native configuration value"));
            }
            Some(Value::String(raw)) => {
                if !raw.starts_with('/') || raw.len() > 2048 || raw.contains('#') {
                    return Err(invalid_path(
                        &path_field,
                        "expected an origin-form request target",
                    ));
                }
                raw.parse::<PathAndQuery>().map_err(|_| {
                    invalid_path(&path_field, "expected an origin-form request target")
                })?
            }
            Some(_) => {
                return Err(ConfigError::new(
                    path_field,
                    ConfigErrorKind::WrongType { expected: "string" },
                ));
            }
        };

        let host_field = settings.field_path("host");
        let (authority, check_authority, outbound_authorities, inbound_hosts) =
            if let Some(raw_host) = settings.take_exact("host") {
                let raw_list = parse_nonempty_dedup_string_list(raw_host, &host_field)?;
                let mut seen = HashSet::with_capacity(raw_list.len());
                let mut normalized = Vec::with_capacity(raw_list.len());
                for item in raw_list {
                    let norm = crate::native::transport::normalize_authority(&item, &host_field)?;
                    if !seen.insert(norm.to_ascii_lowercase()) {
                        return Err(invalid_path(&host_field, "duplicate host entry"));
                    }
                    normalized.push(norm);
                }
                let authorities = normalized
                    .iter()
                    .map(|h| {
                        h.parse::<Authority>()
                            .ok()
                            .filter(|a| !a.host().is_empty())
                            .ok_or_else(|| invalid_path(&host_field, "expected a valid HTTP authority"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let Some(primary) = authorities.first().cloned() else {
                    return Err(invalid_path(&host_field, "host list cannot be empty"));
                };
                if inbound {
                    (primary, true, Vec::new(), normalized)
                } else {
                    (primary, true, authorities, Vec::new())
                }
            } else if inbound {
                (Authority::from_static("localhost"), false, Vec::new(), Vec::new())
            } else if let Some(default_host) = default_authority {
                let norm = crate::native::transport::normalize_authority(default_host, &host_field)?;
                let auth = norm
                    .parse::<Authority>()
                    .ok()
                    .filter(|a| !a.host().is_empty())
                    .ok_or_else(|| invalid_path(&host_field, "expected a valid HTTP authority"))?;
                (auth.clone(), true, vec![auth], Vec::new())
            } else {
                return Err(invalid_path(
                    &host_field,
                    "this HTTP backend requires an outbound host",
                ));
            };

        let method_field = settings.field_path("method");
        let (method, inbound_method_any) = match settings.take_exact("method") {
            None => (Method::PUT, inbound),
            Some(Value::Null) => {
                return Err(invalid_path(&method_field, "null is not a native configuration value"));
            }
            Some(Value::String(raw)) => {
                if raw.is_empty()
                    || raw.len() > 64
                    || !raw.bytes().all(crate::ws::is_token)
                {
                    return Err(invalid_path(&method_field, "expected a valid HTTP method"));
                }
                let upper = raw.to_ascii_uppercase();
                if matches!(upper.as_str(), "HEAD" | "TRACE" | "CONNECT") {
                    return Err(invalid_path(
                        &method_field,
                        "method must allow bidirectional application data",
                    ));
                }
                let normalized = if matches!(
                    upper.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
                ) {
                    upper
                } else {
                    raw
                };
                let parsed = Method::from_bytes(normalized.as_bytes())
                    .map_err(|_| invalid_path(&method_field, "expected a valid HTTP method"))?;
                (parsed, false)
            }
            Some(_) => {
                return Err(ConfigError::new(
                    method_field,
                    ConfigErrorKind::WrongType { expected: "string" },
                ));
            }
        };

        let (ordered_headers, request_headers, response_headers) = if inbound {
            let req = match settings.take_exact("requestHeaders") {
                None => Vec::new(),
                Some(val) => {
                    let req_path = settings.field_path("requestHeaders");
                    parse_native_header_map(val, &req_path, &[], false)?
                }
            };
            let resp = match settings.take_exact("responseHeaders") {
                None => Vec::new(),
                Some(val) => {
                    let resp_path = settings.field_path("responseHeaders");
                    flatten_headers(&parse_native_header_map(val, &resp_path, &[], false)?)
                }
            };
            (Vec::new(), req, resp)
        } else {
            let hdrs = match settings.take_exact("headers") {
                None => Vec::new(),
                Some(val) => {
                    let hdr_path = settings.field_path("headers");
                    flatten_headers(&parse_native_header_map(val, &hdr_path, &[], false)?)
                }
            };
            (hdrs, Vec::new(), Vec::new())
        };

        let idle_path = settings.field_path("idleTimeoutSecs");
        let idle_timeout_secs = match settings.take_exact("idleTimeoutSecs") {
            None => 0_u32,
            Some(val) => {
                let raw = crate::native::integer(&idle_path, &val)?;
                u32::try_from(raw)
                    .map_err(|_| invalid_path(&idle_path, "idleTimeoutSecs exceeds u32 range"))?
            }
        };
        let ping_timeout_secs = if inbound {
            if versions == LegacyHttpVersions::H1Only && idle_timeout_secs > 0 {
                warnings.push(ConfigWarning {
                    path: idle_path,
                    message: "idleTimeoutSecs is ignored when httpVersions is [\"h1\"]".into(),
                });
            }
            20_u32
        } else {
            let ping_path = settings.field_path("pingTimeoutSecs");
            let explicit_ping = match settings.take_exact("pingTimeoutSecs") {
                None => None,
                Some(val) => {
                    let raw = crate::native::integer(&ping_path, &val)?;
                    let secs = u32::try_from(raw).map_err(|_| {
                        invalid_path(&ping_path, "pingTimeoutSecs exceeds u32 range")
                    })?;
                    if secs == 0 {
                        return Err(invalid_path(&ping_path, "pingTimeoutSecs must be greater than 0"));
                    }
                    Some(secs)
                }
            };
            if versions == LegacyHttpVersions::H1Only {
                if idle_timeout_secs > 0 {
                    warnings.push(ConfigWarning {
                        path: idle_path,
                        message: "idleTimeoutSecs is ignored when httpVersion is \"h1\"".into(),
                    });
                }
                if explicit_ping.is_some() {
                    warnings.push(ConfigWarning {
                        path: ping_path,
                        message: "pingTimeoutSecs is ignored when httpVersion is \"h1\"".into(),
                    });
                }
            } else if idle_timeout_secs == 0 && explicit_ping.is_some() {
                warnings.push(ConfigWarning {
                    path: ping_path,
                    message: "pingTimeoutSecs has no effect while idleTimeoutSecs is 0".into(),
                });
            }
            explicit_ping.unwrap_or(20)
        };

        settings.finish()?;

        if versions.allows_h1() {
            if inbound {
                let start_len = if inbound_method_any {
                    "PUT ".len() + path.as_str().len() + " HTTP/1.1\r\n".len()
                } else {
                    method.as_str().len() + 1 + path.as_str().len() + " HTTP/1.1\r\n".len()
                };
                let mut req_over_4096 = false;
                let mut req_lens = Vec::new();
                if !inbound_hosts.is_empty() {
                    let mut min_host = usize::MAX;
                    for h in &inbound_hosts {
                        let l = header_line_wire_len("Host", h);
                        if l > H1_MAX_LINE_BYTES {
                            return Err(invalid_path(
                                &source,
                                "HTTP/1.1 Host header exceeds 8192 bytes",
                            ));
                        }
                        req_over_4096 |= l > H1_WARN_LINE_BYTES;
                        min_host = min_host.min(l);
                    }
                    req_lens.push(min_host);
                }
                for (name, vals) in &request_headers {
                    let mut min_val = usize::MAX;
                    for v in vals {
                        let l = header_line_wire_len(name, v);
                        if l > H1_MAX_LINE_BYTES {
                            return Err(invalid_path(
                                &source,
                                "HTTP/1.1 header line exceeds 8192 bytes",
                            ));
                        }
                        req_over_4096 |= l > H1_WARN_LINE_BYTES;
                        min_val = min_val.min(l);
                    }
                    req_lens.push(min_val);
                }
                validate_h1_wire_budget_ex(
                    &source,
                    start_len,
                    &req_lens,
                    req_over_4096,
                    warnings,
                )?;

                let mut resp_lens = vec![header_line_wire_len("Connection", "close")];
                if !response_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
                {
                    resp_lens.push(header_line_wire_len("Cache-Control", "no-store"));
                }
                for (name, val) in &response_headers {
                    resp_lens.push(header_line_wire_len(name, val));
                }
                validate_h1_wire_budget(
                    &source,
                    "HTTP/1.1 200 OK\r\n".len(),
                    &resp_lens,
                    warnings,
                )?;
            } else {
                let start_len =
                    method.as_str().len() + 1 + path.as_str().len() + " HTTP/1.1\r\n".len();
                let mut over_4096 = false;
                let mut max_host_len = 0_usize;
                for auth in &outbound_authorities {
                    let l = header_line_wire_len("Host", auth.as_str());
                    if l > H1_MAX_LINE_BYTES {
                        return Err(invalid_path(
                            &source,
                            "HTTP/1.1 Host header exceeds 8192 bytes",
                        ));
                    }
                    over_4096 |= l > H1_WARN_LINE_BYTES;
                    max_host_len = max_host_len.max(l);
                }
                let mut req_lens = Vec::with_capacity(1 + ordered_headers.len());
                if max_host_len > 0 {
                    req_lens.push(max_host_len);
                }
                for (name, val) in &ordered_headers {
                    req_lens.push(header_line_wire_len(name, val));
                }
                validate_h1_wire_budget_ex(&source, start_len, &req_lens, over_4096, warnings)?;
            }
        }

        Ok(Self {
            authority,
            path,
            method,
            versions,
            check_authority,
            is_native: true,
            outbound_authorities,
            inbound_hosts,
            inbound_method_any,
            ordered_headers,
            request_headers,
            response_headers,
            idle_timeout_secs,
            ping_timeout_secs,
        })
    }
}

pub(crate) fn parse_legacy_http(value: Value, path: String) -> Result<LegacyHttpPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path)?;
    let authority = match object.take("host")? {
        Some(Value::String(host)) if host.len() <= 255 && !host.contains('@') => host
            .parse::<Authority>()
            .ok()
            .filter(|authority| !authority.host().is_empty()),
        _ => None,
    }
    .ok_or_else(|| invalid(&object, "host", "expected a valid HTTP authority"))?;
    let path = match object.take("path")? {
        None | Some(Value::Null) => PathAndQuery::from_static("/"),
        Some(Value::String(path))
            if path.starts_with('/') && path.len() <= 2048 && !path.contains('#') =>
        {
            path.parse()
                .map_err(|_| invalid(&object, "path", "expected an origin-form request target"))?
        }
        _ => {
            return Err(invalid(
                &object,
                "path",
                "expected an origin-form request target",
            ));
        }
    };
    let method = match object.take("method")? {
        None | Some(Value::Null) => Method::PUT,
        Some(Value::String(method)) if method.len() <= 32 => {
            let method = method
                .parse()
                .map_err(|_| invalid(&object, "method", "expected an HTTP method"))?;
            if matches!(method, Method::HEAD | Method::CONNECT) {
                return Err(invalid(
                    &object,
                    "method",
                    "method must allow a bidirectional HTTP body",
                ));
            }
            method
        }
        _ => return Err(invalid(&object, "method", "expected an HTTP method")),
    };
    object.finish()?;
    Ok(LegacyHttpPlan {
        authority: authority.clone(),
        path,
        method,
        versions: LegacyHttpVersions::H1Only,
        check_authority: true,
        is_native: false,
        outbound_authorities: vec![authority.clone()],
        inbound_hosts: vec![authority.as_str().to_owned()],
        inbound_method_any: false,
        ordered_headers: Vec::new(),
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        idle_timeout_secs: 0,
        ping_timeout_secs: 20,
    })
}

fn invalid(object: &JsonObject, field: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(
        object.field_path(field),
        ConfigErrorKind::InvalidValue { reason },
    )
}

fn invalid_path(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StreamNetwork, StreamSecurityPlan, parse_stream_json};

    #[test]
    fn defaults_and_explicit_http_metadata() {
        let h1 =
            parse_stream_json(r#"{"network":"http1","httpSettings":{"host":"test.local:8800"}}"#)
                .unwrap();
        assert_eq!(h1.network(), StreamNetwork::Http1);
        let http = h1.legacy_http().unwrap();
        assert_eq!(http.method(), Method::PUT);
        assert_eq!(http.authority().as_str(), "test.local:8800");
        assert_eq!(http.path().as_str(), "/");
        let h2 = parse_stream_json(
            r#"{
            "network":"h2","security":"tls","tlsSettings":{"serverName":"example.test"},
            "httpSettings":{"host":"another.test","path":"/channel?version=2","method":"POST"}
        }"#,
        )
        .unwrap();
        assert_eq!(h2.network(), StreamNetwork::H2);
        assert_eq!(h2.legacy_http().unwrap().method(), Method::POST);
        assert_eq!(
            h2.legacy_http().unwrap().path().as_str(),
            "/channel?version=2"
        );
        let StreamSecurityPlan::Tls(tls) = h2.security() else {
            panic!("ordinary TLS required")
        };
        assert_eq!(tls.raw_client().unwrap().alpn()[0].as_ref(), "h2");
    }

    #[test]
    fn rejects_incompatible_and_malformed_http_configurations() {
        let cases = [
            r#"{"network":"http1"}"#,
            r#"{"network":"http1","httpSettings":{"host":"x@y"}}"#,
            r#"{"network":"http1","httpSettings":{"host":"x","path":"//x\r\n"}} "#,
            r#"{"network":"http1","httpSettings":{"host":"x","path":"https://example.test/"}}"#,
            r#"{"network":"http1","httpSettings":{"host":"x","method":"CONNECT"}}"#,
            r#"{"network":"http1","security":"tls","httpSettings":{"host":"x"}}"#,
            r#"{"network":"h2","security":"none","httpSettings":{"host":"x"}}"#,
            r#"{"network":"h2","security":"tls","tlsSettings":{"serverName":"x","alpn":["http/1.1"]},"httpSettings":{"host":"x"}}"#,
            r#"{"network":"http1","httpSettings":{"host":"x"},"xhttpSettings":{}}"#,
            r#"{"network":"xhttp","httpSettings":{"host":"x"}}"#,
        ];
        for input in cases {
            assert!(
                parse_stream_json(input).is_err(),
                "unexpectedly accepted {input}"
            );
        }
    }
}
