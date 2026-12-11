// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! loopback 互通契约（与 quic-go 对等端共享的请求/响应形状）。
//!
//! 本模块的常量与构造/校验函数即批次 D quic-go 双方向互通的协议契约,
//! 与冻结 Go 对等端 `main.go` 逐条对应:POST `/interop`、authority
//! `localhost:port`、`content-type: application/octet-stream`、
//! `x-interop-version: 1`、26 字节请求体、27 字节响应体、status 200。

use http::{HeaderMap, Method, Request, Response, StatusCode};

use crate::error::{H3Error, protocol_violation};

/// 互通请求路径。
pub const REQUEST_PATH: &str = "/interop";
/// 互通 TLS 服务器名。
pub const SERVER_NAME: &str = "localhost";
/// 26 字节请求体（冻结字节串）。
pub const REQUEST_BODY: &[u8] = b"phase6-quinn-h3-request-v1";
/// 27 字节响应体（冻结字节串）。
pub const RESPONSE_BODY: &[u8] = b"phase6-quinn-h3-response-v1";
/// 互通标记头名。
pub const MARKER_HEADER: &str = "x-interop-version";
/// 互通标记头值。
pub const MARKER_VALUE: &str = "1";
/// 互通 content-type 值。
pub const CONTENT_TYPE_VALUE: &str = "application/octet-stream";

/// 构造互通 POST 请求（`/interop` + 两个契约头）。
///
/// # Errors
///
/// `http` 请求构造失败时返回错误（authority 含非法字符等）。
pub fn interop_request(authority: &str) -> Result<Request<()>, H3Error> {
    Ok(Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{REQUEST_PATH}"))
        .header("content-type", CONTENT_TYPE_VALUE)
        .header(MARKER_HEADER, MARKER_VALUE)
        .body(())?)
}

/// 构造互通 200 响应（两个契约头）。
///
/// # Errors
///
/// `http` 响应构造失败时返回错误。
pub fn interop_response() -> Result<Response<()>, H3Error> {
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", CONTENT_TYPE_VALUE)
        .header(MARKER_HEADER, MARKER_VALUE)
        .body(())?)
}

/// 校验服务端收到的请求头是否符合互通契约（method/URI/两个契约头）。
///
/// # Errors
///
/// 任一字段不符即返回协议违例。
pub fn verify_request_head(request: &Request<()>, expected_authority: &str) -> Result<(), H3Error> {
    if request.method() != Method::POST {
        return Err(protocol_violation("request method is not POST"));
    }
    let expected_uri: http::Uri = format!("https://{expected_authority}{REQUEST_PATH}")
        .parse()
        .map_err(|_| protocol_violation("expected authority is not a valid URI authority"))?;
    if request.uri() != &expected_uri {
        return Err(protocol_violation("request URI mismatch"));
    }
    verify_contract_headers(request.headers())
}

/// 校验响应状态与契约头（200 + 两个契约头）。
///
/// # Errors
///
/// 状态非 200 或契约头缺失/不符即返回协议违例。
pub fn verify_response_head(status: StatusCode, headers: &HeaderMap) -> Result<(), H3Error> {
    if status != StatusCode::OK {
        return Err(protocol_violation("response status is not 200"));
    }
    verify_contract_headers(headers)
}

fn verify_contract_headers(headers: &HeaderMap) -> Result<(), H3Error> {
    if headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some(CONTENT_TYPE_VALUE)
    {
        return Err(protocol_violation("content-type mismatch"));
    }
    if headers
        .get(MARKER_HEADER)
        .and_then(|value| value.to_str().ok())
        != Some(MARKER_VALUE)
    {
        return Err(protocol_violation("interop marker is missing"));
    }
    Ok(())
}
