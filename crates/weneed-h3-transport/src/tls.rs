// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 TLS 配置构造（安全边界固化）。
//!
//! 红线在此模块以类型与常量形式固化：
//!
//! - 普通 QUIC TLS over UDP——只构造 rustls TLS 1.3 配置,不涉及 Reality、
//!   TCP 假设或 H2 连接所有权;
//! - ALPN 恰好为 `h3` 单值;
//! - 0-RTT 双向关闭:客户端 `enable_early_data = false`,服务端
//!   `max_early_data_size = 0`;
//! - 正常证书验证:客户端信任材料由调用方以 [`rustls::RootCertStore`] 提供,
//!   本模块不存在任何跳过验证的构造路径;
//! - 加密提供者固定为产品 rustls 的 aws-lc-rs。

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::H3Error;

/// HTTP/3 的 TLS ALPN 协议标识。
pub const H3_ALPN: &[u8] = b"h3";

/// 构造 H3 服务端 QUIC 配置:TLS 1.3、单证书链、ALPN 恰 `h3`、0-RTT 关闭。
///
/// # Errors
///
/// 证书/私钥不被 rustls 接受或无可用初始密码套件时失败。
pub fn server_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificate_chain, private_key)?;
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    server_config_from_tls(tls)
}

/// Adapts an already validated TLS 1.3 server configuration to HTTP/3.
///
/// # Errors
///
/// Rejects any other ALPN or a TLS configuration without a QUIC cipher suite.
pub fn server_config_from_tls(mut tls: rustls::ServerConfig) -> Result<quinn::ServerConfig, H3Error> {
    if !matches!(tls.alpn_protocols.as_slice(), [alpn] if alpn == H3_ALPN) {
        return Err(crate::error::protocol_violation("HTTP/3 requires exactly h3 ALPN"));
    }
    tls.max_early_data_size = 0;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).map_err(H3Error::QuicCrypto)?,
    )))
}

/// 构造 H3 客户端 QUIC 配置:TLS 1.3、调用方供应的根存储、ALPN 恰 `h3`、
/// 0-RTT 关闭、正常证书与名称验证。
///
/// # Errors
///
/// 密码套件组合不被 rustls 接受时失败。
pub fn client_config(roots: rustls::RootCertStore) -> Result<quinn::ClientConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config_from_tls(tls)
}

/// Adapts an already verified TLS client configuration to QUIC with HTTP/3.
///
/// # Errors
/// Returns an error if the configuration has no usable QUIC cipher suite.
pub fn client_config_from_tls(mut tls: rustls::ClientConfig) -> Result<quinn::ClientConfig, H3Error> {
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    tls.enable_early_data = false;
    let chrome_parrot =
        tls.client_hello_profile() == Some(rustls::client::ClientHelloProfile::Chrome133);
    if chrome_parrot {
        tls.resumption = rustls::client::Resumption::disabled();
    }
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(H3Error::QuicCrypto)?,
    ));
    if chrome_parrot {
        let mut transport = quinn::TransportConfig::default();
        transport.chrome_parrot(true);
        cfg.transport_config(Arc::new(transport));
    }
    Ok(cfg)
}

/// 读取连接握手数据里经 rustls 协商出的 ALPN。
///
/// # Errors
///
/// 握手数据缺失、非 rustls 握手或未协商出 ALPN 时返回协议违例。
pub fn negotiated_alpn(connection: &quinn::Connection) -> Result<Vec<u8>, H3Error> {
    let handshake = connection
        .handshake_data()
        .ok_or_else(|| crate::error::protocol_violation("QUIC handshake data is unavailable"))?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| crate::error::protocol_violation("QUIC handshake data is not rustls data"))?;
    handshake
        .protocol
        .ok_or_else(|| crate::error::protocol_violation("QUIC handshake negotiated no ALPN"))
}

/// 断言连接协商出的 ALPN 恰好为 `h3`。
///
/// # Errors
///
/// ALPN 缺失或不为 `h3` 时返回协议违例。
pub fn ensure_h3_alpn(connection: &quinn::Connection) -> Result<(), H3Error> {
    let alpn = negotiated_alpn(connection)?;
    if alpn == H3_ALPN {
        Ok(())
    } else {
        Err(crate::error::protocol_violation(
            "negotiated ALPN is not exactly h3",
        ))
    }
}
