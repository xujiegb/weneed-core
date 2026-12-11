// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! crate 级类型化错误。

use std::{error::Error, fmt, io};

use crate::task_runtime::TaskFailure;

/// H3 传输底座的统一类型化错误。
///
/// 每一变体对应一个明确的失败域；协议违例（对端行为超出契约）与本地资源
/// 失败分开,便于故障矩阵断言精确归类。
#[derive(Debug)]
pub enum H3Error {
    /// rustls 层失败（证书、私钥、握手配置）。
    Tls(rustls::Error),
    /// QUIC crypto 配置不被 rustls 接受（无可用初始密码套件）。
    QuicCrypto(quinn::crypto::rustls::NoInitialCipherSuite),
    /// endpoint/UDP 底层 IO 失败。
    Io(io::Error),
    /// QUIC 连接发起失败（地址、配置）。
    Connect(quinn::ConnectError),
    /// QUIC 连接建立或维持失败。
    Connection(quinn::ConnectionError),
    /// HTTP 消息构造失败。
    Http(http::Error),
    /// HTTP/3 连接级失败。
    H3Connection(h3::error::ConnectionError),
    /// HTTP/3 流级失败。
    H3Stream(h3::error::StreamError),
    /// 响应发送终结的原始 QUIC 通知；保留 STOP、连接终止和未知失败。
    H3SendCompletion(h3::quic::StreamErrorIncoming),
    /// 驱动任务所有权/排干失败。
    Task(TaskFailure),
    /// 命名步骤超过其预算；字符串为步骤名。
    Timeout(&'static str),
    /// Both terminal processing and its owned cleanup failed; neither is hidden.
    TerminalCleanup {
        primary: Box<Self>,
        cleanup: Box<Self>,
    },
    /// 对端行为违反本 crate 固化的协议契约（typed 协议违例）。
    Protocol(String),
    /// 信任材料（CA/证书/私钥）读取或解析失败。
    TrustMaterial(String),
}

impl fmt::Display for H3Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(formatter, "TLS configuration failed: {error}"),
            Self::QuicCrypto(error) => {
                write!(formatter, "QUIC crypto configuration failed: {error}")
            }
            Self::Io(error) => write!(formatter, "endpoint I/O failed: {error}"),
            Self::Connect(error) => write!(formatter, "QUIC connect failed: {error}"),
            Self::Connection(error) => write!(formatter, "QUIC connection failed: {error}"),
            Self::Http(error) => write!(formatter, "HTTP message construction failed: {error}"),
            Self::H3Connection(error) => write!(formatter, "HTTP/3 connection failed: {error}"),
            Self::H3Stream(error) => write!(formatter, "HTTP/3 stream failed: {error}"),
            Self::H3SendCompletion(error) => {
                write!(formatter, "HTTP/3 send completion failed: {error}")
            }
            Self::Task(error) => write!(formatter, "task ownership failed: {error}"),
            Self::Timeout(step) => write!(formatter, "step timed out: {step}"),
            Self::TerminalCleanup { primary, cleanup } => {
                write!(
                    formatter,
                    "{primary}; terminal cleanup also failed: {cleanup}"
                )
            }
            Self::Protocol(message) => write!(formatter, "protocol violation: {message}"),
            Self::TrustMaterial(message) => {
                write!(formatter, "trust material failed: {message}")
            }
        }
    }
}

impl Error for H3Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::QuicCrypto(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Http(error) => Some(error),
            Self::H3Connection(error) => Some(error),
            Self::H3Stream(error) => Some(error),
            Self::H3SendCompletion(error) => Some(error),
            Self::Task(error) => Some(error),
            Self::TerminalCleanup { primary, .. } => Some(primary.as_ref()),
            Self::Timeout(_) | Self::Protocol(_) | Self::TrustMaterial(_) => None,
        }
    }
}

impl From<rustls::Error> for H3Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<io::Error> for H3Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<quinn::ConnectError> for H3Error {
    fn from(error: quinn::ConnectError) -> Self {
        Self::Connect(error)
    }
}

impl From<quinn::ConnectionError> for H3Error {
    fn from(error: quinn::ConnectionError) -> Self {
        Self::Connection(error)
    }
}

impl From<http::Error> for H3Error {
    fn from(error: http::Error) -> Self {
        Self::Http(error)
    }
}

impl From<h3::error::ConnectionError> for H3Error {
    fn from(error: h3::error::ConnectionError) -> Self {
        Self::H3Connection(error)
    }
}

impl From<h3::error::StreamError> for H3Error {
    fn from(error: h3::error::StreamError) -> Self {
        Self::H3Stream(error)
    }
}

impl From<TaskFailure> for H3Error {
    fn from(error: TaskFailure) -> Self {
        Self::Task(error)
    }
}

/// 构造协议违例错误的便捷入口。
#[must_use]
pub fn protocol_violation(message: impl Into<String>) -> H3Error {
    H3Error::Protocol(message.into())
}
