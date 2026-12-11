#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! HTTP/3 物理传输底座（阶段 2，特性开关 `experimental-h3`，默认关闭）。
//!
//! 本 crate 把 bakeoff 已验收的冻结组合产品化：quinn 0.11.12 / quinn-proto
//! 0.11.19 / quinn-udp 0.5.16 + hyperium h3 0.0.8 / h3-quinn 0.0.10 + vendored
//! rustls 0.23.46。设计边界：普通 QUIC TLS over UDP，不使用 Reality，不复用
//! TCP 假设与 H2 连接所有权；0-RTT 双向关闭。
//!
//! 未启用 `experimental-h3` 时本 crate 不编译任何 QUIC/H3 代码，也不向依赖图
//! 引入任何上述包。

#[cfg(feature = "experimental-h3")]
pub use h3;
#[cfg(feature = "experimental-h3")]
pub use h3_quinn;
#[cfg(feature = "experimental-h3")]
pub use quinn;

#[cfg(feature = "experimental-h3")]
pub mod client;
#[cfg(any(feature = "experimental-h3", feature = "quic-congestion"))]
pub mod congestion;
#[cfg(feature = "experimental-h3")]
pub mod endpoint;
#[cfg(feature = "experimental-h3")]
pub mod error;
#[cfg(feature = "experimental-h3")]
pub mod interop;
#[cfg(feature = "experimental-h3")]
pub mod server;
#[cfg(feature = "experimental-h3")]
pub mod task_runtime;
#[cfg(feature = "experimental-h3")]
pub mod tls;
