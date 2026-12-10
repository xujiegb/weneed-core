// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Exercise the actual four-role H2 fixture dialer through an ordinary test
//! harness. The custom benchmark itself remains a supervised role executable.

#[allow(
    dead_code,
    reason = "Reuse the whole real fixture configuration module without a mirrored test implementation"
)]
mod common {
    include!("../benches/h2_socks_comparison/common.rs");
    include!("h2_fixture_dial_support/common_controls.rs");
}

#[allow(
    dead_code,
    reason = "Reuse the whole real role module so these controls call the production fixture ExactDialer"
)]
mod roles {
    include!("../benches/h2_socks_comparison/roles.rs");
    include!("h2_fixture_dial_support/role_controls.rs");
}
