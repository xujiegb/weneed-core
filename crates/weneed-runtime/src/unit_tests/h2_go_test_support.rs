// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared fixed-Go helpers for the Windows H2 library tests.
use crate as runtime_api;

#[path = "../../tests/h2_native_go_interop/fixture.rs"]
#[allow(
    dead_code,
    reason = "Reuse original fixed-peer identity and process/observation ownership"
)]
pub(crate) mod fixture;
