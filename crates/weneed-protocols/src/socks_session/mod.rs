// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(all(test, windows))]
use std::io;
#[cfg(all(test, windows))]
use std::net::TcpStream;
#[cfg(all(test, windows))]
use std::sync::OnceLock;
#[cfg(all(test, windows))]
use std::sync::atomic::AtomicBool;
#[cfg(all(test, windows))]
use std::time::{Duration, Instant};

#[cfg(all(test, windows))]
use weneed_reality_server_flight::CancellationToken;
#[cfg(all(test, windows))]
use weneed_socks_wire::SocksReplyCode;

#[cfg(all(test, windows))]
use crate::socks_handshake::SocksReplyVersion;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
#[path = "../unit_tests/socks_packet_eof_test_hooks.rs"]
pub mod packet_eof_test_hooks;

#[path = "../socks_relay_io.rs"]
mod relay_io;

#[cfg(feature = "experimental-h2-async")]
#[path = "../socks_relay_error_observation.rs"]
mod relay_error_observation;

pub use weneed_xhttp::socks_types::{
    SocksRelayDirection, SocksRelayOperation, SocksReplyPrimaryFailure, SocksSessionError,
    SocksSessionTermination,
};

mod relay;
mod reply_abort;
mod session;

#[cfg(all(test, windows))]
use reply_abort::{FlowControl, write_windows_connect_reply};

pub use session::{SocksRelayIoStage, SocksRelayIoFact, SocksSessionPolicy, SocksSessionPolicyError, SocksSessionDispatcher, serve_socks_session, SocksSessionObservedResult, serve_socks_session_observed, serve_socks_session_observed_with_core_context};
pub use reply_abort::{write_initial_payload_bytes, InitialPayloadControl, RelayAbort};
pub use relay::{RelayDirectionOutcome, SocksRelayDirectionProgress, SocksRelayProgress, run_scoped_relay_pair, classify_relay_half_close_error, relay_read_error_outcome, classify_relay_outcomes};
#[cfg(feature = "transport-xhttp")]
pub use relay::relay_xhttp_tcp;
#[cfg(test)]
pub use relay::classify_h1_downlink_error_for_test;
#[cfg(test)]
pub use relay::classify_h2_read_error_for_test;
#[cfg(feature = "experimental-h1-async-client")]
pub use relay::relay_terminal_diagnostic;

#[cfg(all(test, windows))]
#[path = "../unit_tests/socks_windows_frontend_reply_controls.rs"]
mod windows_frontend_reply_controls;

#[cfg(all(test, windows))]
#[path = "../unit_tests/socks_relay_source_controls.rs"]
mod relay_source_controls;
