// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Internal `#[cfg(test)]` helpers for white-box unit tests inside `weneed-xhttp`.
//! Never compiled into production builds or exposed to downstream crates.

use std::io;

use weneed_reality_server_flight::CancellationToken;

use crate::socks_types::{
    SocksRelayDirection, SocksRelayOperation, SocksSessionError, SocksSessionTermination,
};

// =========================================================================
// 1. Minimal TLS 1.3 wire record fixtures (for Vision stream/relay tests)
// =========================================================================

fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![content_type, version[0], version[1]];
    wire.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn tls_handshake(handshake_type: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = vec![handshake_type, length[1], length[2], length[3]];
    out.extend_from_slice(body);
    out
}

pub(crate) fn tls13_client_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x01], &tls_handshake(1, &body))
}

pub(crate) fn tls13_server_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x03], &tls_handshake(2, &body))
}

pub(crate) fn tls13_app_record(payload: &[u8]) -> Vec<u8> {
    tls_record(23, [0x03, 0x03], payload)
}

// =========================================================================
// 2. Local mirror of SOCKS downlink read-error classification (test-only)
// =========================================================================

pub(crate) fn classify_h1_downlink_error_for_test(
    error: &io::Error,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    classify_h2_read_error_for_test(SocksRelayDirection::Downlink, error, cancellation)
}

pub(crate) fn classify_h2_read_error_for_test(
    direction: SocksRelayDirection,
    error: &io::Error,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    if direction == SocksRelayDirection::Downlink
        && (crate::xhttp_reliable_downlink::h1_caller_read_was_cancelled(error, cancellation)
            || crate::xhttp_reliable_downlink::h2_caller_read_was_cancelled(error, cancellation)
            || crate::vless_xhttp_client::h2_vless_response_caller_read_was_cancelled(
                error,
                cancellation,
            ))
    {
        return Ok(SocksSessionTermination::Cancelled);
    }
    Err(SocksSessionError::RelayIo {
        direction,
        operation: SocksRelayOperation::Read,
        kind: error.kind(),
    })
}
