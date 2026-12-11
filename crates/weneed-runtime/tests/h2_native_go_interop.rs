#![cfg(windows)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Xray peer Core/Reality/H2 interoperability; one exact ignored case per run.
//! Original Sync positives remain; Native cases require only the H2 feature.
use weneed_runtime as runtime_api;
#[path = "h2_native_go_interop/fixture.rs"]
mod fixture;
use fixture::Peer;

#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Reality/H2 network"]
fn sync_stream_one_xray() {
    fixture::run(Peer::Xray, "stream-one").expect("Sync Xray stream-one fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Reality/H2 network"]
fn sync_stream_up_xray() {
    fixture::run(Peer::Xray, "stream-up").expect("Sync Xray stream-up fixture failed");
}

#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_packet_up_xray() {
    fixture::run_native(Peer::Xray, "packet-up")
        .expect("Native Xray packet-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_one_xray() {
    fixture::run_native(Peer::Xray, "stream-one")
        .expect("Native Xray stream-one fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_up_xray() {
    fixture::run_native(Peer::Xray, "stream-up")
        .expect("Native Xray stream-up fixture failed");
}
