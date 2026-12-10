// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(windows)]
//! Fixed-peer basic Core/Reality/H2 interoperability; one exact ignored case per run.
//! Original Sync positives remain; Native cases require only the H2 feature.
use weneed_runtime as runtime_api;
#[path = "h2_native_go_interop/fixture.rs"]
mod fixture;
use fixture::Peer;

#[test]
#[ignore = "requires registered fixed official peer; real local Reality/H2 network"]
fn sync_stream_one_official() {
    fixture::run(Peer::Official, "stream-one").expect("Sync official stream-one fixture failed");
}
#[test]
#[ignore = "requires registered fixed V9D peer; real local Reality/H2 network"]
fn sync_stream_one_v9d() {
    fixture::run(Peer::V9d, "stream-one").expect("Sync V9D stream-one fixture failed");
}
#[test]
#[ignore = "requires registered fixed Final-v27 peer; real local Reality/H2 network"]
fn sync_stream_one_final_v27() {
    fixture::run(Peer::FinalV27, "stream-one").expect("Sync Final-v27 stream-one fixture failed");
}
#[test]
#[ignore = "requires registered fixed Final-v27 peer; real local Reality/H2 network"]
fn sync_stream_up_final_v27() {
    fixture::run(Peer::FinalV27, "stream-up").expect("Sync Final-v27 stream-up fixture failed");
}

#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed official peer; real local Native Core/Reality/H2 network"]
fn native_packet_up_official() {
    fixture::run_native(Peer::Official, "packet-up")
        .expect("Native official packet-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed V9D peer; real local Native Core/Reality/H2 network"]
fn native_packet_up_v9d() {
    fixture::run_native(Peer::V9d, "packet-up").expect("Native V9D packet-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed Final-v27 peer; real local Native Core/Reality/H2 network"]
fn native_packet_up_final_v27() {
    fixture::run_native(Peer::FinalV27, "packet-up")
        .expect("Native Final-v27 packet-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed official peer; real local Native Core/Reality/H2 network"]
fn native_stream_one_official() {
    fixture::run_native(Peer::Official, "stream-one")
        .expect("Native official stream-one fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed V9D peer; real local Native Core/Reality/H2 network"]
fn native_stream_one_v9d() {
    fixture::run_native(Peer::V9d, "stream-one").expect("Native V9D stream-one fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed Final-v27 peer; real local Native Core/Reality/H2 network"]
fn native_stream_one_final_v27() {
    fixture::run_native(Peer::FinalV27, "stream-one")
        .expect("Native Final-v27 stream-one fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed official peer; real local Native Core/Reality/H2 network"]
fn native_stream_up_official() {
    fixture::run_native(Peer::Official, "stream-up")
        .expect("Native official stream-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed V9D peer; real local Native Core/Reality/H2 network"]
fn native_stream_up_v9d() {
    fixture::run_native(Peer::V9d, "stream-up").expect("Native V9D stream-up fixture failed");
}
#[cfg(feature = "experimental-h2-async")]
#[test]
#[ignore = "registered fixed Final-v27 peer; real local Native Core/Reality/H2 network"]
fn native_stream_up_final_v27() {
    fixture::run_native(Peer::FinalV27, "stream-up")
        .expect("Native Final-v27 stream-up fixture failed");
}
