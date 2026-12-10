// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real fixed-Go same-config/port fallback; existing private Sync probe only.
use crate::h2_go_test_support::fixture;

fn run(peer: fixture::Peer, mode: &str) -> Result<(), String> {
    fixture::run_fallback(peer, mode, |plan| {
        let probe =
            std::sync::Arc::new(crate::socks_listener::SyncSessionCompletionProbe::default());
        let plan = plan.with_sync_test_completion(std::sync::Arc::clone(&probe));
        let wait: fixture::SyncCompletionWait = Box::new(move |peer, deadline| {
            let record = probe
                .wait_peer(peer, deadline)
                .map_err(|error| error.to_string())?;
            if record.inbound_index != 0
                || record.accepted_sequence != 0
                || record.panicked
                || record.terminal != Some(Ok(crate::SocksSessionTermination::EndOfStream))
            {
                return Err(format!(
                    "original Sync worker did not return normal completion: {record:?}"
                ));
            }
            Ok(format!("{record:?}"))
        });
        (plan, wait)
    })
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_packet_up_official() -> Result<(), String> {
    run(fixture::Peer::Official, "packet-up")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_packet_up_v9d() -> Result<(), String> {
    run(fixture::Peer::V9d, "packet-up")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_packet_up_final_v27() -> Result<(), String> {
    run(fixture::Peer::FinalV27, "packet-up")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_one_official() -> Result<(), String> {
    run(fixture::Peer::Official, "stream-one")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_one_v9d() -> Result<(), String> {
    run(fixture::Peer::V9d, "stream-one")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_one_final_v27() -> Result<(), String> {
    run(fixture::Peer::FinalV27, "stream-one")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_up_official() -> Result<(), String> {
    run(fixture::Peer::Official, "stream-up")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_up_v9d() -> Result<(), String> {
    run(fixture::Peer::V9d, "stream-up")
}

#[test]
#[ignore = "registered fixed Go; actual same-config same-port Native then Sync, externally repeated three times"]
fn native_to_sync_stream_up_final_v27() -> Result<(), String> {
    run(fixture::Peer::FinalV27, "stream-up")
}
