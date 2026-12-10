// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write;
use std::sync::Arc;

use weneed_transport_core::downlink::{
    DownlinkFrame, DownlinkFrameType, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE, RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD, RELIABLE_DOWNLINK_PREFACE,
    RELIABLE_DOWNLINK_RECONNECT_DELAY, RELIABLE_DOWNLINK_RECOVERY_TIMEOUT,
    RELIABLE_DOWNLINK_REPLAY_BYTES,
};
use weneed_transport_core::{
    AmbiguousPacketFailure, PACKET_ACK_HEADER_NAME, PacketAckHeader, PacketAckScope,
    PacketAttemptOutcome, PacketProgress, PacketReady, PacketRetryPolicy, packet_payload_digest,
};

const ORACLE: &str = include_str!("../fixtures/v9d-xhttp-transport.txt");
const FRAME_VALUE: u64 = 0x0102_0304_0506_0708;

fn oracle_value(key: &str) -> &'static str {
    let prefix = format!("{key}|");
    let mut matches = ORACLE.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = matches
        .next()
        .unwrap_or_else(|| panic!("missing oracle key {key}"));
    assert!(matches.next().is_none(), "duplicate oracle key {key}");
    value
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn retry_delay_millis() -> u128 {
    let scope = Arc::new(PacketAckScope::new());
    let (first, attempt) = PacketReady::new(Arc::clone(&scope), 7, b"proof".to_vec())
        .unwrap()
        .begin();
    let expected_ack = attempt.expected_ack().to_vec();
    assert!(matches!(
        first.complete(PacketAttemptOutcome::Response {
            status: 200,
            ack: PacketAckHeader::Value(&expected_ack),
        }),
        PacketProgress::Delivered(_)
    ));

    let (second, _) = PacketReady::new(scope, 8, b"retry".to_vec())
        .unwrap()
        .begin();
    match second.complete(PacketAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::ConnectionLost,
    )) {
        PacketProgress::Retry { after, .. } => after.as_millis(),
        unexpected => panic!("unexpected retry probe result: {unexpected:?}"),
    }
}

#[test]
fn http_metadata_matches_frozen_v9d() {
    assert_eq!(
        oracle_value("metadata|packet_ack_header"),
        PACKET_ACK_HEADER_NAME
    );
    assert_eq!(
        oracle_value("metadata|downlink_header"),
        RELIABLE_DOWNLINK_HEADER_NAME
    );
    assert_eq!(
        oracle_value("metadata|downlink_header_value"),
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        oracle_value("metadata|downlink_ack_header"),
        RELIABLE_DOWNLINK_ACK_HEADER_NAME
    );
    assert_eq!(
        oracle_value("metadata|downlink_ack_only_header"),
        RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME
    );
    assert_eq!(
        oracle_value("metadata|downlink_close_header"),
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME
    );
}

#[test]
fn packet_hash_and_retry_policy_match_frozen_v9d() {
    for (name, payload) in [
        ("empty", &[][..]),
        ("abc", &b"abc"[..]),
        ("binary", &[0, 1, 2, 0xfe, 0xff][..]),
    ] {
        assert_eq!(
            oracle_value(&format!("packet|hash|{name}")),
            to_hex(&packet_payload_digest(payload))
        );
    }

    let policy = PacketRetryPolicy::v9d();
    let actual = format!(
        "max_attempts={}|min_write_ms={}|max_write_ms={}|response_ms={}|retry_delay_ms={}",
        policy.max_attempts(),
        policy.write_timeout(0).as_millis(),
        policy.write_timeout(2 << 20).as_millis(),
        policy.response_timeout().as_millis(),
        retry_delay_millis(),
    );
    assert_eq!(oracle_value("packet|policy"), actual);

    for size in [0usize, 32_767, 32_768, 65_536, 2 << 20] {
        assert_eq!(
            oracle_value(&format!("packet|write_timeout|{size}")),
            policy.write_timeout(size).as_millis().to_string()
        );
    }
}

#[test]
fn downlink_limits_and_frames_match_frozen_v9d() {
    assert_eq!(
        oracle_value("downlink|preface"),
        to_hex(&RELIABLE_DOWNLINK_PREFACE)
    );
    let actual_limits = format!(
        "max_payload={RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD}|replay_bytes={RELIABLE_DOWNLINK_REPLAY_BYTES}|recovery_ms={}|attempt_ms={}|retry_delay_ms={}",
        RELIABLE_DOWNLINK_RECOVERY_TIMEOUT.as_millis(),
        RELIABLE_DOWNLINK_ATTEMPT_TIMEOUT.as_millis(),
        RELIABLE_DOWNLINK_RECONNECT_DELAY.as_millis(),
    );
    assert_eq!(oracle_value("downlink|limits"), actual_limits);

    for (name, kind, payload) in [
        ("hello", DownlinkFrameType::Hello, &[][..]),
        ("data", DownlinkFrameType::Data, &[0, 1, 0xfe, 0xff][..]),
        ("ping", DownlinkFrameType::Ping, &[][..]),
        ("pong", DownlinkFrameType::Pong, &[][..]),
        ("close", DownlinkFrameType::Close, &[][..]),
        ("reset", DownlinkFrameType::Reset, &[][..]),
        ("pad", DownlinkFrameType::Pad, &b"pad"[..]),
    ] {
        let encoded = DownlinkFrame::new(kind, FRAME_VALUE, payload.to_vec())
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            oracle_value(&format!("downlink|frame|{name}")),
            to_hex(&encoded)
        );
    }
}
