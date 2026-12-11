// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read as _};

use super::executor::{LegacyRange, LegacyResponsePlan};
use super::session_io::{
    LegacySessionControl, LegacyStreamOneGuard, LegacyUploadMessage, legacy_upload_channel,
};
use weneed_config_adapter::{XhttpPlan, parse_native_config_json};

#[test]
fn stream_one_guard_cancels_an_abandoned_application() {
    let control = LegacySessionControl::new();
    {
        let _guard = LegacyStreamOneGuard::new(control.clone());
        assert!(!control.is_cancelled());
    }
    assert!(control.is_cancelled());
}

#[test]
fn explicit_upload_eof_remains_clean_after_later_cancellation() {
    let control = LegacySessionControl::new();
    let (sender, mut upload) = legacy_upload_channel(1, &control);
    sender
        .try_send(LegacyUploadMessage::End)
        .expect("explicit EOF must fit the test channel");
    control.cancel();
    drop(sender);

    assert_eq!(upload.read(&mut [0_u8; 1]).unwrap(), 0);
    assert_eq!(upload.read(&mut [0_u8; 1]).unwrap(), 0);
}

#[test]
fn upload_channel_close_without_explicit_eof_is_an_error() {
    let control = LegacySessionControl::new();
    let (sender, mut upload) = legacy_upload_channel(1, &control);
    drop(sender);

    let error = upload.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    let repeated = upload.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(repeated.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_signal_wakes_without_a_polling_timer() {
    let control = LegacySessionControl::new();
    let waiter_control = control.clone();
    let waiter = tokio::spawn(async move {
        waiter_control.cancelled().await;
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    control.cancel();
    waiter.await.unwrap();
}

fn native_inbound_xhttp(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 443}},
                "settings": {{"users": [{{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}}]}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let core = parse_native_config_json(&json).unwrap();
    core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

#[test]
fn response_plan_applies_the_official_stream_up_padding_default() {
    let default_plan = native_inbound_xhttp(r#"{"mode":"stream-up"}"#);
    assert_eq!(
        LegacyResponsePlan::from_xhttp(&default_plan).stream_up_server_secs,
        LegacyRange::new(20, 80)
    );

    let explicit_plan =
        native_inbound_xhttp(r#"{"mode":"stream-up","streamUpKeepAliveSecs":{"min":7,"max":9}}"#);
    assert_eq!(
        LegacyResponsePlan::from_xhttp(&explicit_plan).stream_up_server_secs,
        LegacyRange::new(7, 9)
    );
}
