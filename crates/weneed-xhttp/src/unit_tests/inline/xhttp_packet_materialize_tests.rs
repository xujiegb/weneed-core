// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;

use weneed_config_adapter::parse_xhttp_json;
use weneed_transport_core::{PacketAckScope, PacketReady};

use super::*;
use crate::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection,
    ResolvedPacketFetchHeaders, XhttpStreamRequestKind, XhttpStreamRequestTemplate,
};

struct FakeRandom {
    samples: VecDeque<i32>,
}

impl FakeRandom {
    fn new(samples: impl IntoIterator<Item = i32>) -> Self {
        Self {
            samples: samples.into_iter().collect(),
        }
    }
}

impl PacketRequestRandom for FakeRandom {
    fn sample_inclusive(
        &mut self,
        from: i32,
        _to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        Ok(self.samples.pop_front().unwrap_or(from))
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

fn materialize_case(
    source: &str,
    authority: &str,
    headers: &[(&str, &[u8])],
    session: &str,
    sequence: u64,
    payload: &[u8],
    samples: impl IntoIterator<Item = i32>,
) -> PacketRequestParts {
    let resolved = ResolvedPacketFetchHeaders::new(
        headers
            .iter()
            .map(|(name, value)| PacketHeader::new(*name, value.to_vec()).unwrap())
            .collect(),
    )
    .unwrap();
    let template = PacketRequestTemplate::from_xhttp(
        &parse_xhttp_json(source).unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Https, authority).unwrap(),
        resolved,
    )
    .unwrap();
    let (_, attempt) =
        PacketReady::new(Arc::new(PacketAckScope::new()), sequence, payload.to_vec())
            .unwrap()
            .begin();
    let plan = template
        .freeze(session, &attempt, &mut FakeRandom::new(samples))
        .unwrap();
    materialize_packet_request(&plan, &attempt.payload()).unwrap()
}

fn materialize_stream_case(
    source: &str,
    kind: XhttpStreamRequestKind,
    session: &str,
    samples: impl IntoIterator<Item = i32>,
) -> PacketRequestParts {
    let resolved = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("X-Base", b"one".to_vec()).unwrap(),
    ])
    .unwrap();
    let template = XhttpStreamRequestTemplate::from_xhttp(
        &parse_xhttp_json(source).unwrap(),
        kind,
        PacketHttpEndpoint::new(PacketHttpScheme::Https, "example.com:8443").unwrap(),
        resolved,
    )
    .unwrap();
    let plan = template
        .freeze(session, &mut FakeRandom::new(samples))
        .unwrap();
    materialize_stream_request(&plan).unwrap()
}

fn header_values<'a>(parts: &'a PacketRequestParts, name: &str) -> &'a [Vec<u8>] {
    parts
        .headers()
        .iter()
        .find(|field| field.name().eq_ignore_ascii_case(name))
        .map_or(&[], PacketMaterializedHeader::values)
}

fn fixture_line(name: &str, parts: &PacketRequestParts) -> String {
    let body = parts.body().map_or(&[][..], |body| body.as_ref());
    let headers = parts
        .headers()
        .iter()
        .map(|field| {
            let values = field
                .values()
                .iter()
                .map(|value| hex(value))
                .collect::<Vec<_>>()
                .join(",");
            format!("{}={values}", field.name())
        })
        .collect::<Vec<_>>()
        .join(";");
    format!(
        "{name}|method={}|url={}|target={}|content_length={}|body={}|headers={headers}",
        parts.method(),
        parts.absolute_uri(),
        parts.request_target(),
        parts.content_length(),
        hex(body),
    )
}

fn hex(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len() * 2);
    for byte in input {
        output.push(char::from(UPPER_HEX[usize::from(byte >> 4)]).to_ascii_lowercase());
        output.push(char::from(UPPER_HEX[usize::from(byte & 0x0f)]).to_ascii_lowercase());
    }
    output
}

#[test]
fn matches_frozen_v9d_packet_request_oracle() {
    let body = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"api space/%?z=last&bad=%ZZ&semi=x;y&dup=old&dup=again",
            "sessionIDPlacement":"header",
            "seqPlacement":"query",
            "xPaddingBytes":"3-3"
        }"#,
        "example.com:8443",
        &[("X-Base", b"one"), ("Cookie", b"base=1")],
        "session\tvalue",
        7,
        &[0, 1, 2, 0xfe, 0xff],
        [3],
    );
    let header = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"/head?raw=%2f",
            "headers":{},
            "uplinkDataPlacement":"header",
            "uplinkDataKey":"x-DATA",
            "uplinkChunkSize":"64-64",
            "sessionIDPlacement":"cookie",
            "seqPlacement":"path",
            "xPaddingObfsMode":true,
            "xPaddingPlacement":"header",
            "xPaddingHeader":"x-PADDING",
            "xPaddingMethod":"repeat-x",
            "xPaddingBytes":"3-3"
        }"#,
        "example.com",
        &[("Cookie", b"base=1"), ("X-Data-0", b"replace-me")],
        "session, with space",
        8,
        b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-extra",
        [64, 64, 3],
    );
    let cookie = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"/cookie?b=2&a=1&a=old",
            "uplinkDataPlacement":"cookie",
            "uplinkDataKey":"payload",
            "uplinkChunkSize":"64-64",
            "sessionIDPlacement":"query",
            "seqPlacement":"header",
            "xPaddingObfsMode":true,
            "xPaddingPlacement":"cookie",
            "xPaddingKey":"pad",
            "xPaddingMethod":"repeat-x",
            "xPaddingBytes":"4-4"
        }"#,
        "example.com",
        &[("Cookie", b"base=1")],
        "session + value",
        9,
        b"cookie-payload-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        [64, 64, 4],
    );

    let actual = [
        fixture_line("body", &body),
        fixture_line("header", &header),
        fixture_line("cookie", &cookie),
    ]
    .join("\n");
    assert_eq!(
        actual,
        include_str!("../../../fixtures/v9d-packet-request.txt").trim_end()
    );
}

#[test]
fn an_empty_header_payload_has_no_body_or_data_fields() {
    let parts = materialize_case(
        r#"{
            "mode":"packet-up",
            "uplinkDataPlacement":"header",
            "xPaddingBytes":"1-1"
        }"#,
        "example.com",
        &[],
        "session",
        0,
        b"",
        [1],
    );

    assert!(parts.body().is_none());
    assert_eq!(parts.content_length(), 0);
    assert!(
        parts
            .headers()
            .iter()
            .all(|field| !field.name().starts_with("X-Data-"))
    );
}

#[test]
fn excessive_query_parameters_are_discarded_like_go_url_query() {
    let mut raw_query = (0..=MAX_QUERY_PARAMETERS)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join("&");

    set_query_value(&mut raw_query, b"x_seq", b"1").unwrap();

    assert_eq!(raw_query, "x_seq=1");
}

#[test]
fn raw_url_base64_matches_rfc_4648_without_padding() {
    assert_eq!(raw_url_base64(b"").unwrap(), "");
    assert_eq!(raw_url_base64(b"f").unwrap(), "Zg");
    assert_eq!(raw_url_base64(b"fo").unwrap(), "Zm8");
    assert_eq!(raw_url_base64(b"foo").unwrap(), "Zm9v");
    assert_eq!(raw_url_base64(&[0xfb, 0xff]).unwrap(), "-_8");
}

#[test]
fn stream_one_materialization_has_no_session_and_keeps_streaming_body_open() {
    let parts = materialize_stream_case(
        r#"{
            "mode":"stream-one",
            "path":"api space?z=last",
            "uplinkHTTPMethod":"put",
            "xPaddingObfsMode":true,
            "xPaddingPlacement":"query",
            "xPaddingKey":"pad",
            "xPaddingMethod":"repeat-x",
            "xPaddingBytes":"3-3"
        }"#,
        XhttpStreamRequestKind::StreamOneUpload,
        "",
        [3],
    );

    assert_eq!(parts.method(), "PUT");
    assert_eq!(
        parts.absolute_uri(),
        "https://example.com:8443/api%20space/?pad=XXX&z=last"
    );
    assert_eq!(parts.request_target(), "/api%20space/?pad=XXX&z=last");
    assert!(parts.body().is_none());
    assert_eq!(parts.content_length(), 0);
    assert_eq!(header_values(&parts, "X-Base"), [b"one".to_vec()]);
    assert_eq!(
        header_values(&parts, "Content-Type"),
        [b"application/grpc".to_vec()]
    );
}

#[test]
fn stream_up_halves_share_one_session_but_only_upload_is_grpc() {
    let source = r#"{
        "mode":"stream-up",
        "path":"/split",
        "sessionIDPlacement":"path",
        "xPaddingObfsMode":true,
        "xPaddingPlacement":"header",
        "xPaddingHeader":"X-Pad",
        "xPaddingMethod":"repeat-x",
        "xPaddingBytes":"2-2"
    }"#;
    let upload = materialize_stream_case(
        source,
        XhttpStreamRequestKind::StreamUpUpload,
        "session-id",
        [2],
    );
    let down = materialize_stream_case(
        source,
        XhttpStreamRequestKind::StreamDown,
        "session-id",
        [2],
    );

    assert_eq!(upload.method(), "POST");
    assert_eq!(down.method(), "GET");
    assert_eq!(upload.request_target(), "/split/session-id");
    assert_eq!(down.request_target(), "/split/session-id");
    assert_eq!(header_values(&upload, "X-Pad"), [b"XX".to_vec()]);
    assert_eq!(header_values(&down, "X-Pad"), [b"XX".to_vec()]);
    assert_eq!(
        header_values(&upload, "Content-Type"),
        [b"application/grpc".to_vec()]
    );
    assert_eq!(header_values(&down, "Content-Type"), [] as [&[u8]; 0]);
}

#[test]
fn packet_down_materialization_is_get_with_session_metadata_only() {
    let parts = materialize_stream_case(
        r#"{
            "mode":"packet-up",
            "path":"/packet?base=1",
            "sessionIDPlacement":"header",
            "sessionIDKey":"X-Session",
            "xPaddingObfsMode":true,
            "xPaddingPlacement":"cookie",
            "xPaddingKey":"pad",
            "xPaddingMethod":"repeat-x",
            "xPaddingBytes":"1-1"
        }"#,
        XhttpStreamRequestKind::PacketDown,
        "packet-session",
        [1],
    );

    assert_eq!(parts.method(), "GET");
    assert_eq!(parts.request_target(), "/packet/?base=1");
    assert_eq!(
        header_values(&parts, "X-Session"),
        [b"packet-session".to_vec()]
    );
    assert_eq!(header_values(&parts, "Cookie"), [b"pad=X".to_vec()]);
    assert_eq!(header_values(&parts, "Content-Type"), [] as [&[u8]; 0]);
}
