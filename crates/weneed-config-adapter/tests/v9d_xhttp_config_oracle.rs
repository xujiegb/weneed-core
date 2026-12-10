// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    Int32Range, MetadataPlacement, PaddingMethod, PaddingPlacement, Presence, UplinkDataPlacement,
    XhttpMode, XhttpPlan, parse_xhttp_json,
};

fn range(value: Int32Range) -> Value {
    json!([value.from(), value.to()])
}

fn optional_range(value: &Presence<Int32Range>) -> Value {
    match value {
        Presence::Omitted => Value::Null,
        Presence::Present(value) => range(*value),
    }
}

fn mode(value: XhttpMode) -> &'static str {
    match value {
        XhttpMode::Auto => "auto",
        XhttpMode::PacketUp => "packet-up",
        XhttpMode::StreamUp => "stream-up",
        XhttpMode::StreamOne => "stream-one",
    }
}

fn metadata_placement(value: MetadataPlacement) -> &'static str {
    match value {
        MetadataPlacement::Path => "path",
        MetadataPlacement::Cookie => "cookie",
        MetadataPlacement::Header => "header",
        MetadataPlacement::Query => "query",
    }
}

fn padding_placement(value: PaddingPlacement) -> &'static str {
    match value {
        PaddingPlacement::Cookie => "cookie",
        PaddingPlacement::Header => "header",
        PaddingPlacement::Query => "query",
        PaddingPlacement::QueryInHeader => "queryInHeader",
    }
}

fn padding_method(value: PaddingMethod) -> &'static str {
    match value {
        PaddingMethod::RepeatX => "repeat-x",
        PaddingMethod::Tokenish => "tokenish",
    }
}

fn data_placement(value: UplinkDataPlacement) -> &'static str {
    match value {
        UplinkDataPlacement::Auto => "auto",
        UplinkDataPlacement::Body => "body",
        UplinkDataPlacement::Cookie => "cookie",
        UplinkDataPlacement::Header => "header",
    }
}

fn summarize(plan: &XhttpPlan) -> String {
    let xmux = plan.xmux();
    serde_json::to_string(&json!({
        "headers": plan.headers(),
        "host": plan.host(),
        "mode": mode(plan.mode()),
        "noGRPCHeader": plan.no_grpc_header(),
        "noSSEHeader": plan.no_sse_header(),
        "path": plan.path(),
        "scMaxBufferedPosts": plan.stream_up().max_buffered_posts(),
        "scMaxEachPostBytes": range(plan.stream_up().max_each_post_bytes()),
        "scMinPostsIntervalMs": range(plan.stream_up().min_posts_interval_ms()),
        "scStreamUpServerSecs": range(plan.stream_up().server_secs()),
        "seqKey": plan.metadata().sequence().key(),
        "seqPlacement": metadata_placement(plan.metadata().sequence().placement()),
        "serverMaxHeaderBytes": plan.server_max_header_bytes(),
        "sessionIDKey": plan.metadata().session().key(),
        "sessionIDLength": range(plan.metadata().session_id_length()),
        "sessionIDPlacement": metadata_placement(plan.metadata().session().placement()),
        "sessionIDTable": plan.metadata().session_id_table().unwrap_or(""),
        "uplinkChunkSize": range(plan.uplink().chunk_size()),
        "uplinkDataKey": plan.uplink().data_key(),
        "uplinkDataPlacement": data_placement(plan.uplink().data_placement()),
        "uplinkHTTPMethod": plan.uplink().http_method(),
        "xPaddingBytes": range(plan.padding().bytes()),
        "xPaddingHeader": plan.padding().header(),
        "xPaddingKey": plan.padding().key(),
        "xPaddingMethod": padding_method(plan.padding().method()),
        "xPaddingObfsMode": plan.padding().obfs_mode(),
        "xPaddingPlacement": padding_placement(plan.padding().placement()),
        "xmuxCMaxReuseTimes": optional_range(xmux.c_max_reuse_times()),
        "xmuxHKeepAlivePeriod": xmux.h_keep_alive_period(),
        "xmuxHMaxRequestTimes": optional_range(xmux.h_max_request_times()),
        "xmuxHMaxReusableSecs": optional_range(xmux.h_max_reusable_secs()),
        "xmuxMaxConcurrency": optional_range(xmux.max_concurrency()),
        "xmuxMaxConnections": optional_range(xmux.max_connections()),
    }))
    .expect("validated plan summary must serialize")
}

#[test]
fn matches_frozen_v9d_normalized_plans() {
    let cases = [
        ("defaults", r"{}"),
        (
            "packet",
            r#"{
                "host":"example.com","path":"/api","mode":"packet-up",
                "headers":{"User-Agent":"test"},"xPaddingBytes":"100-1000",
                "xPaddingObfsMode":true,"xPaddingPlacement":"cookie",
                "xPaddingMethod":"tokenish","uplinkHTTPMethod":"get",
                "sessionIDPlacement":"header","sessionIDTable":"Base62",
                "sessionIDLength":6,"seqPlacement":"query",
                "uplinkDataPlacement":"cookie","uplinkChunkSize":"1024-2048",
                "noGRPCHeader":true,"noSSEHeader":true,
                "scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":"30-50",
                "scMaxBufferedPosts":8,"scStreamUpServerSecs":"20-30",
                "serverMaxHeaderBytes":16384,"xmux":{"maxConcurrency":"16-32"}
            }"#,
        ),
        (
            "extra",
            r#"{
                "host":"outer.example","path":"/outer","mode":"packet-up",
                "headers":{"Host":"shadowed.example"},
                "xmux":{"maxConcurrency":16,"maxConnections":6},
                "downloadSettings":{},
                "extra":{"host":"inner.example","path":"/inner","mode":"stream-one",
                    "headers":{"X-Test":"inner"},"xmux":{"maxConcurrency":"16-32"},
                    "extra":17}
            }"#,
        ),
        (
            "null_extra",
            r#"{
                "host":"outer.example","path":"/outer","mode":"stream-up",
                "headers":{"X-Ignored":"yes"},"extra":null
            }"#,
        ),
        (
            "nulls",
            r#"{
                "host":null,"headers":null,"xPaddingBytes":null,
                "xPaddingObfsMode":null,"serverMaxHeaderBytes":null,
                "xmux":null,"downloadSettings":null
            }"#,
        ),
        (
            "predefined",
            r#"{"sessionIDTable":"number","sessionIDLength":"10-12"}"#,
        ),
    ];

    let actual = cases
        .into_iter()
        .map(|(name, source)| {
            let plan = parse_xhttp_json(source).expect("oracle input must be valid");
            format!("{name}|{}", summarize(&plan))
        })
        .collect::<Vec<_>>();
    let expected = include_str!("../fixtures/v9d-xhttp-config.txt")
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}
