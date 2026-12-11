// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use tokio::sync::oneshot;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination as RoutingDestination, Host, Network};

use super::{
    TestH2Driver, VlessXhttpClientEndpoint, VlessXhttpClientEndpointPlan,
    VlessXhttpClientEndpointPolicy, decode_request, endpoint_policy, outbound, platform,
};
use crate::xhttp_h2_parent::{H2StreamUpPostError, RealityH2PacketParentPool};

const HEADERS: Duration = Duration::from_millis(500);
const BUDGET: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, Debug)]
enum Post {
    DelayedSuccess,
    EarlyStatus,
    LateStatus,
    LateReset,
    NoErrorWithoutEnd,
    Cancellation,
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_valid_get_moves_application_data_before_post_status() {
    exercise(Post::DelayedSuccess).await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_early_post_denial_wakes_get_waiting_for_headers() {
    exercise(Post::EarlyStatus).await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_late_post_denial_wakes_get_waiting_for_data() {
    exercise(Post::LateStatus).await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_post_body_reset_keeps_original_h2_cause() {
    exercise(Post::LateReset).await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_post_no_error_without_post_end_still_fails() {
    exercise(Post::NoErrorWithoutEnd).await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_up_caller_cancellation_retires_unanswered_post() {
    exercise(Post::Cancellation).await;
}

#[allow(
    clippy::too_many_lines,
    reason = "End-to-end stream-up POST/GET failure matrix exercises shared server and client lifecycle"
)]
async fn exercise(post: Post) {
    let policy = endpoint_policy();
    let policy = VlessXhttpClientEndpointPolicy::new(
        policy.reality(),
        HEADERS,
        policy.io_poll_interval(),
        policy.shutdown_timeout(),
    )
    .unwrap();
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("stream-up", "front.example", "", ""),
        platform(true),
        policy,
    )
    .unwrap();
    let (servers, mut server_receiver) = tokio::sync::mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
        tokio::runtime::Handle::current(),
        servers,
        stop.clone(),
    );
    let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(plan, pool, stop));
    let request = CancellationToken::new();
    let (begun, client_begun) = oneshot::channel();
    let (delivered, get_delivered) = oneshot::channel();
    let (checked, client_checked) = oneshot::channel();
    let (beyond, post_budget_elapsed) = std::sync::mpsc::sync_channel(1);
    let client = {
        let endpoint = Arc::clone(&endpoint);
        let request = request.clone();
        tokio::task::spawn_blocking(move || {
            let destination = RoutingDestination::new(
                Network::Tcp,
                Host::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                12345,
            );
            let session = endpoint
                .begin(&destination, Instant::now() + BUDGET, &request)
                .unwrap();
            let (mut reader, mut writer) = session.into_parts();
            begun.send(()).unwrap();
            if !matches!(post, Post::EarlyStatus) {
                let mut body = [0; 4];
                reader.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"GET!");
                delivered.send(()).unwrap();
            }
            if matches!(post, Post::DelayedSuccess) {
                post_budget_elapsed.recv_timeout(BUDGET).unwrap();
                writer
                    .write_all(b"still open after the original header budget")
                    .unwrap();
                writer.close_write().unwrap();
                let mut tail = Vec::new();
                reader.read_to_end(&mut tail).unwrap();
                assert_eq!(tail, b"tail");
            } else {
                let error = reader.read(&mut [0]).unwrap_err();
                check_failure(post, &error);
                if !matches!(post, Post::Cancellation) {
                    let upload_error = writer.flush().unwrap_err();
                    check_failure(post, &upload_error);
                }
            }
            checked.send(()).unwrap();
        })
    };
    let server = tokio::time::timeout(BUDGET, server_receiver.recv())
        .await
        .unwrap()
        .unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server).await.unwrap();
        let (post_request, mut post_reply) = connection.accept().await.unwrap().unwrap();
        let (get_request, mut get_reply) = connection.accept().await.unwrap().unwrap();
        assert_eq!(post_request.method(), Method::POST);
        assert_eq!(get_request.method(), Method::GET);
        assert_eq!(post_request.uri().path(), get_request.uri().path());
        let mut ping = connection.ping_pong().unwrap();
        let driver = TestH2Driver(tokio::spawn(async move {
            while connection.accept().await.is_some() {}
        }));
        client_begun.await.unwrap();
        let mut post_body = post_request.into_body();
        let original = next_chunk(&mut post_body).await.unwrap();
        assert!(
            decode_request(&mut original.as_ref()).is_ok(),
            "wrong VLESS command"
        );
        if matches!(post, Post::EarlyStatus) {
            post_reply.send_response(response(403), true).unwrap();
            client_checked.await.unwrap();
        } else {
            let mut get = get_reply.send_response(response(200), false).unwrap();
            get.send_data(Bytes::from_static(b"\x00\x00GET!"), false)
                .unwrap();
            get_delivered.await.unwrap();
            match post {
                Post::DelayedSuccess => {
                    tokio::time::sleep(HEADERS + Duration::from_millis(125)).await;
                    beyond.send(()).unwrap();
                    let mut upload = Vec::new();
                    while let Some(data) = next_chunk(&mut post_body).await {
                        upload.extend_from_slice(&data);
                    }
                    assert_eq!(upload, b"still open after the original header budget");
                    let mut post_send = post_reply.send_response(response(200), false).unwrap();
                    post_send
                        .send_data(Bytes::from_static(b"padding"), true)
                        .unwrap();
                    get.send_data(Bytes::from_static(b"tail"), true).unwrap();
                }
                Post::LateStatus => {
                    post_reply.send_response(response(429), true).unwrap();
                }
                Post::LateReset | Post::NoErrorWithoutEnd => {
                    let mut post_send = post_reply.send_response(response(200), false).unwrap();
                    // A flushed PING round trip orders the successful POST
                    // headers before the actual body-side peer reset.
                    // Leave GET open so its own EOF cannot explain the error.
                    post_send
                        .send_data(Bytes::from_static(b"padding"), false)
                        .unwrap();
                    ping.ping(h2::Ping::opaque()).await.unwrap();
                    post_send.send_reset(reset_reason(post));
                }
                Post::Cancellation => request.cancel(),
                Post::EarlyStatus => unreachable!(),
            }
            // Preserve GET ownership while waiting for clean client shutdown
            // or the POST failure to cancel it.
            if !matches!(post, Post::DelayedSuccess) {
                let _ = std::future::poll_fn(|cx| get.poll_reset(cx)).await;
            }
            client_checked.await.unwrap();
        }
        driver
    });
    tokio::time::timeout(BUDGET, client).await.unwrap().unwrap();
    let driver = tokio::time::timeout(BUDGET, peer).await.unwrap().unwrap();
    let report = endpoint.shutdown();
    assert_eq!(report.parent_workers_remaining(), 0);
    assert!(report.worker_join_error().is_none());
    let _ = tokio::time::timeout(BUDGET, driver.join()).await.unwrap();
}

fn response(status: u16) -> http::Response<()> {
    http::Response::builder().status(status).body(()).unwrap()
}

async fn next_chunk(body: &mut h2::RecvStream) -> Option<Bytes> {
    let bytes = body.data().await?.unwrap();
    body.flow_control().release_capacity(bytes.len()).unwrap();
    Some(bytes)
}

fn check_failure(post: Post, original: &io::Error) {
    let capture = find_post(original);
    match post {
        Post::EarlyStatus => assert!(
            matches!(capture, Some(H2StreamUpPostError::Status(403))),
            "{original:?}"
        ),
        Post::LateStatus => assert!(
            matches!(capture, Some(H2StreamUpPostError::Status(429))),
            "{original:?}"
        ),
        Post::LateReset | Post::NoErrorWithoutEnd => {
            let Some(H2StreamUpPostError::Wire { phase, source }) = capture else {
                panic!("expected an original H2 reset: {original:?}");
            };
            assert_eq!(*phase, "response body");
            assert!(source.is_remote() && source.is_reset());
            assert_eq!(source.reason(), Some(reset_reason(post)));
        }
        Post::Cancellation => {
            assert!(capture.is_none(), "{original:?}");
            assert_eq!(original.kind(), io::ErrorKind::ConnectionAborted);
        }
        Post::DelayedSuccess => unreachable!(),
    }
}

fn find_post<'a>(mut error: &'a (dyn Error + 'static)) -> Option<&'a H2StreamUpPostError> {
    loop {
        if let Some(post) = error.downcast_ref() {
            return Some(post);
        }
        error = if let Some(io) = error.downcast_ref::<io::Error>() {
            io.get_ref()?
        } else {
            error.source()?
        };
    }
}

fn reset_reason(post: Post) -> h2::Reason {
    if matches!(post, Post::NoErrorWithoutEnd) {
        h2::Reason::NO_ERROR
    } else {
        h2::Reason::INTERNAL_ERROR
    }
}
