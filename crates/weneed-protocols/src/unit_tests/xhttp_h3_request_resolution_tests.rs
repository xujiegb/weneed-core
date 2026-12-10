// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A reset while resolving one partial HTTP head must not retire its healthy
//! QUIC connection or start joining an unrelated, legitimate long response.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Request, StatusCode};
use weneed_h3_transport::{
    client::{H3ClientConnection, H3Response, recv_full_body},
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, immediate_rebind},
    h3, h3_quinn,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};
use weneed_transport_core::downlink::{
    DownlinkFrameType, RELIABLE_DOWNLINK_PREFACE, decode_frame, validate_preface,
};

use super::{Harness, SERVER_NAME};
use crate::{H3ServerLifecycleSnapshot, XhttpH2ApplicationSession};

const SESSION: &str = "partial-resolution-live-get";
const RELIABLE: &str = "x-xhttp-reliable-downlink";
const POST_BODY: &[u8] = b"legal-post-after-partial-reset";
const DOWNLINK_BODY: &[u8] = b"original-get-still-live-after-eleven-seconds";
const PROBE_BUDGET: Duration = Duration::from_secs(2);
const HOLD_AFTER_RESET: Duration = Duration::from_secs(11);
// Identical prefix to the existing partial-admission fixture: HEADERS type 1,
// declared length 29, then only the first QPACK prefix byte. Never send FIN.
const INCOMPLETE_HEADERS: &[u8] = b"\x01\x1d\x00";

type ResponseStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

#[derive(Debug)]
struct ResetEvidence {
    connection_id: usize,
    partial_stream_id: u64,
    before_reset: H3ServerLifecycleSnapshot,
    post: Result<H3Response, String>,
    close_reason_after_post: Option<String>,
    held_for: Duration,
    before_release: H3ServerLifecycleSnapshot,
    close_reason_before_release: Option<String>,
    same_connection: bool,
}

#[derive(Debug)]
struct SessionEvidence {
    reset: Result<ResetEvidence, String>,
    writer_after_hold: Result<(), String>,
    application_close: Result<(), String>,
    original_get: Result<Vec<u8>, String>,
}

#[derive(Debug)]
struct ClientEvidence {
    local_address: SocketAddr,
    session: Result<SessionEvidence, String>,
    driver_close: Result<(), String>,
    endpoint_close: Result<SocketAddr, String>,
    rebind: Result<(), String>,
    transport: Snapshot,
}

#[test]
fn partial_header_reset_keeps_same_quic_post_and_long_get_alive() {
    let harness = Harness::start();
    let observer = harness.server.observer();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("request resolution test runtime");
    let case = runtime.block_on(run_case(&harness));
    // All tested errors remain evidence until both endpoint terminal attempts
    // have run. In particular, a failed POST never skips the 11-second hold.
    let terminal = harness.server.shutdown();
    let final_snapshot = observer.snapshot();
    let requests = observer.observations();
    drop(runtime);
    eprintln!(
        "H3_REQUEST_RESOLUTION_RESET|case={case:?}|terminal={terminal:?}|final={final_snapshot:?}|requests={requests:?}"
    );
    let client = case.expect("client fixture must reach its explicit cleanup");
    let session = client
        .session
        .expect("initial long GET and application must be established");
    let reset = session
        .reset
        .expect("partial resolver must enter before the RESET");
    eprintln!(
        "H3_REQUEST_RESOLUTION_IDENTITY|client={}|quic={}|partial_stream={}",
        client.local_address, reset.connection_id, reset.partial_stream_id,
    );
    assert!(reset.held_for > STEP_TIMEOUT);
    assert!(
        reset.held_for >= HOLD_AFTER_RESET,
        "original GET was released early",
    );
    assert_eq!(reset.before_reset.accepted_connections, 1);
    assert_eq!(reset.before_reset.accepted_requests, 1);
    assert_eq!(reset.before_reset.transport.requests, 2);
    assert!(reset.same_connection, "the legitimate POST changed QUIC identity");
    let post = reset.post.expect(
        "a RESET of an incomplete HEADERS stream rejected a legal POST on the same QUIC connection",
    );
    assert_eq!(post.status, StatusCode::OK);
    assert_eq!(post.headers.get("x-xhttp-packet-ack").unwrap(), "0");
    assert_eq!(post.body, [] as [u8; 0]);
    assert!(requests.iter().any(|request| {
        request.method() == "POST"
            && request.session_id() == Some(SESSION)
            && request.sequence() == Some("0")
            && request.remote_address() == client.local_address
    }));
    assert!(reset.close_reason_after_post.is_none());
    assert!(reset.close_reason_before_release.is_none());
    assert_eq!(reset.before_release.accepted_connections, 1);
    assert_eq!(reset.before_release.completed_connections, 0);
    assert_eq!(reset.before_release.transport.requests, 1);
    assert!(
        !reset
            .before_release
            .stages
            .iter()
            .any(|stage| stage.name == "request_join"),
        "a request resolver RESET started a connection join while its legitimate GET was held",
    );
    assert!(session.writer_after_hold.is_ok(), "{:?}", session.writer_after_hold);
    assert!(session.application_close.is_ok(), "{:?}", session.application_close);
    let original_get = session.original_get.unwrap();
    let decoded_get =
        decode_reliable_body(&original_get).expect("the original reliable GET body must decode");
    assert_eq!(decoded_get, DOWNLINK_BODY);
    assert!(client.driver_close.is_ok(), "{:?}", client.driver_close);
    assert!(client.endpoint_close.is_ok(), "{:?}", client.endpoint_close);
    assert!(client.rebind.is_ok(), "{:?}", client.rebind);
    assert_eq!(client.transport, Snapshot::ZERO);
    assert_eq!(final_snapshot.accepted_connections, 1);
    assert_eq!(final_snapshot.transport, Snapshot::ZERO);
    assert!(
        final_snapshot
            .stages
            .iter()
            .all(|stage| stage.succeeded != Some(false)),
    );
    let report = terminal.expect("request-local RESET must permit normal endpoint shutdown");
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

async fn probe<F, T, E>(stage: &str, future: F) -> Result<T, String>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Debug,
{
    tokio::time::timeout(PROBE_BUDGET, future)
        .await
        .map_err(|_| format!("{stage}: two-second fixture probe expired"))?
        .map_err(|error| format!("{stage}: {error:?}"))
}

/// Decodes the exact reliable-downlink wire sequence this fixture produces:
/// preface, `Hello(0)`, contiguous Data frames, then a terminating Close. Any
/// deviation is a fixture-level protocol failure, not a product assertion.
fn decode_reliable_body(bytes: &[u8]) -> Result<Vec<u8>, String> {
    validate_preface(bytes).map_err(|error| format!("reliable preface: {error:?}"))?;
    let mut offset = RELIABLE_DOWNLINK_PREFACE.len();
    let hello_bytes = bytes
        .get(offset..)
        .ok_or_else(|| "reliable Hello frame missing".to_owned())?;
    let (hello, used) =
        decode_frame(hello_bytes).map_err(|error| format!("reliable Hello frame: {error:?}"))?;
    if hello.kind() != DownlinkFrameType::Hello || hello.value() != 0 || !hello.payload().is_empty()
    {
        return Err(format!("unexpected reliable Hello frame: {hello:?}"));
    }
    offset += used;
    let mut payload = Vec::new();
    loop {
        let frame_bytes = bytes
            .get(offset..)
            .ok_or_else(|| format!("reliable frame missing at {offset}"))?;
        let (frame, used) = decode_frame(frame_bytes)
            .map_err(|error| format!("reliable frame at {offset}: {error:?}"))?;
        offset += used;
        let received = u64::try_from(payload.len()).map_err(|error| error.to_string())?;
        match frame.kind() {
            DownlinkFrameType::Data => {
                if frame.value() != received {
                    return Err(format!("reliable Data offset gap: {frame:?}"));
                }
                payload.extend_from_slice(frame.payload());
            }
            DownlinkFrameType::Close => {
                if frame.value() != received || offset != bytes.len() {
                    return Err(format!("unexpected reliable Close frame: {frame:?}"));
                }
                return Ok(payload);
            }
            other => return Err(format!("unexpected reliable frame kind: {other:?}")),
        }
    }
}

async fn run_case(harness: &Harness) -> Result<ClientEvidence, String> {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        tls::client_config(harness.roots.clone()).map_err(|error| error.to_string())?,
        &counts,
        &tracked,
    )
    .map_err(|error| format!("client endpoint: {error:?}"))?;
    let local_address = owner.local_addr().map_err(|error| error.to_string())?;
    let connected = H3ClientConnection::connect(
        &owner,
        harness.server.local_address(),
        SERVER_NAME,
        &counts,
    )
    .await;
    let (session, driver_close) = match connected {
        Ok(mut client) => {
            let session = exercise_session(harness, &mut client, &counts).await;
            let closed = client
                .close()
                .await
                .map_err(|error| format!("client driver: {error:?}"));
            (session, closed)
        }
        Err(error) => (Err(format!("client connection: {error:?}")), Ok(())),
    };
    let endpoint_close = owner
        .close_and_drain()
        .await
        .map_err(|error| format!("client endpoint: {error:?}"));
    // The owner has released all drivers/socket before this one rebind attempt.
    let rebind = immediate_rebind(local_address).map_err(|error| error.to_string());
    Ok(ClientEvidence {
        local_address,
        session,
        driver_close,
        endpoint_close,
        rebind,
        transport: counts.snapshot(),
    })
}

async fn open_long_get(
    client: &H3ClientConnection,
    harness: &Harness,
) -> Result<ResponseStream, String> {
    let request = Request::get(harness.absolute(&format!("/xhttp/{SESSION}")))
        .header(RELIABLE, "1")
        .body(())
        .map_err(|error| error.to_string())?;
    let mut sender = client.send_request_handle();
    let mut stream = probe("long GET request HEADERS", sender.send_request(request)).await?;
    probe("long GET request FIN", stream.finish()).await?;
    let response = probe("long GET response HEADERS", stream.recv_response()).await?;
    if response.status() != StatusCode::OK {
        return Err(format!("long GET returned {}", response.status()));
    }
    if response
        .headers()
        .get(RELIABLE)
        .and_then(|value| value.to_str().ok())
        != Some("1")
    {
        return Err("long GET response missed the reliable capability echo".to_owned());
    }
    // This attach is reliable-framed (preface + Hello + Data + Close), so the
    // drained body is verified through frame decoding after the explicit
    // application close.
    Ok(stream)
}

async fn take_application(harness: &Harness) -> Result<XhttpH2ApplicationSession, String> {
    probe("long GET application handoff", async {
        loop {
            if let Some(application) = harness
                .server
                .take_ready_application()
                .map_err(|error| error.to_string())?
            {
                return Ok::<_, String>(application);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

async fn exercise_session(
    harness: &Harness,
    client: &mut H3ClientConnection,
    counts: &Arc<LiveCounts>,
) -> Result<SessionEvidence, String> {
    let _long_request = LiveCounts::guard(&counts.requests);
    let mut stream = open_long_get(client, harness).await?;
    let application = match take_application(harness).await {
        Ok(application) => application,
        Err(error) => {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(error);
        }
    };
    let writer = application.downlink();
    let reset = exercise_reset(harness, client, counts).await;
    // Preserve these as tested outcomes: the red implementation may already
    // have closed the connection/registry when the hold reaches eleven seconds.
    let writer_after_hold = probe(
        "original application writer after hold",
        writer.write(Bytes::from_static(DOWNLINK_BODY)),
    )
    .await;
    let application_close = probe("explicit application close", application.close()).await;
    drop(writer);
    let original_get = probe("original GET response drain", recv_full_body(&mut stream)).await;
    if original_get.is_err() {
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    drop(stream);
    Ok(SessionEvidence {
        reset,
        writer_after_hold,
        application_close,
        original_get,
    })
}

async fn exercise_reset(
    harness: &Harness,
    client: &mut H3ClientConnection,
    counts: &Arc<LiveCounts>,
) -> Result<ResetEvidence, String> {
    let observer = harness.server.observer();
    let connection = client.connection().clone();
    let connection_id = connection.stable_id();
    let _partial_request = LiveCounts::guard(&counts.requests);
    let (mut sending, receiving) = probe("open partial HEADERS stream", connection.open_bi()).await?;
    let partial_stream_id = u64::from(sending.id());
    probe("write incomplete HEADERS", sending.write_all(INCOMPLETE_HEADERS)).await?;
    probe("server entered partial resolver", async {
        observer.wait_live_requests(2).await;
        Ok::<(), String>(())
    })
    .await?;
    let before_reset = observer.snapshot();
    sending
        .reset(
            u32::try_from(h3::error::Code::H3_REQUEST_CANCELLED.value())
                .map_err(|error| format!("RESET code: {error:?}"))?
                .into(),
        )
        .map_err(|error| format!("RESET incomplete request: {error:?}"))?;
    let reset_at = Instant::now();
    let post = same_connection_post(client, harness, counts).await;
    let close_reason_after_post = connection.close_reason().map(|error| format!("{error:?}"));
    // The original GET and its application writer stay owned while the runtime
    // continues driving QUIC. This exceeds, but never changes, the production
    // ten-second request-join budget and is independent of the POST result.
    tokio::time::sleep_until(tokio::time::Instant::from_std(reset_at + HOLD_AFTER_RESET)).await;
    let held_for = reset_at.elapsed();
    let before_release = observer.snapshot();
    let close_reason_before_release = connection.close_reason().map(|error| format!("{error:?}"));
    let same_connection = client.connection().stable_id() == connection_id;
    // Hold the receive half too: dropping it earlier would inject STOP_SENDING
    // alongside RESET and weaken attribution of the request-resolution error.
    drop(receiving);
    drop(sending);
    Ok(ResetEvidence {
        connection_id,
        partial_stream_id,
        before_reset,
        post,
        close_reason_after_post,
        held_for,
        before_release,
        close_reason_before_release,
        same_connection,
    })
}

async fn same_connection_post(
    client: &mut H3ClientConnection,
    harness: &Harness,
    counts: &Arc<LiveCounts>,
) -> Result<H3Response, String> {
    let request = Request::post(harness.absolute(&format!("/xhttp/{SESSION}/0")))
        .body(())
        .map_err(|error| error.to_string())?;
    // This borrows the existing connection directly; there is no pool acquire,
    // reconnect, second endpoint or new QUIC connection in the success path.
    probe(
        "same QUIC legitimate POST",
        client.post(request, Bytes::from_static(POST_BODY), counts),
    )
    .await
}
