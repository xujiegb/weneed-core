// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::NonZeroUsize;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use http::header::{CACHE_CONTROL, HeaderName, HeaderValue};
use http::{Request, Response};
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream, duplex,
};
use tokio::time::{sleep, timeout};
use weneed_transport_core::downlink::{
    DownlinkFrameType, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE, RELIABLE_DOWNLINK_PREFACE,
    decode_frame, validate_preface,
};

use super::*;
use crate::xhttp_h1_codec::H1Header;
use crate::xhttp_h1_server::{
    H1ServerConnectionReport, H1ServerPolicy, H1ServerRequest, H1ServerResponse,
    serve_h1_connection,
};

const TEST_SESSION_HEADER: &str = "x-test-session";
const TEST_SEQUENCE_HEADER: &str = "x-test-sequence";

fn header(name: &'static str) -> HeaderName {
    HeaderName::from_bytes(name.as_bytes()).unwrap()
}

#[test]
fn h1_rejection_response_strips_configured_fencing_evidence() {
    let mut configured = HeaderMap::new();
    configured.insert(
        header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    configured.insert(
        header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    let response = RealityH2ReliableDownlinkRegistry::h1_empty_response(
        http::StatusCode::CONFLICT,
        true,
        &configured,
    );
    assert!(
        !response
            .headers
            .contains_key(header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME))
    );
    assert!(
        !response
            .headers
            .contains_key(header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME))
    );
    assert_eq!(response.headers[CACHE_CONTROL], "no-store");
}

struct H1FencingResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: BufReader<DuplexStream>,
}

impl H1FencingResponse {
    async fn read_at_least(&mut self, minimum: usize) -> Vec<u8> {
        let mut output = Vec::new();
        while output.len() < minimum {
            let mut line = String::new();
            assert!(self.body.read_line(&mut line).await.unwrap() > 0);
            let length = usize::from_str_radix(line.trim(), 16).unwrap();
            assert!(length > 0, "chunked body ended before expected data");
            let start = output.len();
            output.resize(start + length, 0);
            self.body.read_exact(&mut output[start..]).await.unwrap();
            let mut ending = [0; 2];
            self.body.read_exact(&mut ending).await.unwrap();
            assert_eq!(&ending, b"\r\n");
        }
        output
    }

    fn assert_rejected(&self, status: StatusCode, echo: Option<u64>) {
        assert_eq!(self.status, status);
        assert!(
            !self
                .headers
                .contains_key(header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME))
        );
        if let Some(attempt) = echo {
            assert_eq!(
                self.headers[header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
                "1"
            );
            assert_eq!(
                self.headers[header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
                attempt.to_string()
            );
        } else {
            assert!(
                !self
                    .headers
                    .contains_key(header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME))
            );
            assert!(
                !self
                    .headers
                    .contains_key(header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME))
            );
        }
    }
}

async fn serve_fencing_h1_request(
    registry: RealityH2ReliableDownlinkRegistry,
    incoming: H1ServerRequest,
) -> H1ServerResponse {
    let mut headers = HeaderMap::new();
    for field in incoming.head().headers() {
        headers.append(
            HeaderName::from_bytes(field.name().as_bytes()).unwrap(),
            HeaderValue::from_bytes(field.value()).unwrap(),
        );
    }
    let session_id = headers.get(TEST_SESSION_HEADER).unwrap().to_str().unwrap();
    // Configured evidence must never authenticate a rejection or overwrite the
    // actor's authoritative attempt/applied offset.
    let mut configured = HeaderMap::new();
    for name in [
        RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
        RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
        RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    ] {
        configured.insert(header(name), HeaderValue::from_static("999"));
    }
    let response = registry
        .route_h1_with_response_headers(ReliableDownlinkH2RouteContext {
            method: &Method::GET,
            request_headers: &headers,
            session_id: Some(session_id),
            packet_sequence_present: false,
            reliable_allowed: true,
            response_headers: &configured,
        })
        .await
        .unwrap();
    let ReliableDownlinkH1Route::Handled(response) = response else {
        panic!("expected reliable route");
    };
    let fields = response
        .headers
        .iter()
        .map(|(name, value)| H1Header::new(name.as_str(), value.as_bytes()).unwrap())
        .collect();
    match response.body {
        Some(body) => H1ServerResponse::streaming(response.status.as_u16(), fields, body),
        None => H1ServerResponse::new(response.status.as_u16(), fields, Vec::new(), true),
    }
}

async fn fencing_h1_request(
    registry: &RealityH2ReliableDownlinkRegistry,
    request: Request<()>,
    tasks: &mut Vec<tokio::task::JoinHandle<H1ServerConnectionReport>>,
) -> H1FencingResponse {
    let registry = registry.clone();
    let handler = Arc::new(move |incoming: H1ServerRequest| {
        serve_fencing_h1_request(registry.clone(), incoming)
    });
    let (mut client, server) = duplex(64 * 1024);
    tasks.push(tokio::spawn(serve_h1_connection(
        server,
        handler,
        CancellationToken::new(),
        CancellationToken::new(),
        H1ServerPolicy::default(),
    )));
    let mut wire = b"GET /fencing HTTP/1.1\r\nHost: example.com\r\n".to_vec();
    for (name, value) in request.headers() {
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    client.write_all(&wire).await.unwrap();
    let mut body = BufReader::new(client);
    let mut line = String::new();
    body.read_line(&mut line).await.unwrap();
    let status =
        StatusCode::from_u16(line.split_whitespace().nth(1).unwrap().parse().unwrap()).unwrap();
    let mut headers = HeaderMap::new();
    loop {
        line.clear();
        assert!(body.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':').unwrap();
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value.trim()).unwrap(),
        );
    }
    H1FencingResponse {
        status,
        headers,
        body,
    }
}

async fn h1_fencing_attach(
    registry: &RealityH2ReliableDownlinkRegistry,
    kind: ReliableDownlinkRequest,
    tasks: &mut Vec<tokio::task::JoinHandle<H1ServerConnectionReport>>,
    replay_bytes: usize,
) -> H1FencingResponse {
    let mut response = fencing_h1_request(registry, request(Some("h1-fencing"), kind), tasks).await;
    assert_eq!(response.status, StatusCode::OK);
    let bytes = response
        .read_at_least(RELIABLE_DOWNLINK_PREFACE.len() + 16 + replay_bytes)
        .await;
    validate_preface(&bytes).unwrap();
    if replay_bytes > 0 {
        assert_reliable_stream(&bytes, 6, 0, b"abcdef");
    }
    response
}

async fn assert_h1_malformed_fencing_preserves_actor(
    registry: &RealityH2ReliableDownlinkRegistry,
    tasks: &mut Vec<tokio::task::JoinHandle<H1ServerConnectionReport>>,
) {
    let mut invalid = Vec::new();
    for value in ["0", "03", "+3", "-3", "18446744073709551616", "x", ""] {
        let mut malformed = request(
            Some("h1-fencing"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 5,
                fencing_attempt: Some(3),
            },
        );
        malformed.headers_mut().insert(
            header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
            HeaderValue::from_str(value).unwrap(),
        );
        invalid.push(malformed);
    }
    for name in [
        RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
        RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    ] {
        let mut malformed = request(
            Some("h1-fencing"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 5,
                fencing_attempt: Some(3),
            },
        );
        malformed
            .headers_mut()
            .append(header(name), HeaderValue::from_static("1"));
        invalid.push(malformed);
    }
    let mut initial_attempt = request(
        Some("h1-fencing"),
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        },
    );
    initial_attempt.headers_mut().insert(
        header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    invalid.push(initial_attempt);
    let mut resume_offer = request(
        Some("h1-fencing"),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 5,
            fencing_attempt: None,
        },
    );
    resume_offer.headers_mut().insert(
        header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
        HeaderValue::from_static("1"),
    );
    invalid.push(resume_offer);
    for malformed in invalid {
        let response = fencing_h1_request(registry, malformed, tasks).await;
        response.assert_rejected(StatusCode::BAD_REQUEST, None);
        assert_eq!(registry.session_count(), 1);
    }
}

async fn establish_required_h1_fencing(
    registry: &RealityH2ReliableDownlinkRegistry,
    tasks: &mut Vec<tokio::task::JoinHandle<H1ServerConnectionReport>>,
) -> H1FencingResponse {
    let mut base = h1_fencing_attach(
        registry,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
        tasks,
        0,
    )
    .await;
    registry
        .write("h1-fencing", Bytes::from_static(b"abcdef"))
        .await
        .unwrap();
    assert_eq!(
        decode_frame(&base.read_at_least(22).await)
            .unwrap()
            .0
            .payload(),
        b"abcdef"
    );
    let unoffered = fencing_h1_request(
        registry,
        request(
            Some("h1-fencing"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 5,
                fencing_attempt: Some(1),
            },
        ),
        tasks,
    )
    .await;
    unoffered.assert_rejected(StatusCode::CONFLICT, None);
    let offered = h1_fencing_attach(
        registry,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        },
        tasks,
        22,
    )
    .await;
    assert_eq!(
        offered.headers[header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME)],
        "1"
    );
    let legacy = h1_fencing_attach(
        registry,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
        tasks,
        22,
    )
    .await;
    assert!(
        !legacy
            .headers
            .contains_key(header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME))
    );
    h1_fencing_attach(
        registry,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: Some(2),
        },
        tasks,
        22,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_h1_wire_state_table_and_parse_rejections_preserve_replay_and_sink() {
    timeout(Duration::from_secs(5), async {
        let cancellation = CancellationToken::new();
        let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
        let mut tasks = Vec::new();
        let mut fenced = establish_required_h1_fencing(&registry, &mut tasks).await;
        for (attempt, echo) in [(None, None), (Some(2), Some(2)), (Some(1), Some(1))] {
            let response = fencing_h1_request(
                &registry,
                request(
                    Some("h1-fencing"),
                    ReliableDownlinkRequest::ResumeAttach {
                        resume_offset: 5,
                        fencing_attempt: attempt,
                    },
                ),
                &mut tasks,
            )
            .await;
            response.assert_rejected(StatusCode::CONFLICT, echo);
            assert_eq!(
                response.headers[header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
                "1"
            );
        }
        assert_h1_malformed_fencing_preserves_actor(&registry, &mut tasks).await;
        registry
            .write("h1-fencing", Bytes::from_static(b"g"))
            .await
            .unwrap();
        let live = fenced.read_at_least(17).await;
        let (frame, _) = decode_frame(&live).unwrap();
        assert_eq!(frame.value(), 6);
        assert_eq!(frame.payload(), b"g");
        let mut next = fencing_h1_request(
            &registry,
            request(
                Some("h1-fencing"),
                ReliableDownlinkRequest::ResumeAttach {
                    resume_offset: 0,
                    fencing_attempt: Some(3),
                },
            ),
            &mut tasks,
        )
        .await;
        assert_eq!(next.status, StatusCode::OK);
        assert_eq!(
            next.headers[header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)],
            "3"
        );
        assert_eq!(
            next.headers[header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)],
            "0"
        );
        let bytes = next
            .read_at_least(RELIABLE_DOWNLINK_PREFACE.len() + 16 + 32 + 7)
            .await;
        let offset = RELIABLE_DOWNLINK_PREFACE.len() + 16;
        let (first, used) = decode_frame(&bytes[offset..]).unwrap();
        let (second, _) = decode_frame(&bytes[offset + used..]).unwrap();
        assert_eq!(first.value(), 0);
        assert_eq!(first.payload(), b"abcdef");
        assert_eq!(second.value(), 6);
        assert_eq!(second.payload(), b"g");
        let closed = fencing_h1_request(
            &registry,
            request(Some("h1-fencing"), ReliableDownlinkRequest::Close),
            &mut tasks,
        )
        .await;
        assert_eq!(closed.status, StatusCode::OK);
        assert_eq!(registry.session_count(), 0);
        for task in tasks {
            assert_eq!(task.await.unwrap().requests(), 1);
        }
        registry.close_all();
        cancellation.cancel();
    })
    .await
    .expect("H1 fencing wire matrix must remain bounded");
}

fn request(session_id: Option<&str>, kind: ReliableDownlinkRequest) -> Request<()> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/xhttp")
        .body(())
        .unwrap();
    if let Some(session_id) = session_id {
        request.headers_mut().insert(
            HeaderName::from_static(TEST_SESSION_HEADER),
            HeaderValue::from_str(session_id).unwrap(),
        );
    }
    if kind == ReliableDownlinkRequest::Legacy {
        return request;
    }
    request.headers_mut().insert(
        header(RELIABLE_DOWNLINK_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    match kind {
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset,
            fencing_attempt,
        } => {
            request.headers_mut().insert(
                header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
                HeaderValue::from_str(&resume_offset.to_string()).unwrap(),
            );
            if let Some(attempt) = fencing_attempt {
                request.headers_mut().insert(
                    header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                    HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
                );
                request.headers_mut().insert(
                    header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME),
                    HeaderValue::from_str(&attempt.to_string()).unwrap(),
                );
            }
        }
        ReliableDownlinkRequest::AckOnly { offset } => {
            request.headers_mut().insert(
                header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
            request.headers_mut().insert(
                header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
                HeaderValue::from_str(&offset.to_string()).unwrap(),
            );
        }
        ReliableDownlinkRequest::Close => {
            request.headers_mut().insert(
                header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
        }
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        } => {
            request.headers_mut().insert(
                header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME),
                HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
            );
        }
        ReliableDownlinkRequest::Legacy
        | ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        } => {}
    }
    request
}

async fn h2_pair(
    registry: RealityH2ReliableDownlinkRegistry,
) -> (h2::client::SendRequest<Bytes>, CancellationToken) {
    let (client_io, server_io) = duplex(256 * 1024);
    let (sender, client_connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = client_connection.await;
    });
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        loop {
            let accepted = tokio::select! {
                () = wait_cancelled(server_stop.clone()) => break,
                accepted = connection.accept() => accepted,
            };
            let Some(Ok((incoming, respond))) = accepted else {
                break;
            };
            let method = incoming.method().clone();
            let headers = incoming.headers().clone();
            let session_id = headers
                .get(TEST_SESSION_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let packet_sequence_present = headers.contains_key(TEST_SEQUENCE_HEADER);
            let registry = registry.clone();
            tokio::spawn(async move {
                match registry
                    .route_h2(
                        &method,
                        &headers,
                        session_id.as_deref(),
                        packet_sequence_present,
                        true,
                        respond,
                    )
                    .await
                {
                    Ok(ReliableDownlinkH2Route::Legacy(mut respond)) => {
                        let response = Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(())
                            .unwrap();
                        let _ = respond.send_response(response, true);
                    }
                    Ok(ReliableDownlinkH2Route::Handled(_)) | Err(_) => {}
                }
            });
        }
    });
    (sender, stop)
}

async fn send_request(
    sender: &mut h2::client::SendRequest<Bytes>,
    request: Request<()>,
) -> http::Response<h2::RecvStream> {
    let mut ready = sender.clone().ready().await.unwrap();
    let (response, _) = ready.send_request(request, true).unwrap();
    response.await.unwrap()
}

async fn read_at_least(body: &mut h2::RecvStream, minimum: usize) -> Vec<u8> {
    let mut output = Vec::new();
    while output.len() < minimum {
        let bytes = body.data().await.unwrap().unwrap();
        let length = bytes.len();
        output.extend_from_slice(&bytes);
        body.flow_control().release_capacity(length).unwrap();
    }
    output
}

async fn run_short_lived_h2_parent(
    registry: RealityH2ReliableDownlinkRegistry,
    session_id: &'static str,
    kind: ReliableDownlinkRequest,
    minimum_body_bytes: usize,
) -> Vec<u8> {
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let (mut sender, stop) = h2_pair(registry).await;
            let response = send_request(&mut sender, request(Some(session_id), kind)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body();
            let bytes = read_at_least(&mut body, minimum_body_bytes).await;
            drop(body);
            drop(sender);
            stop.cancel();
            tokio::task::yield_now().await;
            bytes
        })
    })
    .await
    .unwrap()
}

fn assert_reliable_stream(bytes: &[u8], hello: u64, data_offset: u64, payload: &[u8]) {
    validate_preface(bytes).unwrap();
    let mut offset = RELIABLE_DOWNLINK_PREFACE.len();
    let (hello_frame, used) = decode_frame(&bytes[offset..]).unwrap();
    assert_eq!(hello_frame.kind(), DownlinkFrameType::Hello);
    assert_eq!(hello_frame.value(), hello);
    offset += used;
    let (data_frame, used) = decode_frame(&bytes[offset..]).unwrap();
    assert_eq!(data_frame.kind(), DownlinkFrameType::Data);
    assert_eq!(data_frame.value(), data_offset);
    assert_eq!(data_frame.payload(), payload);
    assert_eq!(offset + used, bytes.len());
}

async fn wait_cancelled(cancellation: CancellationToken) {
    while !cancellation.is_cancelled() {
        sleep(Duration::from_millis(1)).await;
    }
}

async fn wait_for_session_count(registry: &RealityH2ReliableDownlinkRegistry, expected: usize) {
    for _ in 0..100 {
        if registry.session_count() == expected {
            return;
        }
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(registry.session_count(), expected);
}

/// Fencing evidence expected on one attach response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedFencingEcho {
    None,
    Offer,
    Attempt(u64),
}

async fn attach_and_assert_fencing_echo(
    sender: &mut h2::client::SendRequest<Bytes>,
    session_id: &'static str,
    kind: ReliableDownlinkRequest,
    expected: ExpectedFencingEcho,
) {
    let response = send_request(sender, request(Some(session_id), kind)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    let fencing = response
        .headers()
        .get(header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME));
    let attempt = response
        .headers()
        .get(header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME));
    match expected {
        ExpectedFencingEcho::None => {
            assert!(fencing.is_none());
            assert!(attempt.is_none());
        }
        ExpectedFencingEcho::Offer => {
            assert_eq!(fencing.unwrap(), RELIABLE_DOWNLINK_HEADER_VALUE);
            assert!(attempt.is_none());
        }
        ExpectedFencingEcho::Attempt(expected_attempt) => {
            assert_eq!(fencing.unwrap(), RELIABLE_DOWNLINK_HEADER_VALUE);
            assert_eq!(
                attempt.map(|value| value.to_str().unwrap().parse::<u64>().unwrap()),
                Some(expected_attempt)
            );
        }
    }
    let mut body = response.into_body();
    let first = read_at_least(&mut body, RELIABLE_DOWNLINK_PREFACE.len() + 16).await;
    validate_preface(&first).unwrap();
    drop(body);
}

#[tokio::test(flavor = "current_thread")]
async fn fenced_initial_and_resume_attach_echo_the_go_hub_contract() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    // Initial attach with a fencing offer echoes fencing support alone; the
    // fenced resume then echoes fencing plus the identical decimal attempt.
    attach_and_assert_fencing_echo(
        &mut sender,
        "fenced-echo",
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: true,
        },
        ExpectedFencingEcho::Offer,
    )
    .await;
    attach_and_assert_fencing_echo(
        &mut sender,
        "fenced-echo",
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: Some(1),
        },
        ExpectedFencingEcho::Attempt(1),
    )
    .await;

    // Legacy regression: fencing-free sessions see no fencing headers.
    for kind in [
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
    ] {
        attach_and_assert_fencing_echo(&mut sender, "legacy-echo", kind, ExpectedFencingEcho::None)
            .await;
    }

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_request_returns_the_untouched_responder() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let response = send_request(
        &mut sender,
        request(Some("legacy"), ReliableDownlinkRequest::Legacy),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(registry.session_count(), 0);

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn absent_control_sessions_return_v9d_statuses_without_creation() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let resume = send_request(
        &mut sender,
        request(
            Some("missing"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 0,
                fencing_attempt: None,
            },
        ),
    )
    .await;
    assert_eq!(resume.status(), StatusCode::CONFLICT);
    assert_eq!(resume.headers()[CACHE_CONTROL], "no-store");

    let ack = send_request(
        &mut sender,
        request(
            Some("missing"),
            ReliableDownlinkRequest::AckOnly { offset: 0 },
        ),
    )
    .await;
    assert_eq!(ack.status(), StatusCode::CONFLICT);

    let close = send_request(&mut sender, {
        let mut request = request(Some("missing"), ReliableDownlinkRequest::Close);
        request.headers_mut().insert(
            header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
            HeaderValue::from_static("ignored-by-close"),
        );
        request
    })
    .await;
    assert_eq!(close.status(), StatusCode::OK);
    assert_eq!(registry.session_count(), 0);

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn ack_parse_errors_follow_v9d_lookup_before_validation_order() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let mut missing_ack = request(
        Some("ack-order"),
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
    );
    missing_ack.headers_mut().insert(
        header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );

    let absent = send_request(&mut sender, missing_ack.clone()).await;
    assert_eq!(absent.status(), StatusCode::CONFLICT);

    registry.get_or_create("ack-order").unwrap();
    let existing = send_request(&mut sender, missing_ack).await;
    assert_eq!(existing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(registry.session_count(), 1);

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_explicit_control_is_rejected_without_session_creation() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let mut malformed = request(
        Some("malformed"),
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
    );
    malformed.headers_mut().append(
        header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("1"),
    );

    let response = send_request(&mut sender, malformed).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(registry.session_count(), 0);

    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn close_then_recreate_keeps_the_new_identity_on_the_same_h2_parent() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let initial = send_request(
        &mut sender,
        request(
            Some("reused"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(registry.session_count(), 1);

    let close = send_request(
        &mut sender,
        request(Some("reused"), ReliableDownlinkRequest::Close),
    )
    .await;
    assert_eq!(close.status(), StatusCode::OK);
    drop(initial);
    wait_for_session_count(&registry, 0).await;

    let replacement = send_request(
        &mut sender,
        request(
            Some("reused"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(replacement.status(), StatusCode::OK);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(registry.session_count(), 1);

    drop(replacement);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn delayed_old_generation_termination_cannot_remove_its_replacement() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let old = registry.get_or_create("generation").unwrap();
    let old_server = registry.ensure_server("generation", &old).unwrap();
    let removed = registry.remove("generation").unwrap();
    assert!(Arc::ptr_eq(&removed, &old));
    let replacement = registry.get_or_create("generation").unwrap();

    registry.inner.remove_if_same("generation", &old);
    let current = registry.lookup("generation").unwrap();
    assert!(Arc::ptr_eq(&current, &replacement));

    old_server.close().await.unwrap();
    assert_eq!(
        old_server.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    registry.inner.remove_if_same("generation", &old);

    let current = registry.lookup("generation").unwrap();
    assert!(Arc::ptr_eq(&current, &replacement));
    assert_eq!(registry.session_count(), 1);

    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_resume_and_close_preserve_the_h2_parent_and_remove_the_session() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let initial = send_request(
        &mut sender,
        request(
            Some("racing"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(registry.session_count(), 1);

    let mut resume_sender = sender.clone();
    let mut close_sender = sender.clone();
    let (resume, close) = timeout(Duration::from_secs(2), async {
        tokio::join!(
            send_request(
                &mut resume_sender,
                request(
                    Some("racing"),
                    ReliableDownlinkRequest::ResumeAttach {
                        resume_offset: 0,
                        fencing_attempt: None
                    },
                ),
            ),
            send_request(
                &mut close_sender,
                request(Some("racing"), ReliableDownlinkRequest::Close),
            ),
        )
    })
    .await
    .expect("resume/close race must not hang or reset the H2 parent");

    assert!(matches!(
        resume.status(),
        StatusCode::OK | StatusCode::CONFLICT
    ));
    assert_eq!(close.status(), StatusCode::OK);
    assert_eq!(close.headers()[CACHE_CONTROL], "no-store");
    wait_for_session_count(&registry, 0).await;

    let legacy = send_request(
        &mut sender,
        request(Some("legacy-after-close"), ReliableDownlinkRequest::Legacy),
    )
    .await;
    assert_eq!(legacy.status(), StatusCode::NO_CONTENT);

    drop(initial);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn duplicate_initial_attach_reuses_one_logical_session() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let first = send_request(
        &mut sender,
        request(
            Some("duplicate"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let original = registry.lookup("duplicate").unwrap();

    let replacement_sink = send_request(
        &mut sender,
        request(
            Some("duplicate"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(replacement_sink.status(), StatusCode::OK);
    let current = registry.lookup("duplicate").unwrap();
    assert!(Arc::ptr_eq(&current, &original));
    assert_eq!(registry.session_count(), 1);

    drop(first);
    drop(replacement_sink);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn bad_resume_without_sink_preserves_the_generation_for_a_valid_resume() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let original = registry.get_or_create("bad-resume").unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let rejected = send_request(
        &mut sender,
        request(
            Some("bad-resume"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 1,
                fencing_attempt: None,
            },
        ),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    assert_eq!(registry.session_count(), 1);
    assert!(original.server().unwrap().termination().is_none());

    let replacement = send_request(
        &mut sender,
        request(
            Some("bad-resume"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 0,
                fencing_attempt: None,
            },
        ),
    )
    .await;
    assert_eq!(replacement.status(), StatusCode::OK);
    assert_eq!(registry.session_count(), 1);

    drop(replacement);
    registry.close_all();
    assert_eq!(registry.session_count(), 0);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_registry_close_drains_data_and_prevents_late_lazy_actor_creation() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let lazy = registry.get_or_create("lazy-during-close").unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("normal-drain"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    let server = registry.lookup("normal-drain").unwrap().server().unwrap();
    registry
        .write("normal-drain", Bytes::from_static(b"accepted-before-close"))
        .await
        .unwrap();
    registry.close_all_gracefully().await.unwrap();
    assert_eq!(registry.session_count(), 0);
    assert_eq!(
        server.wait_terminated().await,
        ReliableDownlinkServerTermination::Closed
    );
    assert!(matches!(
        registry.ensure_server("lazy-during-close", &lazy),
        Err(RealityH2ReliableDownlinkServerError::ActorUnavailable)
    ));
    assert!(lazy.server().is_none());
    let mut body = response.into_body();
    let bytes = read_at_least(
        &mut body,
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + 21 + 16,
    )
    .await;
    let start = RELIABLE_DOWNLINK_PREFACE.len() + 16;
    let (data, used) = decode_frame(&bytes[start..]).unwrap();
    let (close, _) = decode_frame(&bytes[start + used..]).unwrap();
    assert_eq!(data.payload(), b"accepted-before-close");
    assert_eq!(close.kind(), DownlinkFrameType::Close);
    assert_eq!(close.value(), 21);
    while let Some(trailing) = body.data().await {
        assert!(
            trailing.unwrap().is_empty(),
            "only an empty H2 END_STREAM may follow Close"
        );
    }
    registry.close_all_gracefully().await.unwrap();
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_registry_failure_joins_every_actor_and_cancellation_keeps_ownership() {
    for cancel in [false, true] {
        let registry = RealityH2ReliableDownlinkRegistry::spawn(CancellationToken::new()).unwrap();
        let held = registry.get_or_create("held-body").unwrap();
        let stalled = registry.ensure_server("held-body", &held).unwrap();
        stalled
            .write(Bytes::from_static(b"retained"))
            .await
            .unwrap();
        let body = stalled
            .open_h1_attach(
                ReliableDownlinkRequest::InitialAttach {
                    fencing_offer: false,
                },
                ReliableDownlinkH1Staging::Queued,
            )
            .await
            .unwrap();
        let idle = registry.get_or_create("idle-peer").unwrap();
        let other = registry.ensure_server("idle-peer", &idle).unwrap();
        if cancel {
            assert!(
                timeout(Duration::from_millis(10), registry.close_all_gracefully())
                    .await
                    .is_err()
            );
        } else {
            assert!(matches!(
                registry.close_all_gracefully().await,
                Err(RealityH2ReliableDownlinkServerError::CloseTimeout)
            ));
        }
        assert_eq!(registry.session_count(), 0);
        for server in [stalled, other] {
            assert_eq!(
                timeout(Duration::from_secs(2), server.wait_terminated())
                    .await
                    .unwrap(),
                ReliableDownlinkServerTermination::Closed
            );
        }
        drop(body);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn idle_h1_receiver_loss_expires_actor_registry_and_upload_reader_without_writes() {
    assert_eq!(
        weneed_transport_core::downlink::DownlinkServer::v9d().recovery_timeout(),
        Duration::from_secs(30),
    );
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default()
            .with_recovery_timeout_for_test(Duration::from_millis(25)),
        ReliableDownlinkRegistryPolicy::default(),
    )
    .unwrap();
    let identity = registry.get_or_create("idle-h1-recovery").unwrap();
    assert!(
        identity
            .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            })
            .unwrap()
    );
    let server = registry
        .ensure_server("idle-h1-recovery", &identity)
        .unwrap();
    let receiver = timeout(Duration::from_secs(1), server.attach_h1_sink_for_test())
        .await
        .unwrap();
    assert!(matches!(
        identity.finish_pending_application_attach(true),
        FinishApplicationAttach::Ready
    ));
    let mut application = registry.take_application("idle-h1-recovery").unwrap();
    let (started, starting) = tokio::sync::oneshot::channel();
    let (returned, mut read_done) = tokio::sync::oneshot::channel();
    let reader = std::thread::spawn(move || {
        let _ = started.send(());
        let result = application
            .read(&mut [0_u8; 1])
            .map_err(|error| error.to_string());
        drop(application);
        let _ = returned.send(result);
    });
    timeout(Duration::from_secs(1), starting)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        read_done.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    // No application write or Close command follows this physical receiver loss.
    drop(receiver);
    let terminal = timeout(Duration::from_millis(200), server.wait_terminated()).await;
    let reader_before_cleanup = if matches!(
        terminal,
        Ok(ReliableDownlinkServerTermination::RecoveryExpired)
    ) {
        timeout(Duration::from_millis(200), &mut read_done)
            .await
            .ok()
    } else {
        None
    };
    let reader_finished_before_cleanup = reader_before_cleanup.is_some();
    let registry_retired_before_cleanup = registry.session_count() == 0;

    // A failing old forwarder still gets deterministic, owned cleanup before
    // any assertion reports the failure, including the blocked upload reader.
    identity.close_application();
    registry.close_all();
    cancellation.cancel();
    let reader_result = if let Some(result) = reader_before_cleanup {
        result
    } else {
        timeout(Duration::from_secs(1), read_done).await.unwrap()
    };
    reader.join().unwrap();
    let _ = timeout(Duration::from_secs(1), server.wait_terminated())
        .await
        .unwrap();
    assert!(
        matches!(
            terminal,
            Ok(ReliableDownlinkServerTermination::RecoveryExpired)
        ),
        "{terminal:?}"
    );
    assert!(
        reader_finished_before_cleanup,
        "upload reader needed forced fixture cleanup"
    );
    assert!(
        registry_retired_before_cleanup,
        "registry retained an expired actor"
    );
    assert!(matches!(reader_result, Ok(Ok(0))), "{reader_result:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_expired_cleanup_after_monitor_eof_is_idempotent() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default()
            .with_recovery_timeout_for_test(Duration::from_millis(25)),
        ReliableDownlinkRegistryPolicy::default(),
    )
    .unwrap();
    let identity = registry.get_or_create("expired-cleanup").unwrap();
    assert!(
        identity
            .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            })
            .unwrap()
    );
    let server = registry
        .ensure_server("expired-cleanup", &identity)
        .unwrap();
    let receiver = timeout(Duration::from_secs(1), server.attach_h1_sink_for_test())
        .await
        .unwrap();
    assert!(matches!(
        identity.finish_pending_application_attach(true),
        FinishApplicationAttach::Ready
    ));
    let mut application = registry.take_application("expired-cleanup").unwrap();
    let control = application.downlink();
    let mut reader = tokio::task::spawn_blocking(move || {
        let result = application
            .read(&mut [0_u8; 1])
            .map_err(|error| error.to_string());
        (application, result)
    });
    drop(receiver);
    let terminal = timeout(Duration::from_millis(200), server.wait_terminated()).await;
    let natural_eof = timeout(Duration::from_millis(200), &mut reader).await;
    let eof_before_cleanup = natural_eof.is_ok();
    let (application, read) = if let Ok(joined) = natural_eof {
        joined.unwrap()
    } else {
        identity.close_application();
        registry.close_all();
        timeout(Duration::from_secs(1), reader)
            .await
            .unwrap()
            .unwrap()
    };
    let retired_before_cleanup = registry.session_count() == 0;
    let first = control.close_application().await;
    let repeated = control.close_application().await;
    let owner = application.close().await;
    registry.close_all();
    cancellation.cancel();
    assert!(
        matches!(
            terminal,
            Ok(ReliableDownlinkServerTermination::RecoveryExpired)
        ),
        "{terminal:?}"
    );
    assert!(eof_before_cleanup && retired_before_cleanup);
    assert_eq!(read, Ok(0));
    assert!(
        first.is_ok(),
        "first cleanup after natural expiry: {first:?}"
    );
    assert!(
        repeated.is_ok(),
        "repeated cleanup after natural expiry: {repeated:?}"
    );
    assert!(
        owner.is_ok(),
        "owner cleanup after natural expiry: {owner:?}"
    );
    assert_eq!(
        server.termination(),
        Some(ReliableDownlinkServerTermination::RecoveryExpired)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_ack_is_advisory_and_never_creates_or_reaps_on_bad_offset() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let session = registry.get_or_create("packet-up").unwrap();
    registry
        .ensure_server("packet-up", &session)
        .unwrap()
        .write(Bytes::from_static(b"abc"))
        .await
        .unwrap();

    let empty = HeaderMap::new();
    assert_eq!(
        registry
            .acknowledge_packet_up(Some("packet-up"), &empty)
            .await,
        PacketUpDownlinkAckOutcome::Absent
    );

    let mut too_far = HeaderMap::new();
    too_far.insert(
        header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("4"),
    );
    assert_eq!(
        registry
            .acknowledge_packet_up(Some("packet-up"), &too_far)
            .await,
        PacketUpDownlinkAckOutcome::Rejected
    );
    assert_eq!(registry.session_count(), 1);

    let mut valid = HeaderMap::new();
    valid.insert(
        header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    assert_eq!(
        registry
            .acknowledge_packet_up(Some("packet-up"), &valid)
            .await,
        PacketUpDownlinkAckOutcome::Applied(3)
    );

    valid.append(
        header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("3"),
    );
    assert_eq!(
        registry
            .acknowledge_packet_up(Some("packet-up"), &valid)
            .await,
        PacketUpDownlinkAckOutcome::Malformed
    );
    assert_eq!(registry.session_count(), 1);

    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_registry_budgets_reject_only_new_reliable_sessions() {
    let cancellation = CancellationToken::new();
    let policy = ReliableDownlinkRegistryPolicy::new(
        NonZeroUsize::new(1).unwrap(),
        NonZeroUsize::new(8).unwrap(),
    );
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        policy,
    )
    .unwrap();
    registry.get_or_create("first").unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let capacity = send_request(
        &mut sender,
        request(
            Some("second"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(capacity.status(), StatusCode::SERVICE_UNAVAILABLE);

    let too_long = send_request(
        &mut sender,
        request(
            Some("123456789"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(too_long.status(), StatusCode::BAD_REQUEST);
    assert_eq!(registry.session_count(), 1);

    let legacy = send_request(
        &mut sender,
        request(Some("123456789"), ReliableDownlinkRequest::Legacy),
    )
    .await;
    assert_eq!(legacy.status(), StatusCode::NO_CONTENT);

    stop.cancel();
    cancellation.cancel();
}

fn test_application_policy(timeout: Duration) -> XhttpH2ApplicationPolicy {
    XhttpH2ApplicationPolicy::new(PacketInboxLimits::new(4, 64, 32, 8).unwrap(), timeout).unwrap()
}

#[test]
fn rejects_zero_application_transition_timeout() {
    assert_eq!(
        XhttpH2ApplicationPolicy::new(PacketInboxLimits::new(1, 1, 1, 1).unwrap(), Duration::ZERO,)
            .unwrap_err(),
        XhttpH2ApplicationPolicyError::ZeroApplicationTransitionTimeout
    );
}

#[test]
fn rejects_application_transition_timeout_outside_the_monotonic_clock_range() {
    assert_eq!(
        XhttpH2ApplicationPolicy::new(PacketInboxLimits::new(1, 1, 1, 1).unwrap(), Duration::MAX,)
            .unwrap_err(),
        XhttpH2ApplicationPolicyError::ApplicationTransitionTimeoutOutOfRange
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pending_application_attach_attempts_have_an_explicit_bound() {
    let cancellation = CancellationToken::new();
    let policy = test_application_policy(Duration::from_secs(1))
        .with_max_pending_application_attaches(NonZeroUsize::new(1).unwrap());
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_application_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        ReliableDownlinkRegistryPolicy::default(),
        policy,
    )
    .unwrap();
    let session = registry.get_or_create("bounded-attaches").unwrap();

    assert!(
        session
            .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false
            })
            .unwrap()
    );
    assert_eq!(
        session
            .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false
            })
            .unwrap_err(),
        BeginApplicationAttachError::Capacity
    );
    assert_eq!(
        session.finish_pending_application_attach(false),
        FinishApplicationAttach::None
    );

    session.close_application();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_admission_is_atomic_and_downlink_ack_stays_advisory() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();

    let first = registry
        .admit_packet_up("upload", 0, b"same".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(first.accepted(), PacketUpAccept::New);
    assert_eq!(first.downlink_ack(), PacketUpDownlinkAckOutcome::Absent);
    assert_eq!(registry.session_count(), 1);
    assert!(matches!(
        registry.take_application("upload"),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationNotReady)
    ));

    let duplicate = registry
        .admit_packet_up("upload", 0, b"same".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(duplicate.accepted(), PacketUpAccept::Duplicate);
    assert!(matches!(
        registry
            .admit_packet_up("upload", 0, b"other".to_vec(), &HeaderMap::new())
            .await,
        Err(RealityH2ReliableDownlinkRegistryError::PacketUp(
            PacketUpServerError::Inbox(PacketInboxError::DuplicatePayloadConflict)
        ))
    ));
    assert_eq!(registry.session_count(), 1);

    let mut malformed_ack = HeaderMap::new();
    malformed_ack.insert(
        header(RELIABLE_DOWNLINK_ACK_HEADER_NAME),
        HeaderValue::from_static("not-an-offset"),
    );
    let second = registry
        .admit_packet_up("upload", 1, b"next".to_vec(), &malformed_ack)
        .await
        .unwrap();
    assert_eq!(second.accepted(), PacketUpAccept::New);
    assert_eq!(second.downlink_ack(), PacketUpDownlinkAckOutcome::Malformed);

    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_attach_releases_one_bidirectional_application_session() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    registry
        .admit_packet_up("application", 0, b"up".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let response = send_request(
        &mut sender,
        request(
            Some("application"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let application = registry.take_application("application").unwrap();
    assert_eq!(application.session_id(), "application");
    assert!(matches!(
        registry.take_application("application"),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken)
    ));
    let downlink = application.downlink();
    let read = tokio::task::spawn_blocking(move || {
        let mut application = application;
        let mut upload = [0u8; 2];
        application.read_exact(&mut upload).unwrap();
        (application, upload)
    });
    downlink.write(Bytes::from_static(b"down")).await.unwrap();
    let (application, upload) = read.await.unwrap();
    assert_eq!(&upload, b"up");

    drop(application);
    assert!(matches!(
        downlink.write(Bytes::from_static(b"late")).await,
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    wait_for_session_count(&registry, 0).await;
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn ready_application_dispatch_skips_pending_and_claimed_sessions() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    registry
        .admit_packet_up("pending", 0, b"pending".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    assert!(registry.take_ready_application().unwrap().is_none());

    registry
        .admit_packet_up("ready", 0, b"ready".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("ready"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let application = registry.take_ready_application().unwrap().unwrap();
    assert_eq!(application.session_id(), "ready");
    assert!(registry.take_ready_application().unwrap().is_none());

    drop(application);
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn downlink_close_retires_the_generation_and_wakes_the_upload_reader() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("downlink-close"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let application = registry.take_application("downlink-close").unwrap();
    let downlink = application.downlink();
    let blocked_read = tokio::task::spawn_blocking(move || {
        let mut application = application;
        let mut byte = [0u8; 1];
        let read = application.read(&mut byte).unwrap();
        (application, read)
    });

    downlink.close_application().await.unwrap();
    let (application, read) = timeout(Duration::from_secs(1), blocked_read)
        .await
        .expect("application reader should be woken")
        .unwrap();
    assert_eq!(read, 0);
    assert!(matches!(
        downlink.write(Bytes::from_static(b"late")).await,
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    assert_eq!(registry.session_count(), 0);

    drop(application);
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn resume_can_be_the_first_successful_application_attach() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    registry
        .admit_packet_up("resume-first", 0, b"up".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;

    let response = send_request(
        &mut sender,
        request(
            Some("resume-first"),
            ReliableDownlinkRequest::ResumeAttach {
                resume_offset: 0,
                fencing_attempt: None,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut application = registry.take_application("resume-first").unwrap();
    let mut upload = [0u8; 2];
    application.read_exact(&mut upload).unwrap();
    assert_eq!(&upload, b"up");

    drop(application);
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_actor_survives_the_first_physical_parent_runtime() {
    const SESSION_ID: &str = "cross-parent-runtime";
    const PAYLOAD: &[u8] = b"retained-after-parent-drop";

    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();

    let initial = run_short_lived_h2_parent(
        registry.clone(),
        SESSION_ID,
        ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        },
        RELIABLE_DOWNLINK_PREFACE.len() + 16,
    )
    .await;
    validate_preface(&initial).unwrap();
    let (hello, used) = decode_frame(&initial[RELIABLE_DOWNLINK_PREFACE.len()..]).unwrap();
    assert_eq!(hello.kind(), DownlinkFrameType::Hello);
    assert_eq!(hello.value(), 0);
    assert_eq!(RELIABLE_DOWNLINK_PREFACE.len() + used, initial.len());

    let application = registry.take_application(SESSION_ID).unwrap();
    let downlink = application.downlink();
    downlink.write(Bytes::from_static(PAYLOAD)).await.unwrap();

    let resumed = run_short_lived_h2_parent(
        registry.clone(),
        SESSION_ID,
        ReliableDownlinkRequest::ResumeAttach {
            resume_offset: 0,
            fencing_attempt: None,
        },
        RELIABLE_DOWNLINK_PREFACE.len() + 16 + 16 + PAYLOAD.len(),
    )
    .await;
    assert_reliable_stream(&resumed, PAYLOAD.len() as u64, 0, PAYLOAD);

    drop(application);
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn unclaimed_ready_application_is_reaped_after_the_handoff_boundary() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_application_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        ReliableDownlinkRegistryPolicy::default(),
        test_application_policy(Duration::from_millis(15)),
    )
    .unwrap();
    registry
        .admit_packet_up("unclaimed", 0, b"queued".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("unclaimed"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    wait_for_session_count(&registry, 0).await;
    assert!(matches!(
        registry.take_application("unclaimed"),
        Err(RealityH2ReliableDownlinkRegistryError::SessionNotFound)
    ));
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_only_session_expires_at_the_pending_application_boundary() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_application_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        ReliableDownlinkRegistryPolicy::default(),
        test_application_policy(Duration::from_millis(15)),
    )
    .unwrap();
    registry
        .admit_packet_up("pending", 0, b"queued".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(registry.session_count(), 1);

    wait_for_session_count(&registry, 0).await;
    assert!(matches!(
        registry.take_application("pending"),
        Err(RealityH2ReliableDownlinkRegistryError::SessionNotFound)
    ));
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_pending_attach_is_reaped_after_its_original_deadline() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn_with_application_policy(
        cancellation.clone(),
        ReliableDownlinkH2Policy::default(),
        ReliableDownlinkRegistryPolicy::default(),
        test_application_policy(Duration::from_millis(10)),
    )
    .unwrap();
    let session = registry.get_or_create("cancelled-attach").unwrap();
    assert!(
        session
            .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false
            })
            .unwrap()
    );
    let guard = PendingApplicationAttach {
        runtime: registry.inner.runtime.clone(),
        registry: Arc::downgrade(&registry.inner),
        session_id: "cancelled-attach".to_owned(),
        session,
        handoff_timeout: Duration::from_millis(10),
        active: true,
    };

    sleep(Duration::from_millis(20)).await;
    assert_eq!(registry.session_count(), 1);
    drop(guard);
    wait_for_session_count(&registry, 0).await;
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn old_application_drop_cannot_remove_a_replacement_generation() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("generation-app"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    let application = registry.take_application("generation-app").unwrap();
    let old = registry.remove("generation-app").unwrap();
    assert!(Arc::ptr_eq(&old, &application.session));
    let replacement = registry.get_or_create("generation-app").unwrap();

    drop(application);
    sleep(Duration::from_millis(20)).await;
    let current = registry.lookup("generation-app").unwrap();
    assert!(Arc::ptr_eq(&current, &replacement));
    assert_eq!(registry.session_count(), 1);

    replacement.close_application();
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn old_downlink_close_cannot_remove_a_replacement_generation() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("generation-downlink"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let application = registry.take_application("generation-downlink").unwrap();
    let downlink = application.downlink();
    let old = registry.remove("generation-downlink").unwrap();
    assert!(Arc::ptr_eq(&old, &application.session));
    let replacement = registry.get_or_create("generation-downlink").unwrap();

    downlink.close_application().await.unwrap();
    let current = registry.lookup("generation-downlink").unwrap();
    assert!(Arc::ptr_eq(&current, &replacement));
    assert_eq!(registry.session_count(), 1);

    drop(application);
    replacement.close_application();
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_first_packet_admissions_share_one_session_and_one_delivery() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(17));
    let mut threads = Vec::new();
    for _ in 0..16 {
        let registry = registry.clone();
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            let runtime = registry.inner.runtime.clone();
            let _runtime_guard = runtime.enter();
            barrier.wait();
            let session = registry.get_or_create("concurrent").unwrap();
            let accepted = session.admit_packet(0, b"once".to_vec(), None);
            (session, accepted)
        }));
    }
    barrier.wait();

    let mut new = 0;
    let mut duplicate = 0;
    let mut identity = None;
    for thread in threads {
        let (session, accepted) = thread.join().unwrap();
        if let Some(identity) = &identity {
            assert!(Arc::ptr_eq(identity, &session));
        } else {
            identity = Some(Arc::clone(&session));
        }
        match accepted.unwrap() {
            PacketUpAccept::New => new += 1,
            PacketUpAccept::Duplicate => duplicate += 1,
            PacketUpAccept::StaleDuplicate => panic!("packet zero has not been delivered"),
        }
    }
    assert_eq!(new, 1);
    assert_eq!(duplicate, 15);
    assert_eq!(registry.session_count(), 1);

    let (mut sender, stop) = h2_pair(registry.clone()).await;
    let response = send_request(
        &mut sender,
        request(
            Some("concurrent"),
            ReliableDownlinkRequest::InitialAttach {
                fencing_offer: false,
            },
        ),
    )
    .await;
    let mut application = registry.take_application("concurrent").unwrap();
    let mut upload = [0u8; 4];
    application.read_exact(&mut upload).unwrap();
    assert_eq!(&upload, b"once");

    drop(application);
    drop(response);
    stop.cancel();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn packet_and_stream_source_race_has_exactly_one_winner() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let session = registry.get_or_create("source-race").unwrap();
    let barrier = Arc::new(Barrier::new(3));

    let packet_session = Arc::clone(&session);
    let packet_barrier = Arc::clone(&barrier);
    let packet = std::thread::spawn(move || {
        packet_barrier.wait();
        packet_session.admit_packet(0, b"packet".to_vec(), None)
    });

    let stream_session = Arc::clone(&session);
    let stream_barrier = Arc::clone(&barrier);
    let stream = std::thread::spawn(move || {
        let reader = LegacyUploadReader::from_test_bytes(Bytes::from_static(b"stream"));
        stream_barrier.wait();
        stream_session.select_stream(reader)
    });

    barrier.wait();
    let packet = packet.join().unwrap();
    let stream = stream.join().unwrap();
    match (packet, stream) {
        (Ok(PacketUpAccept::New), Err(error)) | (Err(error), Ok(())) => {
            assert!(matches!(
                error,
                RealityH2ReliableDownlinkRegistryError::UploadSourceConflict
            ));
        }
        (packet, stream) => panic!("exactly one upload source must win: {packet:?}, {stream:?}"),
    }

    session.close_application();
    registry.remove_if_same("source-race", &session);
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn upload_source_conflicts_preserve_the_first_selected_source() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();

    registry
        .admit_packet_up("packet-first", 0, b"packet".to_vec(), &HeaderMap::new())
        .await
        .unwrap();
    assert!(matches!(
        registry.register_stream_up(
            "packet-first",
            LegacyUploadReader::from_test_bytes(Bytes::from_static(b"stream")),
        ),
        Err(RealityH2ReliableDownlinkRegistryError::UploadSourceConflict)
    ));
    let packet_binding = registry.claim_legacy_application("packet-first").unwrap();
    let packet = tokio::task::spawn_blocking(move || {
        let mut upload = packet_binding.upload;
        let mut bytes = [0_u8; 6];
        upload.read_exact(&mut bytes).unwrap();
        bytes
    })
    .await
    .unwrap();
    assert_eq!(&packet, b"packet");

    let stream_lease = registry
        .register_stream_up(
            "stream-first",
            LegacyUploadReader::from_test_bytes(Bytes::from_static(b"stream")),
        )
        .unwrap();
    assert!(matches!(
        registry.register_stream_up(
            "stream-first",
            LegacyUploadReader::from_test_bytes(Bytes::from_static(b"duplicate")),
        ),
        Err(RealityH2ReliableDownlinkRegistryError::DuplicateStreamUp)
    ));
    assert!(matches!(
        registry
            .admit_packet_up("stream-first", 0, b"packet".to_vec(), &HeaderMap::new())
            .await,
        Err(RealityH2ReliableDownlinkRegistryError::UploadSourceConflict)
    ));
    let stream_binding = registry.claim_legacy_application("stream-first").unwrap();
    let stream = tokio::task::spawn_blocking(move || {
        let mut upload = stream_binding.upload;
        let mut bytes = [0_u8; 6];
        upload.read_exact(&mut bytes).unwrap();
        bytes
    })
    .await
    .unwrap();
    assert_eq!(&stream, b"stream");

    drop(stream_lease);
    registry.close_all();
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_and_reliable_claim_race_has_exactly_one_winner() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let session = registry.get_or_create("claim-race").unwrap();
    let barrier = Arc::new(Barrier::new(3));

    let legacy_session = Arc::clone(&session);
    let legacy_barrier = Arc::clone(&barrier);
    let legacy = std::thread::spawn(move || {
        legacy_barrier.wait();
        legacy_session.claim_legacy_application()
    });

    let reliable_session = Arc::clone(&session);
    let reliable_barrier = Arc::clone(&barrier);
    let reliable = std::thread::spawn(move || {
        reliable_barrier.wait();
        reliable_session.begin_application_attach(ReliableDownlinkRequest::InitialAttach {
            fencing_offer: false,
        })
    });

    barrier.wait();
    let legacy = legacy.join().unwrap();
    let reliable = reliable.join().unwrap();
    match (legacy, reliable) {
        (Ok(_), Err(BeginApplicationAttachError::Conflict)) => {}
        (Err(RealityH2ReliableDownlinkRegistryError::ApplicationConflict), Ok(true)) => {
            assert_eq!(
                session.finish_pending_application_attach(false),
                FinishApplicationAttach::None
            );
        }
        _ => panic!("exactly one application claim must win"),
    }

    session.close_application();
    registry.remove_if_same("claim-race", &session);
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn close_all_is_permanent_and_wakes_an_unresolved_reader_with_sticky_eof() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let binding = registry.claim_legacy_application("closed").unwrap();
    let mut upload = binding.upload;

    registry.close_all();
    assert_eq!(registry.session_count(), 0);
    let mut byte = [0_u8; 1];
    assert_eq!(upload.read(&mut byte).unwrap(), 0);
    assert_eq!(upload.read(&mut byte).unwrap(), 0);

    assert!(matches!(
        registry
            .admit_packet_up("closed", 0, b"late".to_vec(), &HeaderMap::new())
            .await,
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    assert!(matches!(
        registry.claim_legacy_application("closed"),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    assert!(matches!(
        registry.register_stream_up(
            "closed",
            LegacyUploadReader::from_test_bytes(Bytes::from_static(b"late")),
        ),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    assert_eq!(registry.session_count(), 0);
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn close_all_racing_admission_cannot_repopulate_the_registry() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    let barrier = Arc::new(Barrier::new(18));
    let mut workers = Vec::new();
    for index in 0..16 {
        let registry = registry.clone();
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            registry.get_or_create(&format!("late-{index}"))
        }));
    }
    let closer_registry = registry.clone();
    let closer_barrier = Arc::clone(&barrier);
    let closer = std::thread::spawn(move || {
        closer_barrier.wait();
        closer_registry.close_all();
    });

    barrier.wait();
    for worker in workers {
        let _ = worker.join().unwrap();
    }
    closer.join().unwrap();

    assert_eq!(registry.session_count(), 0);
    assert!(matches!(
        registry.get_or_create("after-close"),
        Err(SessionAdmissionError::Closed)
    ));
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn unified_stream_error_is_sticky() {
    let cancellation = CancellationToken::new();
    let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
    registry
        .register_stream_up(
            "sticky-error",
            LegacyUploadReader::from_test_error(io::ErrorKind::UnexpectedEof, "test failure"),
        )
        .unwrap();
    let binding = registry.claim_legacy_application("sticky-error").unwrap();
    let errors = tokio::task::spawn_blocking(move || {
        let mut upload = binding.upload;
        let mut byte = [0_u8; 1];
        (0..2)
            .map(|_| upload.read(&mut byte).unwrap_err())
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();

    for error in errors {
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(error.to_string(), "test failure");
    }

    registry.close_all();
    cancellation.cancel();
}
