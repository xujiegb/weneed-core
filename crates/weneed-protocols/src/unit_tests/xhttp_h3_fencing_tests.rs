// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! server fencing state over real H3 streams and the fixed Go peer.

use std::collections::VecDeque;

use bytes::Buf as _;
use weneed_h3_transport::{h3, h3_quinn, quinn};
use weneed_transport_core::downlink::{DownlinkFrame, DownlinkFrameDecoder, DownlinkFrameType};

use super::*;

const WIRE_BUDGET: Duration = Duration::from_secs(3);

struct RawFencingDownlink {
    island: Arc<tokio::runtime::Runtime>,
    drive: Arc<crate::xhttp_h3_client::H3DriveLock>,
    connection: quinn::Connection,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
    headers: HeaderMap,
    decoder: DownlinkFrameDecoder,
    frames: VecDeque<DownlinkFrame>,
}

fn fencing_request(
    mut request: Request<()>,
    offset: Option<u64>,
    offer: bool,
    attempt: Option<u64>,
) -> Request<()> {
    insert(&mut request, RELIABLE, "1");
    if let Some(offset) = offset {
        insert(&mut request, ACK, &offset.to_string());
    }
    if offer || attempt.is_some() {
        insert(&mut request, FENCING, "1");
    }
    if let Some(attempt) = attempt {
        insert(&mut request, ATTEMPT, &attempt.to_string());
    }
    request
}

fn open_fencing_downlink(pool: &H3SharedPool, request: Request<()>) -> RawFencingDownlink {
    let pool = Arc::clone(pool);
    let path = request.uri().path().to_owned();
    blocking(move || {
        let (island, drive, connection, mut sender) = acquire_parts(&pool).into_stream_parts();
        let (stream, response) = drive_block_on(&island, &drive, async {
            tokio::time::timeout(WIRE_BUDGET, async {
                let mut stream = sender.send_request(request).await.unwrap();
                stream.finish().await.unwrap();
                let response = stream.recv_response().await.unwrap();
                (stream, response)
            })
            .await
            .expect("H3 fencing response header budget")
        });
        println!(
            "R21_FENCING_WIRE|path={path}|status={}|fencing={:?}|attempt={:?}|ack_echo={:?}|ack_applied={:?}",
            response.status(),
            header_value(response.headers(), FENCING),
            header_value(response.headers(), ATTEMPT),
            header_value(response.headers(), ACK_ECHO),
            header_value(response.headers(), ACK_APPLIED),
        );
        RawFencingDownlink {
            island,
            drive,
            connection,
            stream,
            status: response.status(),
            headers: response.headers().clone(),
            decoder: DownlinkFrameDecoder::new(),
            frames: VecDeque::new(),
        }
    })
}

fn receive_frame(mut raw: RawFencingDownlink) -> (RawFencingDownlink, DownlinkFrame) {
    blocking(move || {
        let island = Arc::clone(&raw.island);
        let drive = Arc::clone(&raw.drive);
        let frame = drive_block_on(&island, &drive, async {
            tokio::time::timeout(WIRE_BUDGET, async {
                loop {
                    if let Some(frame) = raw.frames.pop_front() {
                        return frame;
                    }
                    let mut bytes = raw
                        .stream
                        .recv_data()
                        .await
                        .unwrap()
                        .expect("live H3 downlink ended early");
                    let bytes = bytes.copy_to_bytes(bytes.remaining());
                    let mut consumed = 0;
                    while consumed < bytes.len() {
                        let decoded = raw.decoder.push(&bytes[consumed..]).unwrap();
                        assert!(decoded.consumed() > 0);
                        consumed += decoded.consumed();
                        if let Some(frame) = decoded.into_frame() {
                            raw.frames.push_back(frame);
                        }
                    }
                }
            })
            .await
            .expect("H3 fencing body frame budget")
        });
        assert!(
            raw.connection.close_reason().is_none(),
            "request handling closed QUIC parent"
        );
        (raw, frame)
    })
}

fn expect_hello(raw: RawFencingDownlink, produced: u64) -> RawFencingDownlink {
    assert_eq!(raw.status, StatusCode::OK);
    let (raw, frame) = receive_frame(raw);
    assert_eq!(frame.kind(), DownlinkFrameType::Hello);
    assert_eq!(frame.value(), produced);
    assert_eq!(frame.payload(), [] as [u8; 0]);
    raw
}

fn expect_data(mut raw: RawFencingDownlink, start: u64, expected: &[u8]) -> RawFencingDownlink {
    let mut payload = Vec::new();
    while payload.len() < expected.len() {
        let (returned, frame) = receive_frame(raw);
        raw = returned;
        assert_eq!(frame.kind(), DownlinkFrameType::Data);
        assert_eq!(frame.value(), start + u64::try_from(payload.len()).unwrap());
        payload.extend_from_slice(frame.payload());
    }
    assert_eq!(payload, expected);
    raw
}

fn assert_fencing_echo(headers: &HeaderMap, expected: Option<u64>) {
    if let Some(attempt) = expected {
        assert_eq!(header_value(headers, FENCING).as_deref(), Some("1"));
        assert_eq!(header_value(headers, ATTEMPT), Some(attempt.to_string()));
    } else {
        assert_eq!(header_value(headers, FENCING), None);
        assert_eq!(header_value(headers, ATTEMPT), None);
    }
}

fn reject_fencing_request(
    pool: &H3SharedPool,
    request: Request<()>,
    status: StatusCode,
    attempt: Option<u64>,
    connection_id: usize,
) {
    let mut raw = open_fencing_downlink(pool, request);
    assert_eq!(raw.status, status);
    assert_fencing_echo(&raw.headers, attempt);
    assert_eq!(header_value(&raw.headers, ACK_APPLIED), None);
    if status == StatusCode::CONFLICT {
        assert_eq!(header_value(&raw.headers, RELIABLE).as_deref(), Some("1"));
        assert_eq!(header_value(&raw.headers, ACK_ECHO).as_deref(), Some("1"));
    }
    assert_eq!(raw.connection.stable_id(), connection_id);
    blocking(move || {
        drive_block_on(&raw.island, &raw.drive, async {
            let body = tokio::time::timeout(
                WIRE_BUDGET,
                weneed_h3_transport::client::recv_full_body(&mut raw.stream),
            )
            .await
            .expect("rejected H3 response must terminate")
            .unwrap();
            assert_eq!(body, [] as [u8; 0]);
            assert!(raw.connection.close_reason().is_none());
        });
    });
}

fn malformed_fencing_requests(request: &Request<()>, offset: u64) -> Vec<Request<()>> {
    let mut output = Vec::new();
    for value in ["0", "03", "+3", "-3", "18446744073709551616", "x", ""] {
        let mut malformed = fencing_request(request.clone(), Some(offset), false, Some(3));
        insert(&mut malformed, ATTEMPT, value);
        output.push(malformed);
    }
    for name in [FENCING, ATTEMPT] {
        let mut malformed = fencing_request(request.clone(), Some(offset), false, Some(3));
        malformed
            .headers_mut()
            .append(HeaderName::from_static(name), HeaderValue::from_static("1"));
        output.push(malformed);
    }
    output.push(fencing_request(request.clone(), None, true, Some(3)));
    output.push(fencing_request(request.clone(), Some(offset), true, None));
    output
}

fn close_fencing_pool(pool: H3SharedPool) {
    blocking(move || {
        pool.take()
            .unwrap()
            .shutdown()
            .expect("normal fencing client terminal");
    });
}

fn close_wire_session(pool: &H3SharedPool, mut request: Request<()>) {
    insert(&mut request, RELIABLE, "1");
    insert(&mut request, "x-xhttp-reliable-downlink-close", "1");
    let mut raw = open_fencing_downlink(pool, request);
    assert_eq!(raw.status, StatusCode::OK);
    blocking(move || {
        drive_block_on(&raw.island, &raw.drive, async {
            let body = tokio::time::timeout(
                WIRE_BUDGET,
                weneed_h3_transport::client::recv_full_body(&mut raw.stream),
            )
            .await
            .expect("logical close response budget")
            .unwrap();
            assert_eq!(body, [] as [u8; 0]);
        });
    });
}

fn final_v27_fencing_requests(pool: &H3SharedPool, address: SocketAddr) {
    // The unchanged Go listener checks default XHTTP padding (100..=1000)
    // before it reaches reliable-downlink classification.
    let padding = "X".repeat(100);
    let request = |session: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/xhttp/{session}?x_padding={padding}",
                address.port()
            ))
            .body(())
            .unwrap()
    };
    let base_request = request("r21-final-not-offered");
    let base = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(base_request.clone(), None, false, None),
        ),
        0,
    );
    assert_fencing_echo(&base.headers, None);
    let identity = base.connection.stable_id();
    reject_fencing_request(
        pool,
        fencing_request(base_request.clone(), Some(0), false, Some(1)),
        StatusCode::CONFLICT,
        None,
        identity,
    );
    let base_legacy = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(base_request.clone(), Some(0), false, None),
        ),
        0,
    );
    assert_fencing_echo(&base_legacy.headers, None);
    close_wire_session(pool, base_request);

    let offered_request = request("r21-final-offered");
    let offered = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(offered_request.clone(), None, true, None),
        ),
        0,
    );
    assert_eq!(
        header_value(&offered.headers, FENCING).as_deref(),
        Some("1")
    );
    assert_eq!(header_value(&offered.headers, ATTEMPT), None);
    let legacy = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(offered_request.clone(), Some(0), false, None),
        ),
        0,
    );
    assert_fencing_echo(&legacy.headers, None);
    let fenced = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(offered_request.clone(), Some(0), false, Some(2)),
        ),
        0,
    );
    assert_fencing_echo(&fenced.headers, Some(2));
    for (attempt, echo) in [(None, None), (Some(2), Some(2)), (Some(1), Some(1))] {
        reject_fencing_request(
            pool,
            fencing_request(offered_request.clone(), Some(0), false, attempt),
            StatusCode::CONFLICT,
            echo,
            identity,
        );
    }
    reject_fencing_request(
        pool,
        fencing_request(offered_request.clone(), Some(1), false, Some(1)),
        StatusCode::CONFLICT,
        None,
        identity,
    );
    let latest = expect_hello(
        open_fencing_downlink(
            pool,
            fencing_request(offered_request.clone(), Some(0), false, Some(3)),
        ),
        0,
    );
    assert_fencing_echo(&latest.headers, Some(3));
    assert_eq!(latest.connection.stable_id(), identity);
    close_wire_session(pool, offered_request);
    drop((base, base_legacy, offered, legacy, fenced, latest));
}

/// Explicit process interoperability probe. The companion runner pins and
/// starts the unchanged legacy Xray binary, records ownership, and supplies only
/// its loopback H3 address and the existing CA. Empty replay keeps this a small
/// wire/state comparison; application-data preservation is tested above.
#[test]
#[ignore = "requires the runner-managed hash-pinned Final-v27 H3 process"]
fn final_v27_fencing_wire_rejection_contract() {
    use rustls::pki_types::pem::PemObject as _;

    let address: SocketAddr = std::env::var("R21_FINAL_V27_H3_ADDRESS")
        .expect("run tools/r2-1/run-final-v27-fencing.ps1")
        .parse()
        .unwrap();
    assert!(
        address.ip().is_loopback(),
        "this probe is confined to a local process"
    );
    let ca = std::env::var("R21_FINAL_V27_CA_PEM").expect("runner must supply the fixed CA path");
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let pool = H3SharedPoolInner::new(H3PacketParentPool::new(
        address,
        "localhost",
        tls::client_config(roots).unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        CancellationToken::new(),
    ));
    final_v27_fencing_requests(&pool, address);
    close_fencing_pool(pool);
    println!("R21_FINAL_V27_FENCING|result=PASS|sessions=2|rejections=5|client_terminal=normal");
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_h3_wire_state_table_preserves_replay_and_old_sink() {
    let harness = Harness::start();
    let pool = harness.pool();
    let request = harness.reliable_get("fencing-state-table");
    let mut base = expect_hello(
        open_fencing_downlink(&pool, fencing_request(request.clone(), None, false, None)),
        0,
    );
    assert_fencing_echo(&base.headers, None);
    let identity = base.connection.stable_id();
    let application = harness.take_application().await;
    application
        .write_downlink(Bytes::from_static(b"abcdef"))
        .await
        .unwrap();
    base = expect_data(base, 0, b"abcdef");
    reject_fencing_request(
        &pool,
        fencing_request(request.clone(), Some(5), false, Some(1)),
        StatusCode::CONFLICT,
        None,
        identity,
    );
    application
        .write_downlink(Bytes::from_static(b"g"))
        .await
        .unwrap();
    base = expect_data(base, 6, b"g");

    let offered = expect_hello(
        open_fencing_downlink(&pool, fencing_request(request.clone(), None, true, None)),
        7,
    );
    assert_eq!(
        header_value(&offered.headers, FENCING).as_deref(),
        Some("1")
    );
    assert_eq!(header_value(&offered.headers, ATTEMPT), None);
    let offered = expect_data(offered, 0, b"abcdefg");
    let legacy = expect_hello(
        open_fencing_downlink(
            &pool,
            fencing_request(request.clone(), Some(0), false, None),
        ),
        7,
    );
    assert_fencing_echo(&legacy.headers, None);
    let legacy = expect_data(legacy, 0, b"abcdefg");
    let fenced = expect_hello(
        open_fencing_downlink(
            &pool,
            fencing_request(request.clone(), Some(0), false, Some(2)),
        ),
        7,
    );
    assert_fencing_echo(&fenced.headers, Some(2));
    let mut fenced = expect_data(fenced, 0, b"abcdefg");
    for (attempt, echo) in [(None, None), (Some(2), Some(2)), (Some(1), Some(1))] {
        reject_fencing_request(
            &pool,
            fencing_request(request.clone(), Some(5), false, attempt),
            StatusCode::CONFLICT,
            echo,
            identity,
        );
    }
    // Go checks replay offset before stale attempt: this 409 must lose its echo.
    reject_fencing_request(
        &pool,
        fencing_request(request.clone(), Some(8), false, Some(1)),
        StatusCode::CONFLICT,
        None,
        identity,
    );
    for malformed in malformed_fencing_requests(&request, 5) {
        reject_fencing_request(&pool, malformed, StatusCode::BAD_REQUEST, None, identity);
    }
    application
        .write_downlink(Bytes::from_static(b"h"))
        .await
        .unwrap();
    fenced = expect_data(fenced, 7, b"h");
    let latest = expect_hello(
        open_fencing_downlink(&pool, fencing_request(request, Some(0), false, Some(3))),
        8,
    );
    assert_fencing_echo(&latest.headers, Some(3));
    assert_eq!(
        header_value(&latest.headers, ACK_APPLIED).as_deref(),
        Some("0")
    );
    let latest = expect_data(latest, 0, b"abcdefgh");
    assert_eq!(latest.connection.stable_id(), identity);
    application.close().await.unwrap();
    let (latest, close) = receive_frame(latest);
    assert_eq!(close.kind(), DownlinkFrameType::Close);
    assert_eq!(close.value(), 8);
    drop((base, offered, legacy, fenced, latest));
    close_fencing_pool(pool);
    let report =
        blocking(move || harness.server.shutdown()).expect("normal fencing server terminal");
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}
