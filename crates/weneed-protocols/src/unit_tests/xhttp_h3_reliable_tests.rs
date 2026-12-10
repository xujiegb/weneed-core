// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! 覆盖 resume（parent loss 后断点续传）、ACK-only、piggyback ACK、
//! generation-safe retirement、fencing/attempt 回显契约与 GOAWAY drain;
//! 全部经真实 H3 服务端与真实 H3 reliable 客户端,断言口径与 H1/H2 同形。
use crate::xhttp_h3_client::{H3PacketParentPool, H3SharedPool, H3SharedPoolInner, drive_block_on};
use crate::xhttp_reliable_downlink::H3ReliableDownlinkReader;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget};
use crate::{CancellationToken, XhttpH2ApplicationSession, XhttpH3PacketServerEndpoint};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_xhttp_json;
use weneed_h3_transport::task_runtime::Snapshot;
use weneed_h3_transport::tls;
use weneed_transport_core::PacketParent;

const SERVER_NAME: &str = "h3.test";
const STEP: Duration = Duration::from_millis(2);
const BUDGET: Duration = Duration::from_secs(15);

const RELIABLE: &str = "x-xhttp-reliable-downlink";
const ACK: &str = "x-xhttp-reliable-downlink-ack";
const FENCING: &str = "x-xhttp-reliable-downlink-fencing";
const ATTEMPT: &str = "x-xhttp-reliable-downlink-attempt";
const ACK_ECHO: &str = "x-xhttp-reliable-downlink-ack-echo";
const ACK_APPLIED: &str = "x-xhttp-reliable-downlink-ack-applied";

struct Harness {
    server: XhttpH3PacketServerEndpoint,
    roots: RootCertStore,
}

#[path = "xhttp_h3_lifecycle_tests.rs"]
mod lifecycle;

#[path = "xhttp_h3_fencing_tests.rs"]
mod fencing;

#[tokio::test(flavor = "current_thread")]
async fn goaway_drains_buffered_stream_before_close() {
    let harness = Harness::start();
    let mut reader = harness.open_reader("session-goaway");
    let application = harness.take_application().await;
    application
        .write_downlink(Bytes::from_static(b"drain-payload-0123456789"))
        .await
        .unwrap();

    // 服务端在存活下行流上进入终局：GOAWAY → 注册表关闭 → 泵 drain →
    // 连接优雅关闭。客户端必须完整收到已缓冲数据,随后服务端终态归零。
    let server = harness.server;
    let server_shutdown = std::thread::spawn(move || server.shutdown());
    let (returned, drained) = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let drained = read_exact_blocking(&mut reader, b"drain-payload-0123456789");
        (reader, drained)
    })
    .await
    .unwrap();
    assert_eq!(drained, b"drain-payload-0123456789");
    reader = returned;

    blocking(move || {
        let _ = reader.close();
    });
    let _ = application.close().await;
    let report = server_shutdown
        .join()
        .expect("server shutdown thread")
        .unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn piggyback_ack_echoes_applied_evidence_on_packet_up_response() {
    let harness = Harness::start();
    let pool = harness.pool();
    let (status, _) = blocking({
        let pool = Arc::clone(&pool);
        let mut request = harness.reliable_get("session-piggyback");
        move || {
            insert(&mut request, RELIABLE, "1");
            raw_open_stream(&pool, request)
        }
    });
    assert_eq!(status, StatusCode::OK);
    let application = harness.take_application().await;
    application
        .write_downlink(Bytes::from_static(b"abc"))
        .await
        .unwrap();

    let mut post = Request::builder()
        .method(Method::POST)
        .uri(harness.absolute("/xhttp/session-piggyback/1"))
        .header("User-Agent", "h3-reliable-test")
        .body(())
        .unwrap();
    insert(&mut post, ACK, "3");
    let (status, headers) = blocking({
        let pool = Arc::clone(&pool);
        move || raw_exchange(&pool, post, Bytes::from_static(b"next"))
    });
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header_value(&headers, ACK_ECHO).as_deref(), Some("1"));
    assert_eq!(header_value(&headers, ACK_APPLIED).as_deref(), Some("3"));

    application.close().await.unwrap();
    blocking(move || {
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fencing_attempt_echo_contract_over_h3() {
    let harness = Harness::start();
    let pool = harness.pool();

    // initial 回 Fencing 无 Attempt。
    let (status, headers) = blocking({
        let pool = Arc::clone(&pool);
        let mut request = harness.reliable_get("session-fencing");
        move || {
            insert(&mut request, RELIABLE, "1");
            insert(&mut request, FENCING, "1");
            raw_open_stream(&pool, request)
        }
    });
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header_value(&headers, FENCING).as_deref(), Some("1"));
    assert_eq!(header_value(&headers, ATTEMPT), None);

    // resume 按值回显（ack=0 全量重放;Fencing + Attempt 合法组合）。
    let (status, headers) = blocking({
        let pool = Arc::clone(&pool);
        let mut request = harness.reliable_get("session-fencing");
        move || {
            insert(&mut request, RELIABLE, "1");
            insert(&mut request, ACK, "0");
            insert(&mut request, FENCING, "1");
            insert(&mut request, ATTEMPT, "1");
            raw_open_stream(&pool, request)
        }
    });
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header_value(&headers, FENCING).as_deref(), Some("1"));
    assert_eq!(header_value(&headers, ATTEMPT).as_deref(), Some("1"));

    // 负例：attempt 出现在非 resume（无 ack）→ typed 拒绝。
    let (status, _) = blocking({
        let pool = Arc::clone(&pool);
        let mut request = harness.reliable_get("session-fencing-neg1");
        move || {
            insert(&mut request, RELIABLE, "1");
            insert(&mut request, FENCING, "1");
            insert(&mut request, ATTEMPT, "1");
            raw_exchange(&pool, request, Bytes::new())
        }
    });
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 负例：resume 携带裸 fencing offer（无 attempt）→ typed 拒绝。
    let (status, _) = blocking({
        let pool = Arc::clone(&pool);
        let mut request = harness.reliable_get("session-fencing-neg2");
        move || {
            insert(&mut request, RELIABLE, "1");
            insert(&mut request, ACK, "0");
            insert(&mut request, FENCING, "1");
            raw_exchange(&pool, request, Bytes::new())
        }
    });
    assert_eq!(status, StatusCode::BAD_REQUEST);

    blocking(move || {
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn resume_after_parent_loss_continues_from_delivered_offset() {
    let harness = Harness::start();
    let mut reader = harness.open_reader("session-resume");
    let application = harness.take_application().await;
    application
        .write_downlink(Bytes::from_static(b"part-1|"))
        .await
        .unwrap();
    let (returned, first) = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let first = read_exact_blocking(&mut reader, b"part-1|");
        (reader, first)
    })
    .await
    .unwrap();
    assert_eq!(first, b"part-1|");
    reader = returned;

    // 物理 parent 丢失：resume 必须从已交付 offset 继续,且服务端观测到
    // initial + resume 两条 attach（generation-safe retirement 的绑定形态:
    // 旧代被退役,重放/去重精确）。
    reader.close_abrupt_for_test(0x100, b"test parent loss");
    application
        .write_downlink(Bytes::from_static(b"part-2|"))
        .await
        .unwrap();
    let (returned, second) = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let second = read_exact_blocking(&mut reader, b"part-2|");
        (reader, second)
    })
    .await
    .unwrap();
    assert_eq!(second, b"part-2|");
    reader = returned;

    application.close().await.unwrap();
    blocking(move || {
        let _ = reader.close();
    });
    let observations = harness.server.observations();
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);

    let attaches: Vec<_> = observations
        .iter()
        .filter(|observation| {
            observation.reliable().is_some()
                && observation.ack_only().is_none()
                && observation.close().is_none()
                && !observation.sequence_present()
        })
        .collect();
    assert_eq!(attaches.len(), 2, "initial + resume attaches: {attaches:?}");
    assert_eq!(attaches[0].ack(), None, "initial attach carries no ack");
    assert_eq!(
        attaches[1].ack(),
        Some("7"),
        "resume continues from offset 7"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ack_only_control_requests_apply_over_h3() {
    let harness = Harness::start();
    let mut reader = harness.open_reader("session-ack");
    let application = harness.take_application().await;
    application
        .write_downlink(Bytes::from_static(b"ack-data"))
        .await
        .unwrap();
    let (returned, read) = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let read = read_exact_blocking(&mut reader, b"ack-data");
        (reader, read)
    })
    .await
    .unwrap();
    assert_eq!(read, b"ack-data");
    reader = returned;

    // ACK 控制器按既有调度自动发出 ACK-only 控制请求;观测其到达且 offset
    // 覆盖全部已交付应用字节（8）。
    let deadline = Instant::now() + BUDGET;
    let ack_observation = loop {
        let found = harness
            .server
            .observations()
            .into_iter()
            .find(|observation| observation.ack_only().is_some() && observation.ack() == Some("8"));
        if let Some(found) = found {
            break found;
        }
        assert!(Instant::now() < deadline, "ACK-only request never arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(ack_observation.reliable().is_some());

    application.close().await.unwrap();
    blocking(move || {
        let _ = reader.close();
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

/// 在阻塞线程上精确读出 `expected.len()` 字节（总体预算 [`BUDGET`]）。
fn read_exact_blocking(reader: &mut H3ReliableDownlinkReader, expected: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + BUDGET;
    let mut output = vec![0_u8; expected.len()];
    let mut filled = 0_usize;
    while filled < expected.len() {
        assert!(Instant::now() < deadline, "blocking read timed out");
        let count = reader.read(&mut output[filled..]).unwrap();
        assert!(count > 0, "reliable downlink ended early at {filled} bytes");
        filled += count;
    }
    output
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
    headers
        .get(name)
        .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
        .map(str::to_owned)
}

fn insert(request: &mut Request<()>, name: &str, value: &str) {
    request.headers_mut().insert(
        HeaderName::from_bytes(name.as_bytes()).unwrap(),
        HeaderValue::from_str(value).unwrap(),
    );
}

fn acquire_parts(pool: &H3SharedPool) -> crate::xhttp_h3_client::H3PacketParentLease {
    let mut slot = pool.lock_pool();
    slot.as_mut()
        .unwrap()
        .acquire_with_cancellations(PacketParent::Existing, None, None)
        .unwrap()
}

/// 裸 H3 请求（有限响应）:经池 lease 直接驱动,返回状态与响应头。
fn raw_exchange(pool: &H3SharedPool, request: Request<()>, body: Bytes) -> (StatusCode, HeaderMap) {
    let (island, drive, _, mut send_request) = acquire_parts(pool).into_stream_parts();
    let head = async move {
        let mut stream = send_request.send_request(request).await.unwrap();
        if !body.is_empty() {
            stream.send_data(body).await.unwrap();
        }
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        (response.status(), response.headers().clone())
    };
    drive_block_on(&island, &drive, head)
}

/// 裸 H3 打开长生命周期流（只取响应头;流由调用方后续处理）。
fn raw_open_stream(pool: &H3SharedPool, request: Request<()>) -> (StatusCode, HeaderMap) {
    let (island, drive, _, mut send_request) = acquire_parts(pool).into_stream_parts();
    let head = async move {
        let mut stream = send_request.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        (response.status(), response.headers().clone())
    };
    drive_block_on(&island, &drive, head)
}

impl Harness {
    fn start() -> Self {
        let plan = parse_xhttp_json(
            r#"{"mode":"packet-up","path":"/xhttp/","scMaxEachPostBytes":131072,"scMaxBufferedPosts":30}"#,
        )
        .unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .expect("rcgen certificate");
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server_config =
            tls::server_config(vec![certificate.clone()], private_key.into()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let server = XhttpH3PacketServerEndpoint::spawn(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &plan,
            server_config,
        )
        .unwrap();
        Self { server, roots }
    }

    fn pool(&self) -> H3SharedPool {
        H3SharedPoolInner::new(H3PacketParentPool::new(
            self.server.local_address(),
            SERVER_NAME,
            tls::client_config(self.roots.clone()).unwrap(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            CancellationToken::new(),
        ))
    }

    fn absolute(&self, path: &str) -> String {
        format!(
            "https://{SERVER_NAME}:{}{path}",
            self.server.local_address().port()
        )
    }

    fn reliable_get(&self, session: &str) -> Request<()> {
        Request::builder()
            .method(Method::GET)
            .uri(self.absolute(&format!("/xhttp/{session}")))
            .header("User-Agent", "h3-reliable-test")
            .body(())
            .unwrap()
    }

    async fn take_application(&self) -> XhttpH2ApplicationSession {
        let deadline = Instant::now() + BUDGET;
        loop {
            if let Some(application) = self.server.take_ready_application().unwrap() {
                return application;
            }
            assert!(Instant::now() < deadline, "application handoff timed out");
            tokio::time::sleep(STEP).await;
        }
    }

    fn open_reader(&self, session: &str) -> H3ReliableDownlinkReader {
        let pool = self.pool();
        let request = self.reliable_get(session);
        blocking(move || {
            H3ReliableDownlinkReader::open_with_pool(
                pool,
                request,
                XhttpRequestCancellation::single(CancellationToken::new()),
                XhttpRequestCancellation::single(CancellationToken::new()),
                Duration::from_secs(5),
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                &Arc::new(H2XmuxAckWorkerBudget::new(1)),
            )
            .unwrap()
        })
    }
}

/// 在独立线程上执行触岛的阻塞调用（tokio 运行时线程禁止 `block_on`）。
fn blocking<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(task).join().unwrap()
}
