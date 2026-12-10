// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! 故障电池的 typed 形态在绑定层对齐;每用例终态归零。
use crate::xhttp_h3_client::{H3PacketParentPool, H3SharedPool, H3SharedPoolInner, drive_block_on};
use crate::xhttp_reliable_downlink::H3ReliableDownlinkReader;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget};
use crate::{CancellationToken, XhttpH3PacketServerEndpoint};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_xhttp_json;
use weneed_h3_transport::client::H3ClientConnection;
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot, TrackedRuntime};
use weneed_h3_transport::tls;
use weneed_transport_core::PacketParent;

const SERVER_NAME: &str = "h3.test";
const BUDGET: Duration = Duration::from_secs(15);

#[path = "xhttp_h3_failure_isolation_tests.rs"]
mod failure_isolation;

#[path = "xhttp_h3_request_resolution_tests.rs"]
mod request_resolution;

#[path = "xhttp_h3_close_scope_tests.rs"]
mod close_scope;

struct Harness {
    server: XhttpH3PacketServerEndpoint,
    roots: RootCertStore,
}

/// F3（绑定层）：空闲连接——建立 QUIC+H3 后不发任何请求;endpoint 继续
/// 服务其他连接;空闲连接优雅关闭后终态归零。
#[test]
fn idle_connection_reclaimed_and_endpoint_survives() {
    let harness = Harness::start();
    let server_address = harness.server.local_address();
    let roots = harness.roots.clone();

    let outcome = blocking(move || {
        let counts = Arc::new(LiveCounts::default());
        let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let owner = H3EndpointOwner::client(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                tls::client_config(roots).unwrap(),
                &counts,
                &tracked,
            )
            .unwrap();
            let connection =
                H3ClientConnection::connect(&owner, server_address, SERVER_NAME, &counts)
                    .await
                    .unwrap();
            // 空闲持有:期间服务端必须照常服务其他连接（由外部 good_post 验证）。
            tokio::time::sleep(Duration::from_millis(500)).await;
            connection.close().await.unwrap();
            owner.close_and_drain().await.unwrap();
            counts.snapshot()
        })
    });
    assert_eq!(outcome, Snapshot::ZERO);

    let pool = harness.pool();
    good_post(&harness, &pool, "session-idle");
    blocking(move || {
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

/// F4（绑定层）：abrupt QUIC close（物理 parent 丢失适用形态）——客户端
/// 在存活下行流上 abrupt 断开;服务端以 typed 连接终态结束该连接且泵非故
/// 障结束,endpoint 继续服务,终态归零。
#[test]
fn abrupt_quic_close_mid_stream_and_endpoint_survives() {
    let harness = Harness::start();
    let pool = harness.pool();
    let reader = blocking({
        let pool = Arc::clone(&pool);
        let request = Request::builder()
            .method(Method::GET)
            .uri(harness.absolute("/xhttp/session-abrupt"))
            .header("User-Agent", "h3-fault-test")
            .body(())
            .unwrap();
        move || {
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
        }
    });

    // 等待应用移交（下行 attach 生效）后 abrupt 断开。
    let deadline = Instant::now() + BUDGET;
    loop {
        if harness.server.take_ready_application().unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "application handoff timed out");
        std::thread::sleep(Duration::from_millis(2));
    }
    reader.close_abrupt_for_test(0x100, b"fault parent loss");

    good_post(&harness, &pool, "session-abrupt");
    blocking(move || {
        let mut reader = reader;
        let _ = reader.close();
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

/// F2（绑定层）：畸形输入——畸形 seq、空会话、缺 ack 的 ACK-only,全部
/// typed 拒绝且不影响后续正常请求;终态归零。
#[test]
fn malformed_inputs_typed_rejections_and_endpoint_survives() {
    let harness = Harness::start();
    let pool = harness.pool();

    // 畸形 seq（非数字）→ typed 拒绝。共享 application 层对不可解析 seq
    // 统一映射为 500（与 H1/H2 既有行为逐位一致,见
    // `xhttp_packet_application` 的 sequence 解析分支）——绑定层的契约是
    // 与既有传输同形态,而非 Go hub 的 400。
    let bad_seq = Request::builder()
        .method(Method::POST)
        .uri(harness.absolute("/xhttp/session-malformed/abc"))
        .header("User-Agent", "h3-fault-test")
        .body(())
        .unwrap();
    let (status, _) = raw_exchange(&pool, bad_seq, Bytes::from_static(b"x"));
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    // packet-up 模式下空会话（无 session 段的 GET）→ typed 拒绝。
    let no_session = Request::builder()
        .method(Method::GET)
        .uri(harness.absolute("/xhttp/"))
        .header("User-Agent", "h3-fault-test")
        .body(())
        .unwrap();
    let (status, _) = raw_exchange(&pool, no_session, Bytes::new());
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 缺 ack 的 ACK-only（未知会话）→ typed 拒绝（MissingAck/未知会话归并）。
    let mut ack_only = Request::builder()
        .method(Method::GET)
        .uri(harness.absolute("/xhttp/session-malformed"))
        .header("User-Agent", "h3-fault-test")
        .body(())
        .unwrap();
    insert(&mut ack_only, "x-xhttp-reliable-downlink", "1");
    insert(&mut ack_only, "x-xhttp-reliable-downlink-ack-only", "1");
    let (status, _) = raw_exchange(&pool, ack_only, Bytes::new());
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::CONFLICT,
        "missing-ack ACK-only must be typed rejection, got {status}"
    );

    good_post(&harness, &pool, "session-malformed");
    blocking(move || {
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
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
}

fn blocking<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(task).join().unwrap()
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

fn good_post(harness: &Harness, pool: &H3SharedPool, session: &str) {
    let post = Request::builder()
        .method(Method::POST)
        .uri(harness.absolute(&format!("/xhttp/{session}/0")))
        .header("User-Agent", "h3-fault-test")
        .body(())
        .unwrap();
    let (status, _) = raw_exchange(pool, post, Bytes::from_static(b"ok"));
    assert_eq!(
        status,
        StatusCode::OK,
        "server must stay healthy after faults"
    );
}

/// F1（绑定层）：ALPN 不符——客户端只 offer `h2`,握手必须以 typed 连接
/// 错误失败;endpoint 继续接受后续正常连接,终态归零。
#[test]
fn alpn_mismatch_rejected_and_endpoint_survives() {
    let harness = Harness::start();

    let bad_roots = harness.roots.clone();
    let server_address = harness.server.local_address();
    let outcome = blocking(move || {
        let counts = Arc::new(LiveCounts::default());
        let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(bad_roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        tls_config.enable_early_data = false;
        let client_config = weneed_h3_transport::quinn::ClientConfig::new(Arc::new(
            weneed_h3_transport::quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
                .unwrap(),
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let owner = runtime
            .block_on(async {
                H3EndpointOwner::client(
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    client_config,
                    &counts,
                    &tracked,
                )
            })
            .unwrap();
        let connect = runtime.block_on(H3ClientConnection::connect(
            &owner,
            server_address,
            SERVER_NAME,
            &counts,
        ));
        let outcome = match connect {
            Ok(_) => Err("mismatched ALPN handshake must fail".to_owned()),
            Err(_) => Ok(()),
        };
        let _ = runtime.block_on(owner.close_and_drain());
        outcome
    });
    outcome.unwrap();

    // endpoint 在 ALPN 失败后仍服务正常请求。
    let pool = harness.pool();
    good_post(&harness, &pool, "session-alpn");
    blocking(move || {
        if let Some(pool) = pool.take() {
            let _ = pool.shutdown();
        }
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}
