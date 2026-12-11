// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use bytes::Bytes;
use http::StatusCode;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use weneed_h3_transport::{
    endpoint::{H3EndpointOwner, bounded},
    error::H3Error,
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};
use weneed_transport_core::{PacketAttemptOutcome, PacketParent, PacketProgress, PacketReady};

use super::*;
use crate::{
    CancellationToken, PacketHeader, PacketHttpAttemptOutcome, PacketRequestTemplate,
    PacketUpSelection, ResolvedPacketFetchHeaders,
};

const SERVER_NAME: &str = "h3.test";

#[derive(Default)]
struct ServerObservations {
    connections: usize,
    requests: Vec<ServerRequest>,
}

struct ServerRequest {
    method: String,
    uri: String,
    seq: Option<String>,
    body: Vec<u8>,
}

type ObservedRequest = (String, String, Option<String>, Vec<u8>);

struct ExpectedPeerClose {
    code: u64,
    reason: &'static [u8],
    response_finished: Arc<tokio::sync::Notify>,
}

struct TestServer {
    address: SocketAddr,
    roots: RootCertStore,
    stop: Arc<AtomicBool>,
    observations: Arc<Mutex<ServerObservations>>,
    terminal: Arc<Mutex<Option<Result<(), String>>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn authority(&self) -> String {
        format!("{SERVER_NAME}:{}", self.address.port())
    }

    fn start() -> Self {
        Self::start_with_expected_peer_close(None)
    }

    fn start_with_expected_peer_close(expected_peer_close: Option<ExpectedPeerClose>) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .expect("rcgen certificate");
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).expect("root store");
        let stop = Arc::new(AtomicBool::new(false));
        let observations = Arc::new(Mutex::new(ServerObservations::default()));
        let terminal = Arc::new(Mutex::new(None));
        let (address_tx, address_rx) = mpsc::channel();
        let (thread_stop, thread_observations, thread_terminal) = (
            Arc::clone(&stop),
            Arc::clone(&observations),
            Arc::clone(&terminal),
        );
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server island");
            let result = runtime
                .block_on(server_main(
                    address_tx,
                    certificate,
                    private_key,
                    thread_stop,
                    thread_observations,
                    expected_peer_close,
                ))
                .map_err(|error| format!("{error}"));
            *thread_terminal.lock().unwrap() = Some(result);
        });
        let address = address_rx.recv().expect("server address");
        Self {
            address,
            roots,
            stop,
            observations,
            terminal,
            thread: Some(thread),
        }
    }

    fn observed(&self) -> (usize, Vec<ObservedRequest>) {
        let observations = self.observations.lock().unwrap();
        let requests = observations
            .requests
            .iter()
            .map(|request| {
                (
                    request.method.clone(),
                    request.uri.clone(),
                    request.seq.clone(),
                    request.body.clone(),
                )
            })
            .collect();
        (observations.connections, requests)
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .expect("server thread")
            .join()
            .expect("server thread join");
        let terminal = self.terminal.lock().unwrap().take();
        assert_eq!(terminal, Some(Ok(())), "server terminal must be clean");
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

async fn server_main(
    address_tx: mpsc::Sender<SocketAddr>,
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
    stop: Arc<AtomicBool>,
    observations: Arc<Mutex<ServerObservations>>,
    expected_peer_close: Option<ExpectedPeerClose>,
) -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        tls::server_config(vec![certificate], private_key.into())?,
        &counts,
        &tracked,
    )?;
    address_tx
        .send(owner.local_addr()?)
        .map_err(|_| H3Error::Protocol("address channel closed".to_owned()))?;
    let mut observed_peer_close = None;
    'connections: loop {
        if stop.load(Ordering::Acquire) {
            break 'connections;
        }
        let mut connection = match H3ServerConnection::accept(&owner, &counts).await {
            Ok(connection) => connection,
            Err(H3Error::Timeout(_)) => continue 'connections,
            Err(error) => return Err(error),
        };
        observations.lock().unwrap().connections += 1;
        'requests: loop {
            if stop.load(Ordering::Acquire) {
                connection.shutdown().await?;
                continue 'connections;
            }
            let mut request = match connection.recv_request(&counts).await {
                Ok(request) => request,
                Err(H3Error::Timeout(_)) => continue 'requests,
                Err(_) => continue 'connections,
            };
            let head = request.request();
            let method = head.method().to_string();
            let uri = head.uri().to_string();
            let seq = head
                .uri()
                .query()
                .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("seq=")))
                .map(str::to_owned);
            let body = request.recv_full_body().await?;
            observations.lock().unwrap().requests.push(ServerRequest {
                method,
                uri,
                seq: seq.clone(),
                body,
            });
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .map_err(|error| H3Error::Protocol(format!("response build: {error}")))?;
            request.respond(response, Bytes::new()).await?;
            if let Some(expected) = &expected_peer_close {
                // The fault test injects only after the real response has
                // completed. Observe QUIC termination directly so neither
                // recv_request nor the stop flag races to consume it.
                expected.response_finished.notify_one();
                observed_peer_close = Some(
                    bounded("expected peer close", connection.quic_handle().closed()).await,
                );
                drop(connection);
                break 'connections;
            }
        }
    }
    let local_address = owner.close_and_drain().await?;
    weneed_h3_transport::endpoint::immediate_rebind(local_address)?;
    if counts.snapshot() != Snapshot::ZERO {
        return Err(H3Error::Protocol(format!(
            "server terminal residue: {:?}",
            counts.snapshot()
        )));
    }
    if let Some(expected) = expected_peer_close {
        let close = observed_peer_close
            .ok_or_else(|| H3Error::Protocol("expected peer close was not observed".to_owned()))??;
        assert!(
            matches!(
                &close,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code.into_inner() == expected.code
                        && close.reason.as_ref() == expected.reason
            ),
            "unexpected peer close: {close:?}"
        );
    }
    Ok(())
}

fn template(authority: &str) -> PacketRequestTemplate {
    let core = weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10802},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "h3-out",
                "protocol": "vless",
                "server": {"address": "h3.test", "port": 443},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "h3.test", "alpn": ["h3"]}
                },
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h3",
                        "mode": "packet-up",
                        "path": "/api",
                        "placement": {"seq": {"in": "query", "key": "seq"}},
                        "padding": {"bytes": 1}
                    }
                }
            }],
            "route": {"final": "h3-out"}
        })
        .to_string(),
    )
    .unwrap();
    PacketRequestTemplate::from_xhttp(
        core.outbounds()[0].stream().unwrap().xhttp().unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::H3, authority).unwrap(),
        ResolvedPacketFetchHeaders::new(vec![
            PacketHeader::new("User-Agent", b"h3-pool-test".to_vec()).unwrap(),
        ])
        .unwrap(),
    )
    .unwrap()
}

fn pool_for(server: &TestServer) -> H3PacketParentPool {
    H3PacketParentPool::new(
        server.address,
        SERVER_NAME,
        weneed_h3_transport::tls::client_config(server.roots.clone()).unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        CancellationToken::new(),
    )
}

#[test]
fn pool_shutdown_preserves_driver_failure_after_owned_resources_are_drained() {
    let response_finished = Arc::new(tokio::sync::Notify::new());
    let response_completion = Arc::clone(&response_finished);
    let server = TestServer::start_with_expected_peer_close(Some(ExpectedPeerClose {
        code: 0x102,
        reason: b"controlled driver failure",
        response_finished,
    }));
    let mut pool = pool_for(&server);
    let counts = Arc::clone(pool.counts());
    let outcome = execute_packet(
        &mut pool,
        &template(&server.authority()),
        0,
        b"before-close-failure",
    );
    assert!(matches!(
        outcome,
        PacketHttpAttemptOutcome::Response { status: 200, .. }
    ));
    pool.block_on_island(async {
        bounded("server response completion", response_completion.notified()).await
    })
    .expect("island runtime must be alive")
    .expect("server response must finish before failure injection");
    pool.close_abrupt_current(0x102, b"controlled driver failure");
    let mut sender = pool.current.as_ref().unwrap().send_request_handle();
    // Publish the QUIC failure into H3 shared state before dropping the
    // last sender; its normal Drop would otherwise publish H3_NO_ERROR.
    let published = pool.block_on_island(async move {
        let request = http::Request::builder()
            .method("POST")
            .uri("https://h3.test/closed")
            .body(())
            .unwrap();
        sender.send_request(request).await.is_err()
    });
    let result = pool.shutdown();
    let snapshot = counts.snapshot();
    server.stop();
    assert_eq!(published, Some(true));
    assert!(
        matches!(result, Err(H3PacketPoolShutdownError::Transport(_))),
        "{result:?}"
    );
    assert_eq!(snapshot, Snapshot::ZERO);
}

/// per-operation 组合：pool 长命,driver 每 packet 构造（生产形态）。
fn execute_packet(
    pool: &mut H3PacketParentPool,
    template: &PacketRequestTemplate,
    sequence: u64,
    payload: &[u8],
) -> PacketHttpAttemptOutcome {
    let (_, attempt) = PacketReady::new(sequence, payload.to_vec())
        .unwrap()
        .begin();
    let mut driver = H3PacketAttemptDriver::new(
        template.clone(),
        "session",
        crate::xhttp_packet_request::SystemPacketRequestRandom::new(),
        &mut *pool,
    );
    driver.execute(&attempt)
}

fn execute_attempt(
    pool: &mut H3PacketParentPool,
    template: &PacketRequestTemplate,
    attempt: &weneed_transport_core::PacketAttempt,
) -> PacketHttpAttemptOutcome {
    let mut driver = H3PacketAttemptDriver::new(
        template.clone(),
        "session",
        crate::xhttp_packet_request::SystemPacketRequestRandom::new(),
        &mut *pool,
    );
    driver.execute(attempt)
}

fn fresh_retry(
    sequence: u64,
    payload: &[u8],
) -> weneed_transport_core::PacketAttempt {
    let (in_flight, _) = PacketReady::new(sequence, payload.to_vec())
        .unwrap()
        .begin();
    let progress = in_flight.complete(PacketAttemptOutcome::PreflightUnavailable);
    let PacketProgress::Retry { packet, .. } = progress else {
        panic!("preflight unavailable first attempt must schedule a retry");
    };
    let (_, attempt) = packet.begin();
    assert_eq!(attempt.parent(), PacketParent::Fresh);
    attempt
}

#[test]
fn fresh_attempt_acquires_new_physical_parent() {
    let server = TestServer::start();
    let template = template(&server.authority());
    let mut pool = pool_for(&server);

    let first = execute_packet(&mut pool, &template, 7, b"one");
    assert_eq!(first, PacketHttpAttemptOutcome::Response { status: 200 });
    let first_parent = pool.current_stable_id().unwrap();

    let retry = fresh_retry(8, b"two");
    let second = execute_attempt(&mut pool, &template, &retry);
    assert_eq!(second, PacketHttpAttemptOutcome::Response { status: 200 });
    let second_parent = pool.current_stable_id().unwrap();
    assert_ne!(
        first_parent, second_parent,
        "Fresh attempt must bind a new QUIC connection"
    );

    let report = pool.shutdown().expect("pool shutdown");
    assert_eq!(report.snapshot(), Snapshot::ZERO);

    let (connections, requests) = server.observed();
    assert_eq!(requests.len(), 2, "each attempt maps to one H3 request");
    server.stop();
    assert_eq!(
        connections, 2,
        "server must observe two QUIC connections for Fresh retry"
    );
}

#[test]
fn existing_attempt_reuses_physical_parent() {
    let server = TestServer::start();
    let template = template(&server.authority());
    let mut pool = pool_for(&server);

    let first = execute_packet(&mut pool, &template, 1, b"alpha");
    let first_parent = pool.current_stable_id().unwrap();
    let second = execute_packet(&mut pool, &template, 2, b"beta");
    let second_parent = pool.current_stable_id().unwrap();
    assert_eq!(
        first_parent, second_parent,
        "Existing attempts must reuse the healthy parent"
    );
    assert_eq!(first, PacketHttpAttemptOutcome::Response { status: 200 });
    assert_eq!(second, PacketHttpAttemptOutcome::Response { status: 200 });

    let report = pool.shutdown().expect("pool shutdown");
    assert_eq!(report.snapshot(), Snapshot::ZERO);

    let (connections, requests) = server.observed();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].0, "POST");
    assert!(
        requests[0].1.starts_with("https://"),
        "H3 request URI keeps https scheme: {}",
        requests[0].1
    );
    assert!(
        requests[0].1.contains("/api"),
        "request path: {}",
        requests[0].1
    );
    assert_eq!(requests[0].2.as_deref(), Some("1"));
    assert_eq!(requests[0].3, b"alpha");
    assert_eq!(requests[1].2.as_deref(), Some("2"));
    assert_eq!(requests[1].3, b"beta");
    server.stop();
    assert_eq!(connections, 1, "server must observe exactly one connection");
}

#[test]
fn island_lifecycle_zero_without_traffic() {
    // 无流量终局：岛构造/析构不残留任何连接、任务或 socket。
    let unreachable = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let mut roots = RootCertStore::empty();
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .expect("rcgen certificate");
    roots
        .add(CertificateDer::from(certified.cert))
        .expect("root store");
    let pool = H3PacketParentPool::new(
        unreachable,
        SERVER_NAME,
        weneed_h3_transport::tls::client_config(roots).unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        CancellationToken::new(),
    );
    let report = pool.shutdown().expect("pool shutdown");
    assert_eq!(report.snapshot(), Snapshot::ZERO);
}

#[test]
fn h3_authority_brackets_bare_ipv6_literals() {
    let core = weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-xhttp",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10803},
                "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                "transport": {"type": "xhttp", "settings": {"path": "/xhttp/"}}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let plan = core.inbounds()[0].stream().unwrap().xhttp().unwrap();
    let v6_dest =
        weneed_config_adapter::AddressPlan::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    assert_eq!(h3_authority(plan, "", &v6_dest), "[::1]");
    assert_eq!(h3_authority(plan, "::1", &v6_dest), "[::1]");
    assert_eq!(h3_authority(plan, "cdn.example", &v6_dest), "cdn.example");
}
