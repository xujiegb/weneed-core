// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use bytes::Bytes;
use std::io::Read as _;
use std::time::Duration;
use weneed_transport_core::PacketParent;

const WAIT: Duration = Duration::from_secs(5);

fn policy() -> RealityClientDeadlinePolicy {
    RealityClientDeadlinePolicy::new(WAIT, WAIT, WAIT, Duration::from_millis(10)).unwrap()
}

fn material() -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
    let certificate = rcgen::generate_simple_self_signed(vec!["edge.example".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
            .into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.send_tls13_tickets = 0;
    (Arc::new(config), roots)
}

fn native_tls_plan(fingerprint: &str, alpn: &[&str]) -> weneed_config_adapter::TlsPlan {
    let core = weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10801},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "out-tls",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 443},
                "settings": {"uuid": "00000000-3412-4000-8000-000000000001"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "edge.example",
                        "fingerprint": fingerprint,
                        "alpn": alpn
                    }
                }
            }],
            "route": {"final": "out-tls"}
        })
        .to_string(),
    )
    .unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        core.outbounds()[0].stream().unwrap().security()
    else {
        panic!("expected TLS plan");
    };
    tls.clone()
}

fn connector(fingerprint: &str, roots: rustls::RootCertStore) -> Arc<OrdinaryTlsH2Connector> {
    let plan = native_tls_plan(fingerprint, &["h2"]);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let config = crate::browser_tls::xhttp_client(&plan, &provider, verifier).unwrap();
    Arc::new(OrdinaryTlsH2Connector::new(
        config,
        ServerName::try_from("edge.example").unwrap(),
        PlatformNetwork::default(),
        policy(),
    ))
}

fn request() -> http::Request<()> {
    http::Request::builder()
        .version(http::Version::HTTP_2)
        .uri("https://edge.example/browser-profile")
        .body(())
        .unwrap()
}

fn server(config: Arc<rustls::ServerConfig>) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                tokio::time::timeout(WAIT, async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut tls = crate::reality_async::RustlsAsyncStream::from_server(
                        socket,
                        rustls::ServerConnection::new(config).unwrap(),
                    );
                    tls.complete_server_handshake().await.unwrap();
                    assert_eq!(tls.negotiated_server_alpn(), Some(b"h2".as_slice()));
                    assert_eq!(tls.requested_server_name(), Some("edge.example"));
                    let mut h2 = h2::server::handshake(tls).await.unwrap();
                    let (request, mut respond) = h2.accept().await.unwrap().unwrap();
                    assert_eq!(request.uri().path(), "/browser-profile");
                    let mut body = respond
                        .send_response(
                            http::Response::builder().status(200).body(()).unwrap(),
                            false,
                        )
                        .unwrap();
                    body.send_data(Bytes::from_static(b"verified-h2"), true)
                        .unwrap();
                    drop(body);
                    drop(request);
                    while h2.accept().await.is_some() {}
                })
                .await
                .unwrap();
            });
    });
    (address, thread)
}

#[test]
fn three_browser_profiles_use_real_tls_h2_sync_parents_and_join_workers() {
    for fingerprint in ["chrome", "firefox", "safari"] {
        let (config, roots) = material();
        let (address, peer) = server(config);
        let cancellation = CancellationToken::new();
        let workers = crate::xhttp_h2_parent::H2ParentWorkerRegistry::new();
        let pool = crate::xhttp_h2_parent::RealityH2PacketParentPool::new_with_tls_context(
            connector(fingerprint, roots),
            address,
            None,
            cancellation.clone(),
            workers.clone(),
        );
        let response = pool
            .stage_streaming_request_with_deadline(
                PacketParent::Existing,
                request(),
                WAIT,
                Some(Instant::now() + WAIT),
            )
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut received = Vec::new();
        body.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"verified-h2");
        drop(body);
        cancellation.cancel();
        drop(pool);
        workers
            .join_all(Instant::now() + WAIT, Duration::from_millis(10))
            .unwrap();
        assert_eq!(workers.admitted_count(), 1);
        assert_eq!(workers.active_count(), 0);
        peer.join().unwrap();
    }
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "current_thread")]
async fn three_browser_profiles_use_real_tls_h2_native_parents_without_reality_auth_counts() {
    use crate::xhttp_h2_parent::asynchronous::{NativeH2ParentPool, NativeH2ParentRegistry};
    for fingerprint in ["chrome", "firefox", "safari"] {
        let (config, roots) = material();
        let (address, peer) = server(config);
        let cancellation = CancellationToken::new();
        let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
        let pool = NativeH2ParentPool::new_lazy_tls(
            connector(fingerprint, roots),
            address,
            None,
            cancellation.clone(),
            registry.clone(),
            None,
        );
        let pending = pool
            .stage_streaming_request(
                PacketParent::Existing,
                request(),
                WAIT,
                crate::xhttp_request_cancellation::XhttpRequestCancellation::single(
                    cancellation.clone(),
                ),
                Some(Instant::now() + WAIT),
            )
            .await
            .unwrap();
        let mut response = pending.wait().await.unwrap();
        assert_eq!(response.status, 200);
        let mut received = Vec::new();
        let mut buffer = [0; 32];
        loop {
            let count = response.body.read(&mut buffer).await.unwrap();
            if count == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..count]);
        }
        assert_eq!(received, b"verified-h2");
        drop(response);
        cancellation.cancel();
        drop(pool);
        let report = tokio::time::timeout(WAIT, registry.shutdown())
            .await
            .unwrap();
        assert!(report.is_quiescent(), "{report:?}");
        assert_eq!(report.parent_tasks_started, 1);
        assert_eq!(report.h2_connections, 1);
        assert_eq!(report.reality_authenticated_connections, 0);
        peer.join().unwrap();
    }
}

#[test]
fn ordinary_h2_rejects_missing_or_downgraded_alpn_and_cancelled_dial() {
    assert!(ensure_h2(None).is_err());
    assert!(ensure_h2(Some(b"http/1.1")).is_err());
    assert!(ensure_h2(Some(b"h2")).is_ok());
    let (_, roots) = material();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let network = PlatformNetwork::default();
    let mut connector = Arc::try_unwrap(connector("firefox", roots)).unwrap();
    connector.platform = network.clone();
    assert!(
        connector
            .connect("127.0.0.1:1".parse().unwrap(), None, None, &cancelled)
            .is_err()
    );
    assert_eq!(network.report().sockets_created(), 0);
}

#[test]
fn three_browser_profiles_use_the_real_xhttp_tls_h1_connector() {
    use crate::xhttp_h1_client::H1PacketConnector as _;
    use std::io::Write as _;
    for fingerprint in ["chrome", "firefox", "safari"] {
        let (config, roots) = material();
        let mut config = Arc::try_unwrap(config).unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket.set_write_timeout(Some(WAIT)).unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::new(config)).unwrap(),
                socket,
            );
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte).unwrap();
                request.extend_from_slice(&byte);
                assert!(request.len() < 1024);
            }
            assert!(request.starts_with(b"GET /browser-profile HTTP/1.1\r\n"));
            assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nverified-h1").unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
        });
        let plan = native_tls_plan(fingerprint, &["http/1.1"]);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let config = crate::browser_tls::xhttp_client(&plan, &provider, verifier).unwrap();
        assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
        let connector = crate::xhttp_h1_security::TlsH1PacketConnector::new(
            address,
            None,
            PlatformNetwork::default(),
            Duration::from_millis(10),
            config,
            ServerName::try_from("edge.example").unwrap(),
        );
        let connected = connector
            .connect(Instant::now() + WAIT, &CancellationToken::new(), None)
            .unwrap();
        connected.map_stream(|mut stream| {
            stream
                .write_all(b"GET /browser-profile HTTP/1.1\r\nHost: edge.example\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            assert!(received.ends_with(b"verified-h1"));
        });
        peer.join().unwrap();
    }
}

#[test]
fn ordinary_h2_keeps_certificate_verification_and_sends_no_http_on_failure() {
    let (config, _) = material();
    let (_, wrong_roots) = material();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let mut connection = rustls::ServerConnection::new(config).unwrap();
        assert!(connection.complete_io(&mut socket).is_err());
        let mut application = [0; 32];
        assert!(connection.reader().read(&mut application).is_err());
    });
    assert!(
        connector("firefox", wrong_roots)
            .connect(
                address,
                None,
                Some(Instant::now() + WAIT),
                &CancellationToken::new()
            )
            .is_err()
    );
    peer.join().unwrap();
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "current_thread")]
async fn native_tls_h2_handshake_observes_secondary_cancel_without_renewing_deadline() {
    use crate::xhttp_request_cancellation::XhttpRequestCancellation;
    let (_, roots) = material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let first = CancellationToken::new();
    let second = CancellationToken::new();
    let cancellation = XhttpRequestCancellation::from_tokens([first, second.clone()]);
    let connector = connector("safari", roots);
    let pending =
        connector.connect_native(address, None, Some(Instant::now() + WAIT), cancellation);
    tokio::pin!(pending);
    let socket = tokio::select! {
        accepted = listener.accept() => accepted.unwrap().0,
        _ = &mut pending => panic!("handshake ended before silent peer accepted"),
    };
    second.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .unwrap();
    assert!(result.is_err());
    drop(socket);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-09 test verifies live loopback TLS H1 and H2 parent pool eviction"
)]
fn g09_xhttp_h1_and_h2_pools_evict_stale_tls_parents_on_reload_and_expiry() {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    // 1. Real TLS H1 packet pool: reuse while fresh, immediate prune + reconnect on tls_auth_gen bump.
    let (h2_cfg, roots) = material();
    let mut h1_srv_cfg = (*h2_cfg).clone();
    h1_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_srv_cfg = Arc::new(h1_srv_cfg);
    let h1_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let h1_addr = h1_listener.local_addr().unwrap();
    let h1_handshakes = Arc::new(AtomicUsize::new(0));
    let h1_hs_srv = Arc::clone(&h1_handshakes);
    let h1_peer = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = h1_listener.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket.set_write_timeout(Some(WAIT)).unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::clone(&h1_srv_cfg)).unwrap();
            conn.complete_io(&mut socket).unwrap();
            h1_hs_srv.fetch_add(1, Ordering::AcqRel);
            let mut stream = rustls::Stream::new(&mut conn, &mut socket);
            // Handle 1 or 2 keep-alive requests per connection.
            for _ in 0..2 {
                let mut req_buf = [0_u8; 256];
                match stream.read(&mut req_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if stream.write_all(resp).is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let tls_auth_gen = Arc::new(AtomicU64::new(1));
    let ntp = Arc::new(weneed_platform_net::NtpClock::new(true));
    let tls_meta = crate::raw_tls_config::ClientTlsSessionTemplate {
        tls_auth_gen: Some(Arc::clone(&tls_auth_gen)),
        client_cert_gen: None,
        client_cert_resolver: None,
        static_client_leaf_der: None,
        ntp_clock: Some(Arc::clone(&ntp)),
    };

    let h1_plan = native_tls_plan("chrome", &["http/1.1"]);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let h1_cli_cfg = crate::browser_tls::xhttp_client(&h1_plan, &provider, verifier).unwrap();
    let h1_connector = crate::xhttp_h1_security::TlsH1PacketConnector::new(
        h1_addr,
        None,
        PlatformNetwork::default(),
        Duration::from_millis(10),
        h1_cli_cfg,
        ServerName::try_from("edge.example").unwrap(),
    )
    .with_tls_meta(Some(tls_meta.clone()));
    let h1_pool = crate::xhttp_h1_client::H1PacketParentPool::new(
        h1_connector,
        CancellationToken::new(),
        crate::xhttp_h1_client::H1PacketPoolPolicy::default(),
    );

    let h1_req = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://edge.example/g09")
        .body(())
        .unwrap();
    let do_h1_req = |pool: &crate::xhttp_h1_client::H1PacketParentPool<_>| {
        let resp = pool
            .stage_streaming_request(
                PacketParent::Existing,
                &h1_req,
                CancellationToken::new(),
                WAIT,
            )
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ok");
    };

    // Positive: 2nd H1 request reuses pooled TLS connection (connects == 1, reuses == 1).
    do_h1_req(&h1_pool);
    do_h1_req(&h1_pool);
    assert_eq!(h1_pool.snapshot().connects(), 1);
    assert_eq!(h1_pool.snapshot().reuses(), 1);

    // Negative: bump tls_auth_gen -> idle TLS H1 connection evicted and fresh TLS handshake occurs!
    tls_auth_gen.fetch_add(1, Ordering::AcqRel);
    do_h1_req(&h1_pool);
    assert_eq!(
        h1_pool.snapshot().connects(),
        2,
        "stale TLS H1 connection must be pruned and replaced with a fresh handshake"
    );
    assert_eq!(h1_handshakes.load(Ordering::Acquire), 2);
    let _ = h1_pool.shutdown();
    h1_peer.join().unwrap();

    // 2. Real TLS H2 sync parent pool: reuse while fresh, immediate eviction on tls_auth_gen bump.
    let h2_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    h2_listener.set_nonblocking(true).unwrap();
    let h2_handshakes = Arc::new(AtomicUsize::new(0));
    let h2_hs_srv = Arc::clone(&h2_handshakes);
    let h2_peer = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(h2_listener).unwrap();
                for _ in 0..2 {
                    let (socket, _) = tokio::time::timeout(WAIT, listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                    let cfg = Arc::clone(&h2_cfg);
                    let hs = Arc::clone(&h2_hs_srv);
                    tokio::spawn(async move {
                        let mut tls = crate::reality_async::RustlsAsyncStream::from_server(
                            socket,
                            rustls::ServerConnection::new(cfg).unwrap(),
                        );
                        if tls.complete_server_handshake().await.is_err() {
                            return;
                        }
                        hs.fetch_add(1, Ordering::AcqRel);
                        let Ok(mut h2) = h2::server::handshake(tls).await else {
                            return;
                        };
                        while let Some(Ok((_req, mut respond))) = h2.accept().await {
                            if let Ok(mut body) = respond.send_response(
                                http::Response::builder().status(200).body(()).unwrap(),
                                false,
                            ) {
                                let _ = body.send_data(Bytes::from_static(b"ok-h2"), true);
                            }
                        }
                    });
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
    });

    let h2_conn = Arc::new(
        (*connector("chrome", roots))
            .clone()
            .with_tls_meta(Some(tls_meta)),
    );
    let cancel = CancellationToken::new();
    let workers = crate::xhttp_h2_parent::H2ParentWorkerRegistry::new();
    let h2_pool = crate::xhttp_h2_parent::RealityH2PacketParentPool::new_with_tls_context(
        h2_conn,
        h2_addr,
        None,
        cancel.clone(),
        workers.clone(),
    );
    let do_h2_req = || {
        let resp = h2_pool
            .stage_streaming_request_with_deadline(
                PacketParent::Existing,
                request(),
                WAIT,
                Some(Instant::now() + WAIT),
            )
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ok-h2");
    };

    // Positive: 2 requests reuse the same TLS H2 parent (1 handshake).
    do_h2_req();
    do_h2_req();
    assert_eq!(h2_handshakes.load(Ordering::Acquire), 1);

    // Negative: bump tls_auth_gen -> ParentHandle::is_healthy() becomes false -> fresh H2 handshake!
    tls_auth_gen.fetch_add(1, Ordering::AcqRel);
    do_h2_req();
    assert_eq!(
        h2_handshakes.load(Ordering::Acquire),
        2,
        "stale TLS H2 parent must be evicted and replaced on tls_auth_gen bump"
    );

    cancel.cancel();
    drop(h2_pool);
    workers
        .join_all(Instant::now() + WAIT, Duration::from_millis(10))
        .unwrap();
    h2_peer.join().unwrap();
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5e_ordinary_tls_h2_connect_native_platform_uses_tfo_and_completes_h2_roundtrip() {
    use crate::xhttp_request_cancellation::XhttpRequestCancellation;

    let (config, roots) = material();
    let (address, peer) = server(config);
    let mut base = Arc::try_unwrap(connector("chrome", roots)).unwrap();
    base.platform = PlatformNetwork::default().with_outbound_dial(
        crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..Default::default()
        },
    );
    let cancel = CancellationToken::new();
    let stream = base
        .connect_native_platform(
            address,
            None,
            Some(Instant::now() + WAIT),
            XhttpRequestCancellation::single(cancel),
        )
        .await
        .unwrap();
    assert_eq!(stream.negotiated_alpn(), Some(b"h2".as_slice()));
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert!(stream.inner_ref().is_connected());
    #[cfg(windows)]
    assert!(
        stream.inner_ref().used_tfo_syn_data(),
        "expected ordinary TLS H2 ClientHello to be sent via Windows ConnectEx TFO SYN+data"
    );

    let (mut sender, conn) = h2::client::handshake(stream).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let (resp_fut, _send_stream) = sender.send_request(request(), true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp_fut).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, b"verified-h2");
    drop(sender);
    driver.abort();
    let _ = driver.await;
    peer.join().unwrap();
}

#[cfg(feature = "experimental-h2-async")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5e_xhttp_h2_native_parent_pool_routes_tls_through_tfo_when_enabled() {
    use crate::xhttp_h2_parent::asynchronous::{NativeH2ParentPool, NativeH2ParentRegistry};

    let (config, roots) = material();
    let (address, peer) = server(config);
    let mut base = Arc::try_unwrap(connector("chrome", roots)).unwrap();
    base.platform = PlatformNetwork::default().with_outbound_dial(
        crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..Default::default()
        },
    );
    #[cfg(windows)]
    assert!(base.platform().should_use_deferred_tfo(false, false));

    let cancellation = CancellationToken::new();
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let pool = NativeH2ParentPool::new_lazy_tls(
        Arc::new(base),
        address,
        None,
        cancellation.clone(),
        registry.clone(),
        None,
    );
    let pending = pool
        .stage_streaming_request(
            PacketParent::Existing,
            request(),
            WAIT,
            crate::xhttp_request_cancellation::XhttpRequestCancellation::single(
                cancellation.clone(),
            ),
            Some(Instant::now() + WAIT),
        )
        .await
        .unwrap();
    let mut response = pending.wait().await.unwrap();
    assert_eq!(response.status, 200);
    let mut received = Vec::new();
    let mut buffer = [0; 32];
    loop {
        let count = response.body.read(&mut buffer).await.unwrap();
        if count == 0 {
            break;
        }
        received.extend_from_slice(&buffer[..count]);
    }
    assert_eq!(received, b"verified-h2");
    drop(response);
    cancellation.cancel();
    drop(pool);
    let report = tokio::time::timeout(WAIT, registry.shutdown())
        .await
        .unwrap();
    assert!(report.is_quiescent(), "{report:?}");
    assert_eq!(report.parent_tasks_started, 1);
    assert_eq!(report.h2_connections, 1);
    peer.join().unwrap();
}
