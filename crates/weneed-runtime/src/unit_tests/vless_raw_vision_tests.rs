// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/SOCKS with the Vision body (flow=xtls-rprx-vision) through the
//! raw client: original VLESS inbound codec + `VisionStream::server` peer over
//! plaintext, and the production `relay_vision_tcp` over Reality. Fixture
//! forwarding threads are peer/target resources, never client owners.
//!
//! Plaintext peer note: two `VisionStream::server` instances (read/write roles
//! on a cloned socket) replace the unavailable server-side half split; framing
//! is wire-exact per direction, only the cross-direction TLS classification
//! summary is not shared. The early fixtures' payloads never trigger Direct; the Direct section at the end of this file uses TLS-shaped payloads that do.
#[path = "vless_raw_abnormal_tests.rs"]
mod abnormal_disconnect;
use crate::*;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::client::WebPkiServerVerifier;
use rustls::RootCertStore;
use weneed_config_adapter::{RealityPlan, parse_core_config_json, parse_reality_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const UUID: &str = "00000000-0000-0000-0000-000000000001";
const FLOW: &str = "xtls-rprx-vision";
const BOUND: Duration = Duration::from_secs(15);

struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("raw domain forwarding must not call local resolver");
    }
}
fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}
fn config_value(socks: SocketAddr, server: SocketAddr) -> serde_json::Value {
    serde_json::json!({"inbounds":[{"tag":"local","listen":socks.ip().to_string(),"port":socks.port(),"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"raw","protocol":"vless","settings":{"address":server.ip().to_string(),"port":server.port(),"id":UUID,"encryption":"none","flow":FLOW},"streamSettings":{"network":"raw","security":"none"}}]})
}
fn start(server: SocketAddr) -> CoreInstance {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan = parse_core_config_json(&config_value(addr, server).to_string()).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}
fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + BOUND;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                bounded(&s);
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fixture accept deadline");
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("fixture accept: {e}"),
        }
    }
}
fn vision_inbound() -> VlessInboundRuntime {
    let plan = parse_core_config_json(&format!(r#"{{"inbounds":[{{"tag":"peer","listen":"127.0.0.1","port":1,"protocol":"vless","settings":{{"clients":[{{"id":"{UUID}","flow":"{FLOW}"}}],"decryption":"none"}}}}]}}"#)).unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

/// Bidirectional plaintext Vision peer: production VLESS inbound codec, then
/// Vision-framed relay with independent half-close per direction (C1/C2).
fn vision_peer(listener: TcpListener, target: SocketAddr) -> thread::JoinHandle<(u64, u64)> {
    thread::spawn(move || {
        let accepted = vision_inbound().accept(accept(&listener)).unwrap();
        assert_eq!(
            accepted.request().destination().unwrap().port,
            target.port()
        );
        let VlessBodyMode::Vision { user_id } = accepted.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(client) = accepted.send_response().unwrap().into_inner() else {
            panic!("expected plaintext transport");
        };
        let mut target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        let write_socket = client.try_clone().unwrap();
        let mut vision_reader = VisionStream::server(client, user_id);
        let mut vision_writer = VisionStream::server(write_socket, user_id);
        let mut target_read = target_stream.try_clone().unwrap();
        thread::scope(|scope| {
            let down = scope.spawn(move || {
                let n = std::io::copy(&mut target_read, &mut vision_writer).unwrap();
                vision_writer.flush().unwrap();
                vision_writer.inner_mut().shutdown(Shutdown::Write).unwrap();
                n
            });
            let up = std::io::copy(&mut vision_reader, &mut target_stream).unwrap();
            target_stream.shutdown(Shutdown::Write).unwrap();
            (up, down.join().unwrap())
        })
    })
}

fn socks(core: &CoreInstance, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}
fn close(core: CoreInstance, expected: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let s = control.native_raw_socks_snapshot().unwrap();
        if s.tasks_joined == expected {
            break;
        }
        assert!(Instant::now() < deadline, "frontend did not join: {s:?}");
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert!(!raw.shutdown_bound_exceeded);
    assert_eq!(raw.snapshot.reports_completed, expected);
    assert_eq!(raw.snapshot.worker_threads, 0);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    records
}

#[test]
fn raw_core_vision_echo_exact_and_ordered_eof() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut up = vec![0u8; 15];
        s.read_exact(&mut up).unwrap();
        assert_eq!(up, b"vision-up-exact");
        s.write_all(b"vision-down-exact-7").unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = vision_peer(listener, address);
    let mut socket = socks(&core, address, b"vision-up-exact");
    let mut down = vec![0u8; 19];
    socket.read_exact(&mut down).unwrap();
    assert_eq!(down, b"vision-down-exact-7");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (15, 19));
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(report.io.response_validated_at.is_some());
    assert!(report.io.request_submitted_at.is_some());
    assert_eq!(report.io.payload_write_accepted_bytes, 15);
    assert_eq!(report.io.payload_read_bytes, 19);
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

#[test]
fn raw_core_vision_upload_eof_delayed_reply_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"tail");
        thread::sleep(Duration::from_millis(1200));
        s.write_all(b"delayed-reply").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = vision_peer(listener, address);
    let mut socket = socks(&core, address, b"tail");
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (4, 13));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

#[test]
fn raw_core_vision_download_eof_delayed_upload_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(b"down").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, b"late-upload");
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = vision_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(b"late-upload").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (11, 4));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}

#[test]
fn raw_core_vision_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let accepted = vision_inbound().accept(accept(&listener)).unwrap();
        let VlessBodyMode::Vision { user_id } = accepted.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(client) = accepted.send_response().unwrap().into_inner() else {
            panic!("expected plaintext transport");
        };
        let mut vision = VisionStream::server(client, user_id);
        let mut data = Vec::new();
        vision.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"tail");
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        // Explicit whole-session cancellation may reset the connection; a
        // finished Vision reader may also report a clean EOF. Neither is a
        // half-close result on the client.
        match vision.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "RAW_VISION_CANCEL_AFTER_EOF_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("cancel-after-eof vision peer unexpected terminal: {other:?}"),
        }
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, b"tail");
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    peer.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

#[test]
fn raw_core_vision_backpressure_slow_target_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        s.write_all(b"done").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum)
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = vision_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut payload = Vec::with_capacity(2 * 1024 * 1024);
    let mut x: u32 = 0x1234_5678;
    while payload.len() < 2 * 1024 * 1024 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = payload.iter().map(|b| u64::from(*b)).sum();
    for chunk in payload.chunks(32 * 1024) {
        socket.write_all(chunk).unwrap();
    }
    socket.shutdown(Shutdown::Write).unwrap();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"done");
    drop(socket);
    let (total, sum) = target_owner.join().unwrap();
    assert_eq!(total, 2 * 1024 * 1024);
    assert_eq!(sum, expected_sum);
    assert_eq!(peer.join().unwrap(), (2 * 1024 * 1024, 4));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        records[0].report.io.payload_write_accepted_bytes,
        2 * 1024 * 1024
    );
}

/// Full-duplex 1 MiB both directions through the plaintext Vision peer,
/// isolating the client codec/bridge from the Reality relay fixture.
#[test]
fn raw_core_vision_plaintext_large_full_duplex_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    // Target: echo-like duplex — read uplink to EOF while writing downlink.
    let target_owner = thread::spawn(move || {
        let s = accept(&target);
        let mut write_s = s.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let mut x: u32 = 0x1357_9bdf;
            let mut sent = 0usize;
            while sent < 1024 * 1024 {
                let mut buf = Vec::with_capacity(16384);
                while buf.len() < 16384 {
                    x = x.wrapping_mul(48271).wrapping_add(1);
                    buf.extend_from_slice(&x.to_le_bytes());
                }
                write_s.write_all(&buf).unwrap();
                sent += buf.len();
            }
            sent
        });
        let mut s = s;
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                }
            }
        }
        let sent = writer.join().unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum, sent)
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = vision_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut x: u32 = 0x1357_9bdf;
    let mut up = Vec::with_capacity(1024 * 1024);
    while up.len() < 1024 * 1024 {
        x = x.wrapping_mul(48271).wrapping_add(1);
        up.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = up.iter().map(|b| u64::from(*b)).sum();
    let mut up_socket = socket.try_clone().unwrap();
    let writer = thread::spawn(move || {
        up_socket.write_all(&up).unwrap();
        up_socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut down_total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = socket.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        down_total += n as u64;
    }
    assert_eq!(down_total, 1024 * 1024);
    writer.join().unwrap();
    drop(socket);
    let (total, sum, sent) = target_owner.join().unwrap();
    assert_eq!(total, 1024 * 1024);
    assert_eq!(sum, expected_sum);
    assert_eq!(sent, 1024 * 1024);
    assert_eq!(peer.join().unwrap(), (1024 * 1024, 1024 * 1024));
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert_eq!(report.io.payload_read_bytes, 1024 * 1024);
    assert_eq!(report.io.payload_write_accepted_bytes, 1024 * 1024);
}

// --- Reality + Vision through the production relay_vision_tcp ---

const REALITY_SERVER_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
fn base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}
fn reality_observation_config() -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}
fn reality_observation_peer(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut server = rustls::ServerConnection::new(reality_observation_config()).unwrap();
        while !server.wants_write() {
            assert!(server.read_tls(&mut socket).unwrap() != 0, "observation target saw EOF before server flight");
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert!(server.write_tls(&mut socket).unwrap() != 0, "observation target write zero");
        }
        socket.flush().unwrap();
        let mut sink = Vec::new();
        let _ignored = std::io::copy(&mut socket, &mut sink);
    })
}
fn reality_server_plan(target: SocketAddr) -> weneed_config_adapter::RealityServerPlan {
    let RealityPlan::Server(plan) = parse_reality_json(&format!(
        r#"{{"target":"{target}","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_SERVER_PRIVATE_KEY}","minClientVer":"26.6.27","maxClientVer":"26.6.27","maxTimeDiff":5000,"shortIds":["1020304050607080"]}}"#
    ))
    .unwrap() else {
        panic!("expected server plan");
    };
    plan
}
fn reality_vision_config_value(
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
) -> serde_json::Value {
    serde_json::json!({"inbounds":[{"tag":"local","listen":socks.ip().to_string(),"port":socks.port(),"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"raw","protocol":"vless","settings":{"address":server.ip().to_string(),"port":server.port(),"id":UUID,"encryption":"none","flow":FLOW},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":public_key,"shortId":"1020304050607080"}}}]})
}
fn raw_reality_client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    let endpoint = VlessXhttpClientEndpointPolicy::new(
        reality,
        Duration::from_millis(500),
        Duration::from_millis(10),
        Duration::from_secs(1),
    )
    .unwrap();
    CoreVlessClientConfig::new(endpoint, [26, 6, 27], provider, verifier)
}
fn start_reality(server: SocketAddr, public_key: &str) -> CoreInstance {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan =
        parse_core_config_json(&reality_vision_config_value(addr, server, public_key).to_string())
            .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_vless_client(raw_reality_client_config())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}

/// Reality Vision peer: production authenticate, VLESS inbound codec, then the
/// production `relay_vision_tcp` with its `CloseNotifyState` half-close handling.
fn vision_reality_peer(server: RealityServer, target: SocketAddr) -> thread::JoinHandle<()> {
    vision_reality_peer_with_cancel(server, target, false)
}

fn vision_reality_peer_with_cancel(
    mut server: RealityServer,
    target: SocketAddr,
    allow_cancel_reset: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = vision_inbound().accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessBodyMode::Vision { user_id } = established.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(session) = established.into_inner() else {
            panic!("expected plaintext VLESS transport over Reality");
        };
        let target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        match relay_vision_tcp(session.into_relay_handoff().unwrap(), target_stream, user_id) {
            Ok(_) => {}
            Err(VisionRelayError::Io { source, .. })
                if allow_cancel_reset && expected_cancel_io(&source) => {}
            Err(error) => panic!("Reality Vision relay failed: {error}"),
        }
    })
}

fn reality_vision_core(delayed_upload: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        if delayed_upload {
            s.write_all(b"down").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).unwrap();
            assert_eq!(up, b"late-upload");
        } else {
            let mut bytes = Vec::new();
            s.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"tail");
            thread::sleep(Duration::from_millis(1200));
            s.write_all(b"delayed-reply").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        }
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = vision_reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(
        &core,
        address,
        if delayed_upload { &[] } else { b"tail" },
    );
    let started = Instant::now();
    if delayed_upload {
        let mut down = Vec::new();
        socket.read_to_end(&mut down).unwrap();
        assert_eq!(down, b"down");
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(b"late-upload").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    } else {
        socket.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"delayed-reply");
    }
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn raw_core_vision_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    reality_vision_core(false);
}
#[test]
fn raw_core_vision_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    reality_vision_core(true);
}

/// Large framed body over Reality+Vision through the production
/// `relay_vision_tcp`: 1 MiB each direction with independent half-close,
/// proving the client codec/Reality stack at scale. (The r18-r19 fixed-Go
/// "truncation" was this goal's own fill-buffer bug, fixed and evidenced in
/// r22-r31; the Go download->late-upload loss remains a recorded limitation.)
#[test]
fn raw_core_vision_reality_large_exact_both_directions() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        // Stream the 1 MiB downlink, then read the 1 MiB uplink to EOF.
        let mut x: u32 = 0x1357_9bdf;
        let mut sent = 0usize;
        while sent < 1024 * 1024 {
            let mut buf = Vec::with_capacity(16384);
            while buf.len() < 16384 {
                x = x.wrapping_mul(48271).wrapping_add(1);
                buf.extend_from_slice(&x.to_le_bytes());
            }
            s.write_all(&buf).unwrap();
            sent += buf.len();
        }
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                }
            }
        }
        assert_eq!(total, 1024 * 1024);
        (total, sum)
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = vision_reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, &[]);
    // Upload while downloading: write the full uplink first (relay pipelines),
    // then read the full downlink, then half-close and expect EOF.
    let mut x: u32 = 0x1357_9bdf;
    let mut up = Vec::with_capacity(1024 * 1024);
    while up.len() < 1024 * 1024 {
        x = x.wrapping_mul(48271).wrapping_add(1);
        up.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = up.iter().map(|b| u64::from(*b)).sum();
    let mut up_socket = socket.try_clone().unwrap();
    let writer = thread::spawn(move || {
        up_socket.write_all(&up).unwrap();
        up_socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut down_total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = socket.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        down_total += n as u64;
    }
    assert_eq!(down_total, 1024 * 1024);
    writer.join().unwrap();
    drop(socket);
    let (total, sum) = target_owner.join().unwrap();
    assert_eq!(total, 1024 * 1024);
    assert_eq!(sum, expected_sum);
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert_eq!(report.io.payload_read_bytes, 1024 * 1024);
    assert_eq!(report.io.payload_write_accepted_bytes, 1024 * 1024);
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

// ===== Direct 转移关闭控制=====
//
// 写方向只发 TCP FIN，不再发送外层 TLS close_notify。此处是 TLS 形 codec/relay 控制，
// 真 TLS1.3 与固定 Go 的跨实现证据由独立 vless_direct_go_interop 夹具给出。
//   记录 = [content_type:1][legacy_version:2][length:2 BE][payload]；
//   握手 payload = [handshake_type:1][length:3 BE][body]。
// 写侧在"完整 application_data 记录边界 + direct_copy_eligible + BufferedCopy"时把该批
// 命令置为 VisionCommand::Direct（writer.rs:465-469），下一批起 transparent 直通
// （writer.rs:452-453, :572-573）；读侧经 SwitchToRawAfterDelivery 屏障转 raw
// （reader.rs:289-301）。默认 padded_batches=32/padded_bytes=64KiB（writer.rs:37-46），
// 本组用例每方向 2-3 批，握手边界批命令必为 Continue，不会提前 End。
include!("vless_raw_vision_record_test_fixtures.rs");

/// 解析 Vision 帧序列（调用方已剥掉可选 16B `user_id` 前缀），Direct 帧即停并返回剩余
/// transparent 后缀；结构不符返回 `None`（供 `user_id` 候选命中甄别）。
type VisionFrameParse = (Vec<(u8, Vec<u8>)>, Vec<u8>);
fn parse_vision_frames(wire: &[u8]) -> Option<VisionFrameParse> {
    let mut frames = Vec::new();
    let mut cursor = 0usize;
    loop {
        if cursor + 5 > wire.len() {
            return None;
        }
        let command = wire[cursor];
        if command > 2 {
            return None;
        }
        let content_len = usize::from(u16::from_be_bytes([wire[cursor + 1], wire[cursor + 2]]));
        let padding_len = usize::from(u16::from_be_bytes([wire[cursor + 3], wire[cursor + 4]]));
        let content_end = cursor.checked_add(5 + content_len)?;
        let frame_end = content_end.checked_add(padding_len)?;
        if frame_end > wire.len() {
            return None;
        }
        frames.push((command, wire[cursor + 5..content_end].to_vec()));
        cursor = frame_end;
        if command == 2 {
            return Some((frames, wire[cursor..].to_vec()));
        }
        if cursor == wire.len() {
            return Some((frames, Vec::new()));
        }
    }
}

/// 双向 TCP tee：逐方向捕获 wire 字节并显式传播半关闭（read 0 → 对端 shutdown(Write)），
/// 支撑 "`close_notify`/`shutdown` 之后零字节" 的字节级断言。
#[derive(Clone, Default)]
pub(crate) struct TeeCapture {
    pub(crate) c2s: Arc<std::sync::Mutex<Vec<u8>>>,
    pub(crate) s2c: Arc<std::sync::Mutex<Vec<u8>>>,
}
fn expected_cancel_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn tee_pump(
    mut from: TcpStream,
    mut to: TcpStream,
    capture: &std::sync::Mutex<Vec<u8>>,
    allow_cancel_reset: bool,
) -> io::Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let read = match from.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if allow_cancel_reset && expected_cancel_io(&error) => {
                let _ = from.shutdown(Shutdown::Both);
                let _ = to.shutdown(Shutdown::Both);
                return Ok(());
            }
            Err(error) => panic!("tee read failed: {error}"),
        };
        if read == 0 {
            return to.shutdown(Shutdown::Write);
        }
        capture.lock().unwrap().extend_from_slice(&chunk[..read]);
        if let Err(error) = to.write_all(&chunk[..read]) {
            assert!(allow_cancel_reset && expected_cancel_io(&error), "tee write failed: {error}");
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
            return Ok(());
        }
    }
}
pub(crate) fn tee_listener(upstream: SocketAddr) -> (SocketAddr, TeeCapture, thread::JoinHandle<()>) {
    tee_listener_mode(upstream, false)
}

fn tee_listener_mode(
    upstream: SocketAddr,
    allow_cancel_reset: bool,
) -> (SocketAddr, TeeCapture, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let capture = TeeCapture::default();
    let (c2s, s2c) = (Arc::clone(&capture.c2s), Arc::clone(&capture.s2c));
    let handle = thread::spawn(move || {
        let client = accept(&listener);
        let server = TcpStream::connect_timeout(&upstream, BOUND).unwrap();
        bounded(&server);
        let client_w = client.try_clone().unwrap();
        let server_w = server.try_clone().unwrap();
        thread::scope(|scope| {
            let up = scope.spawn(move || tee_pump(client, server_w, &c2s, allow_cancel_reset));
            let down = scope.spawn(move || tee_pump(server, client_w, &s2c, allow_cancel_reset));
            let ends = [up.join().unwrap(), down.join().unwrap()];
            // In strict mode both pumps only return after read(0): all writes
            // still must succeed. Once BOTH EOFs are observed, Winsock may
            // report NotConnected for the final shutdown on an already closed
            // socket. Do not apply that exception to reads or data writes.
            for end in ends {
                if let Err(error) = end {
                    assert!(
                        error.kind() == io::ErrorKind::NotConnected
                            || (allow_cancel_reset && expected_cancel_io(&error)),
                        "tee half-close failed: {error}"
                    );
                }
            }
        });
    });
    (address, capture, handle)
}

/// Direct 场景明文 Vision peer：生产 VLESS inbound codec + `VisionStream::server`。
/// 下行按 target 到达节奏逐 chunk 写一个 Vision 批（一次 write = 一个 `start_batch`，
/// vision_stream.rs:539-559），relay 结束后断言服务端分类 `direct_copy_eligible`。
fn vision_direct_peer(listener: TcpListener, target: SocketAddr) -> thread::JoinHandle<(u64, u64)> {
    thread::spawn(move || {
        let accepted = vision_inbound().accept(accept(&listener)).unwrap();
        let VlessBodyMode::Vision { user_id } = accepted.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(client) = accepted.send_response().unwrap().into_inner() else {
            panic!("expected plaintext transport");
        };
        let mut target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        let write_socket = client.try_clone().unwrap();
        // 跨线程 split 的服务端两半共享同一 TLS 分类摘要（与 relay_vision_tcp 同构）；
        // 两个 VisionStream::server 实例各持独立摘要，永远凑不齐 direct_copy_eligible。
        let (mut vision_reader, mut vision_writer, classification) =
            crate::vision_stream::vision_server_halves(client, write_socket, user_id);
        let mut target_read = target_stream.try_clone().unwrap();
        let down_classification = classification.clone();
        let down = thread::spawn(move || {
            let mut total = 0u64;
            let mut chunk = [0u8; 4096];
            loop {
                let read = target_read.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                vision_writer.write_all(&chunk[..read]).unwrap();
                vision_writer.flush().unwrap();
                total += read as u64;
            }
            vision_writer.flush().unwrap();
            vision_writer.inner_mut().shutdown(Shutdown::Write).unwrap();
            assert!(
                down_classification.direct_copy_eligible(),
                "server downlink classification never became Direct-eligible"
            );
            total
        });
        let mut up = 0u64;
        let mut chunk = [0u8; 4096];
        loop {
            let read = vision_reader.read(&mut chunk).unwrap();
            if read == 0 {
                break;
            }
            target_stream.write_all(&chunk[..read]).unwrap();
            up += read as u64;
        }
        target_stream.shutdown(Shutdown::Write).unwrap();
        assert!(
            classification.direct_copy_eligible(),
            "server uplink classification never became Direct-eligible"
        );
        (up, down.join().unwrap())
    })
}

/// 客户端→服务端 tee 流的 Direct 证据：定位 Vision `user_id` 前缀（首个 uplink 帧携带，
/// `frame.rs:6` `INITIAL_PROBE_LEN`），甄别非 VLESS 头内嵌 UUID 的命中后逐帧解析。
fn assert_c2s_direct_shape(c2s: &[u8], client_hello: &[u8], up_1: &[u8], up_2: &[u8]) {
    let mut user_id = [0u8; 16];
    user_id[15] = 1;
    let mut parsed = None;
    for (at, window) in c2s.windows(16).enumerate() {
        if window != user_id {
            continue;
        }
        if let Some((frames, suffix)) = parse_vision_frames(&c2s[at + 16..])
            && frames.first().map(|(_, content)| content.as_slice()) == Some(client_hello)
        {
            parsed = Some((frames, suffix, at));
            break;
        }
    }
    let Some((frames, suffix, at)) = parsed else {
        panic!("no Vision user_id frame prefix parses from c2s wire ({} bytes)", c2s.len());
    };
    assert_eq!(frames.len(), 2, "c2s@{at}: expected Continue+Direct frames: {frames:?}");
    assert_eq!(frames[0].0, 0, "c2s@{at}: ClientHello batch must be Continue");
    assert_eq!(frames[1].0, 2, "c2s@{at}: first application-record batch must be Direct");
    assert_eq!(frames[1].1, up_1, "c2s@{at}: Direct frame content corrupted");
    assert_eq!(suffix, up_2, "c2s@{at}: transparent suffix must be exactly the final upload");
}

/// 服务端→客户端 tee 流的 Direct 证据：剥掉 VLESS 响应头（[VERSION=0][addons_len][addons]，
/// weneed-vless-wire/header.rs:166-174）与首帧 16B `user_id` 前缀（`frame.rs:223-227`，两侧首帧
/// 都带前缀）后逐帧解析。
fn assert_s2c_direct_shape(s2c: &[u8], server_hello: &[u8], down_1: &[u8], transparent_tail: &[u8]) {
    assert!(s2c.len() >= 2, "s2c wire too short for a VLESS response header");
    assert_eq!(s2c[0], 0, "s2c must start with the VLESS v0 response header");
    let header_len = 2 + usize::from(s2c[1]);
    let mut user_id = [0u8; 16];
    user_id[15] = 1;
    let prefix_end = header_len + 16;
    assert!(
        s2c.len() >= prefix_end && s2c[header_len..prefix_end] == user_id,
        "s2c first downlink frame must carry the Vision user_id prefix"
    );
    let Some((frames, suffix)) = parse_vision_frames(&s2c[prefix_end..]) else {
        panic!("s2c wire does not parse as Vision frames after header+user_id prefix ({} bytes)", s2c.len());
    };
    assert_eq!(frames.len(), 2, "s2c: expected Continue+Direct frames: {frames:?}");
    assert_eq!(frames[0].0, 0, "s2c: ServerHello batch must be Continue");
    assert_eq!(frames[0].1, server_hello, "s2c: Continue frame content corrupted");
    assert_eq!(frames[1].0, 2, "s2c: first application-record batch must be Direct");
    assert_eq!(frames[1].1, down_1, "s2c: Direct frame content corrupted");
    assert_eq!(suffix, transparent_tail, "s2c: transparent suffix corrupted");
}

/// 旧 Encryption+Reality 用例共享的末记录形状控制。
/// 这里只识别 19B TLS1.3 外层 `application_data` 记录头，未解密 alert，不能单独证明
/// `close_notify` 内容或“恰一条”；保留外层的语义另由传输报告与真实 TLS 对等端验证。
/// 无 Encryption 的 Reality Direct 不调用此控制。
pub(crate) fn assert_close_notify_tail(c2s: &[u8]) {
    const CLOSE_NOTIFY_HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x13];
    assert!(
        c2s.len() >= 24,
        "c2s wire too short for the registered 24-byte TLS record shape: {} bytes",
        c2s.len()
    );
    let tail = &c2s[c2s.len() - 24..];
    assert_eq!(
        &tail[..5],
        &CLOSE_NOTIFY_HEADER,
        "c2s final 24 bytes do not match the registered TLS record header shape: tail={tail:02x?}"
    );
}

/// tee 已在双方 TCP EOF 后收束：最后旧层记录之后必须恰好是已知裸应用记录，
/// 最后业务字节与 FIN 之间不能混入任何外层控制记录。前缀仅校验 TLS 记录边界，
/// 不把不透明密文解读成已解码的 Vision 命令或 TLS alert。
fn assert_raw_record_suffix_at_eof(wire: &[u8], raw_records: &[u8], direction: &str) {
    assert_ne!(raw_records, [] as [u8; 0]);
    assert!(wire.len() > raw_records.len(), "{direction}: missing outer TLS prefix");
    let boundary = wire.len() - raw_records.len();
    assert_eq!(
        &wire[boundary..], raw_records,
        "{direction}: raw records changed or extra bytes followed them before TCP EOF"
    );
    let mut cursor = 0;
    let mut final_outer_type = 0;
    while cursor < boundary {
        assert!(cursor + 5 <= boundary, "{direction}: raw suffix splits an outer record header");
        final_outer_type = wire[cursor];
        assert!(matches!(final_outer_type, 20..=23), "{direction}: invalid outer TLS record type");
        assert_eq!(wire[cursor + 1], 3, "{direction}: invalid outer TLS record version");
        let length = usize::from(u16::from_be_bytes([wire[cursor + 3], wire[cursor + 4]]));
        cursor += 5 + length;
        assert!(cursor <= boundary, "{direction}: raw suffix splits an outer record payload");
    }
    assert_eq!(cursor, boundary, "{direction}: raw suffix is not at an outer record boundary");
    assert_eq!(final_outer_type, 23, "{direction}: final outer frame must be carried in TLS application_data");
}

#[test]
fn raw_core_vision_direct_close_semantics_plaintext() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"direct-down-1");
    let down_2 = tls13_app_record(b"direct-down-2");
    let down_3 = tls13_app_record(b"direct-down-3-after-upload-eof");
    let up_1 = tls13_app_record(b"direct-up-1");
    let up_2 = tls13_app_record(b"direct-up-2");
    let upload_rest = [up_1.clone(), up_2.clone()].concat();
    let transparent_down = [down_2.clone(), down_3.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_d1, t_d2, t_d3, t_rest) = (
        client_hello.clone(),
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        down_3.clone(),
        upload_rest.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello, "target saw corrupted ClientHello-shaped upload");
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(
            rest, t_rest,
            "upload after Direct must be byte-exact with zero trailing bytes after EOF"
        );
        s.write_all(&t_d3).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (tee_address, capture, tee) = tee_listener(listener.local_addr().unwrap());
    let core = start(tee_address);
    let peer = vision_direct_peer(listener, address);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    let mut buf = vec![0u8; down_1.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_1);
    let mut buf = vec![0u8; down_2.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_2);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, down_3, "download after upload EOF must arrive intact (C1/C2)");
    let mut eof = [0u8; 1];
    assert_eq!(socket.read(&mut eof).unwrap(), 0, "zero bytes after download EOF");
    drop(socket);

    target_owner.join().unwrap();
    assert_eq!(
        peer.join().unwrap(),
        (
            (client_hello.len() + upload_rest.len()) as u64,
            (server_hello.len() + down_1.len() + transparent_down.len()) as u64
        )
    );
    tee.join().unwrap();
    let c2s = capture.c2s.lock().unwrap().clone();
    let s2c = capture.s2c.lock().unwrap().clone();
    assert_c2s_direct_shape(&c2s, &client_hello, &up_1, &up_2);
    assert_s2c_direct_shape(&s2c, &server_hello, &down_1, &transparent_down);
    assert!(
        c2s.ends_with(&up_2[..]),
        "plaintext c2s wire must end exactly at the final upload byte (TCP FIN, zero trailing)"
    );
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

#[test]
fn raw_core_vision_direct_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"direct-cancel-up-1");
    let up_2 = tls13_app_record(b"direct-cancel-up-2");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let (p_hello, p_sh, p_up) = (client_hello.clone(), server_hello.clone(), upload.clone());
    let peer = thread::spawn(move || {
        let accepted = vision_inbound().accept(accept(&listener)).unwrap();
        let VlessBodyMode::Vision { user_id } = accepted.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(client) = accepted.send_response().unwrap().into_inner() else {
            panic!("expected plaintext transport");
        };
        let mut vision = VisionStream::server(client, user_id);
        let mut hello = vec![0u8; p_hello.len()];
        vision.read_exact(&mut hello).unwrap();
        assert_eq!(hello, p_hello);
        vision.write_all(&p_sh).unwrap();
        vision.flush().unwrap();
        let mut rest = Vec::new();
        vision.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, p_up, "Direct upload must be byte-exact before cancel");
        assert!(
            vision.classification().direct_copy_eligible(),
            "server classification never became Direct-eligible before cancel"
        );
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        // 显式整体取消可以 RST；已完成的 Vision 读侧也可能报干净 EOF。两者都不是半关闭。
        match vision.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "RAW_VISION_DIRECT_CANCEL_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("direct cancel-after-eof vision peer unexpected terminal: {other:?}"),
        }
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    first.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    first.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    first.write_all(&up_2).unwrap();
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    peer.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

/// 无 Encryption 的 Reality Direct 经过生产 relay：完整 tee 的 c2s 最后裸记录为 `up_2`，
/// s2c 为 `down_2+down_3`，两者均在旧层记录边界开始且 FIN 前无额外字节。
/// TLS 形 payload 只提供本地 codec 控制；真正 TLS/Go Direct 由独立互通夹具验证。
#[test]
fn raw_core_vision_direct_reality_raw_record_tails_and_relay_order() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"direct-reality-down-1");
    let down_2 = tls13_app_record(b"direct-reality-down-2");
    let down_3 = tls13_app_record(b"direct-reality-down-3-after-upload-eof");
    let up_1 = tls13_app_record(b"direct-reality-up-1");
    let up_2 = tls13_app_record(b"direct-reality-up-2");
    let upload_rest = [up_1.clone(), up_2.clone()].concat();
    let transparent_down = [down_2.clone(), down_3.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_d1, t_d2, t_d3, t_rest) = (
        client_hello.clone(),
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        down_3.clone(),
        upload_rest.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, t_rest, "relay_vision_tcp Direct upload must be byte-exact with zero trailing bytes");
        s.write_all(&t_d3).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    let mut buf = vec![0u8; down_1.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_1);
    let mut buf = vec![0u8; down_2.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_2);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, down_3, "download after upload EOF must arrive intact through relay_vision_tcp");
    let mut eof = [0u8; 1];
    assert_eq!(socket.read(&mut eof).unwrap(), 0, "zero bytes after download EOF");
    drop(socket);

    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    let c2s = capture.c2s.lock().unwrap().clone();
    let s2c = capture.s2c.lock().unwrap().clone();
    assert_raw_record_suffix_at_eof(&c2s, &up_2, "c2s");
    assert_raw_record_suffix_at_eof(&s2c, &transparent_down, "s2c");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// C3 延迟对（无 Encryption 的 Reality Direct）：上传 TCP FIN 后 target 延迟
/// 1200ms（> Go 约 1s 拆除窗）再回复，回复仍精确送达。
#[test]
fn raw_core_vision_direct_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"direct-delayed-up-1");
    let up_2 = tls13_app_record(b"direct-delayed-up-2");
    let reply = tls13_app_record(b"direct-delayed-reply-beyond-one-second");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_rest, t_reply) = (
        client_hello.clone(),
        server_hello.clone(),
        upload.clone(),
        reply.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        s.write_all(&t_sh).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, t_rest);
        thread::sleep(Duration::from_millis(1200));
        s.write_all(&t_reply).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    socket.read_to_end(&mut got).unwrap();
    assert_eq!(got, reply);
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "delayed-reply c2s");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// C3 延迟对（无 Encryption 的 Reality Direct）：下载裸方向 FIN 后客户端延迟 1200ms 再上传，
/// 上传仍精确送达（反向保留）。
#[test]
fn raw_core_vision_direct_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"direct-delayed-down-1");
    let down_2 = tls13_app_record(b"direct-delayed-down-2");
    let up_1 = tls13_app_record(b"direct-late-up-1");
    let up_2 = tls13_app_record(b"direct-late-up-2");
    let download = [server_hello.clone(), down_1.clone(), down_2.clone()].concat();
    let upload = [client_hello.clone(), up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_sh, t_d1, t_d2, t_up) = (
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        upload.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, t_up, "late upload after download EOF must be byte-exact (C2)");
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let started = Instant::now();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, download);
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "delayed-upload c2s");
    assert_raw_record_suffix_at_eof(&capture.s2c.lock().unwrap(), &down_2, "delayed-upload s2c");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// Explicit codec control: only upload promises Direct. The reverse direction
/// remains framed through a delayed response after the raw upload FIN. This
/// plaintext fixture does not substitute for Reality/Go interoperability.
#[test]
fn raw_core_vision_one_direction_direct_keeps_reverse_continue_frames() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"one-way-direct-first");
    let up_2 = tls13_app_record(b"one-way-direct-raw-tail");
    let reply = b"reverse-still-framed-after-upload-fin";
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (received_first, first_ready) = std::sync::mpsc::sync_channel(1);
    let (hello, sh, first, second) = (
        client_hello.clone(), server_hello.clone(), up_1.clone(), up_2.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut bytes = vec![0; hello.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, hello);
        socket.write_all(&sh).unwrap();
        let mut bytes = vec![0; first.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, first);
        received_first.send(()).unwrap();
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, second);
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(reply).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (tee_address, capture, tee) = tee_listener(listener.local_addr().unwrap());
    let peer = vision_direct_peer(listener, address);
    let core = start(tee_address);
    let mut socket = socks(&core, address, &client_hello);
    let mut hello = vec![0; server_hello.len()];
    socket.read_exact(&mut hello).unwrap();
    assert_eq!(hello, server_hello);
    socket.write_all(&up_1).unwrap();
    first_ready.recv_timeout(BOUND).unwrap();
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, reply);
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (
        (client_hello.len() + up_1.len() + up_2.len()) as u64,
        (server_hello.len() + reply.len()) as u64,
    ));
    tee.join().unwrap();
    assert_c2s_direct_shape(&capture.c2s.lock().unwrap(), &client_hello, &up_1, &up_2);
    let reverse = capture.s2c.lock().unwrap();
    let mut user_id = [0; 16];
    user_id[15] = 1;
    assert_eq!(&reverse[..2], &[0, 0]);
    assert_eq!(&reverse[2..18], &user_id);
    let (frames, raw) = parse_vision_frames(&reverse[18..]).unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0], (0, server_hello));
    assert_eq!(frames[1], (0, reply.to_vec()));
    assert!(raw.is_empty(), "reverse direction never promises Direct");
    drop(reverse);
    let records = close(core, 1);
    assert_eq!(records[0].report.result, Ok(AsyncRawSocksSessionTermination::DirectionsClosed));
    assert!(matches!(records[0].report.upload_end, Some(VlessRawUploadEnd::TcpWriteShutdown { .. })));
}

/// Cancellation after confirmed raw upload data closes the whole no-Encryption
/// Reality session. Both application directions are still open at cancellation.
#[test]
fn raw_core_vision_direct_reality_cancel_closes_both_directions_after_raw_payload() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"reality-cancel-final-framed-batch");
    let up_2 = tls13_app_record(b"reality-cancel-confirmed-raw-batch");
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (received, ready) = std::sync::mpsc::sync_channel(1);
    let (hello, sh, first, second) = (
        client_hello.clone(), server_hello.clone(), up_1.clone(), up_2.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut bytes = vec![0; hello.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, hello);
        socket.write_all(&sh).unwrap();
        for payload in [first, second] {
            let mut bytes = vec![0; payload.len()];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, payload);
            received.send(()).unwrap();
        }
        match socket.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if expected_cancel_io(&error) => {}
            other => panic!("target must observe cancellation without extra bytes: {other:?}"),
        }
        let _ = socket.shutdown(Shutdown::Write);
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    ).unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener_mode(server.local_addr().unwrap(), true);
    let peer = vision_reality_peer_with_cancel(server, address, true);
    let core = start_reality(tee_address, &public_key);
    let mut socket = socks(&core, address, &client_hello);
    let mut hello = vec![0; server_hello.len()];
    socket.read_exact(&mut hello).unwrap();
    assert_eq!(hello, server_hello);
    socket.write_all(&up_1).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    socket.write_all(&up_2).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if expected_cancel_io(&error) => {}
        other => panic!("SOCKS peer must observe whole-session cancellation: {other:?}"),
    }
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "cancelled Reality upload");
    let records = close(core, 1);
    assert_eq!(records[0].report.result, Ok(AsyncRawSocksSessionTermination::Cancelled));
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(records[0].report.upload_end.is_none(), "cancel happened before upload EOF");
}
