// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! packet-up → 目标 echo 的端到端 loopback。断言口径与既有 H1/H2 链路
//! 一致：双向数据精确、packet ACK 能力 Supported、客户端/服务端/监听端
//! 终态全零,证明绑定未触碰 L1。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::time::{sleep, timeout};
use weneed_config_adapter::{
    OutboundHandlerPlan, parse_core_config_json, parse_outbound_handler_json,
};
use weneed_h3_transport::task_runtime::Snapshot;
use weneed_h3_transport::tls;
use weneed_routing_core::{
    AddressSelector, Destination, Dialer, DomainName, Host, Network, Resolver,
};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};

use crate::socks_handshake::SocksConnectHost;
use crate::tcp_dispatcher::{EstablishedTcpSession, TcpDispatchOutcome};
use crate::{
    BoundSocksListener, CancellationToken, PreparedSocksListener, SocksHandshakePolicy,
    SocksListenerPolicy, SocksListenerTermination, SocksSessionDispatcher, SocksSessionPolicy,
    TcpDispatchError, VlessTcpService, VlessXhttpH3ClientEndpointPlan,
    VlessXhttpH3ClientEndpointPolicy, VlessXhttpPacketAckCapability, XhttpH3PacketServerEndpoint,
    prepare_socks_listener,
};
use weneed_routing_core::DialError;

const CLIENT_PAYLOAD: &[u8] = b"h3-chain-client-payload";
const TARGET_PAYLOAD: &[u8] = b"h3-chain-target-payload";
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const SERVER_NAME: &str = "h3.test";
const ESTABLISH_BUDGET: Duration = Duration::from_secs(10);

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        panic!("AsIs routing must not resolve the test domain")
    }
}

struct RecordingDialer {
    endpoint: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for RecordingDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &Destination) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))
    }
}

#[derive(Clone, Copy)]
struct FirstAddress;

impl AddressSelector for FirstAddress {
    fn select(&self, _addresses: &[std::net::IpAddr]) -> usize {
        0
    }
}

struct H3SocksDispatcher {
    endpoint: Arc<crate::VlessXhttpH3ClientEndpoint>,
}

/// dispatcher 工作线程栈大小：debug 构建下 aws-lc-rs QUIC TLS 握手（
/// ML-KEM）叠加 establish→XMUX→pool→岛 `block_on` 的帧链,默认 2 MiB 不
/// 足;establish 移到显式大栈线程执行。
const DISPATCH_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

impl SocksSessionDispatcher for H3SocksDispatcher {
    fn cancellation_bound(&self) -> Option<Duration> {
        Some(Duration::from_millis(20))
    }

    fn dispatch_socks(
        &self,
        pending: crate::PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        let (host, port, initial_payload) = pending.into_parts();
        let host = match host {
            SocksConnectHost::Ip(address) => Host::Ip(address),
            SocksConnectHost::Domain(domain) => {
                let text = std::str::from_utf8(&domain)
                    .map_err(|_| TcpDispatchError::InvalidDestination)?;
                Host::Domain(
                    DomainName::new(text.to_owned())
                        .map_err(|_| TcpDispatchError::InvalidDestination)?,
                )
            }
        };
        let destination = Destination::new(Network::Tcp, host, port);
        let endpoint = Arc::clone(&self.endpoint);
        let cancellation = cancellation.clone();
        let establish = thread::Builder::new()
            .name("h3-dispatch-establish".to_owned())
            .stack_size(DISPATCH_THREAD_STACK_BYTES)
            .spawn(move || endpoint.begin(&destination, deadline, &cancellation))
            .map_err(|_| TcpDispatchError::Internal)?;
        let session = establish
            .join()
            .map_err(|_| TcpDispatchError::Internal)?
            .map_err(|_| TcpDispatchError::Internal)?;
        Ok(TcpDispatchOutcome::Established(
            EstablishedTcpSession::vless_upload_ready(session, initial_payload),
        ))
    }
}

fn spawn_target(
    expected: &'static [u8],
    response: &'static [u8],
    banner: bool,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if banner {
            socket.write_all(b"h3-banner").unwrap();
        }
        let mut request = vec![0_u8; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected);
        socket.write_all(response).unwrap();
        socket.flush().unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    (address, worker)
}

fn h3_tls() -> (weneed_h3_transport::quinn::ServerConfig, RootCertStore) {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .expect("rcgen certificate");
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server = tls::server_config(vec![certificate.clone()], private_key.into()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    (server, roots)
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
}

fn h3_outbound(server: SocketAddr, encryption: &str) -> OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"h3-proxy",
            "settings":{{
                "address":"{}","port":{},"id":"{VLESS_UUID}",
                "encryption":"{encryption}"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"tls",
                "tlsSettings":{{"serverName":"{SERVER_NAME}","alpn":["h3"]}},
                "xhttpSettings":{{
                    "host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up",
                    "uplinkDataPlacement":"body","scMaxEachPostBytes":131072,
                    "scMaxBufferedPosts":4,
                    "xmux":{{"maxConnections":1,"hMaxRequestTimes":40}}
                }}
            }}
        }}"#,
        server.ip(),
        server.port()
    ))
    .unwrap()
}

fn server_core(decryption: &str) -> weneed_config_adapter::CoreConfigPlan {
    parse_core_config_json(&format!(
        r#"{{
            "inbounds":[{{
                "protocol":"vless","port":443,
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","email":"h3@example.com"}}],
                    "decryption":"{decryption}"
                }}
            }}],
            "outbounds":[{{"protocol":"direct","tag":"selected"}}]
        }}"#
    ))
    .unwrap()
}

fn socks_config(port: u16) -> weneed_config_adapter::CoreConfigPlan {
    parse_core_config_json(&format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"local","listen":"127.0.0.1","port":{port},"settings":{{}}}}]}}"#
    ))
    .unwrap()
}

fn socks_exchange(
    listener: SocketAddr,
    target: SocketAddr,
    fenced_client: Option<Arc<crate::VlessXhttpH3ClientEndpoint>>,
    pipelined: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut socket = TcpStream::connect(listener).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0_u8; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let host = target.ip().to_string();
    let host_len = u8::try_from(host.len()).unwrap();
    let mut request = vec![5, 1, 0, 3, host_len];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    if pipelined {
        request.extend_from_slice(CLIENT_PAYLOAD);
    }
    socket.write_all(&request).unwrap();
    let mut reply = vec![0_u8; 4];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let mut rest = vec![0_u8; 6];
    socket.read_exact(&mut rest).unwrap();
    if pipelined {
        let mut downlink = Vec::new();
        socket.read_to_end(&mut downlink).unwrap();
        return (reply, downlink);
    }
    let half = CLIENT_PAYLOAD.len() / 2;
    socket.write_all(&CLIENT_PAYLOAD[..half]).unwrap();
    socket.flush().unwrap();
    if let Some(client) = fenced_client {
        // G4（绑定层）：parent loss 级联——上传途中按 QUIC 层强断全部
        // 物化 parent（上传/下行同断）,L1 必须在新 parent 上续传余量并
        // resume 下行,数据精确不受影响。
        client.close_connections_abrupt(0x100, b"chain fenced parent loss");
        std::thread::sleep(Duration::from_millis(200));
    }
    socket.write_all(&CLIENT_PAYLOAD[half..]).unwrap();
    socket.flush().unwrap();
    let mut downlink = Vec::new();
    socket.read_to_end(&mut downlink).unwrap();
    (reply, downlink)
}

struct ChainFixture {
    encryption: String,
    decryption: String,
}

fn plain_fixture() -> ChainFixture {
    ChainFixture {
        encryption: "none".to_owned(),
        decryption: "none".to_owned(),
    }
}

fn encrypted_fixture() -> ChainFixture {
    let secret_bytes = [0x42_u8; X25519_KEY_LEN];
    let public_bytes = x25519_public_key(&secret_bytes).unwrap();
    let secret = base64url_no_pad(&secret_bytes);
    let public = base64url_no_pad(&public_bytes);
    ChainFixture {
        encryption: format!("mlkem768x25519plus.random.0rtt.100-35-35.{public}"),
        decryption: format!("mlkem768x25519plus.random.60s.100-35-35.{secret}"),
    }
}

#[allow(clippy::too_many_lines, reason = "end-to-end XHTTP H3 chain test runs target, H3 transport, SOCKS client, and teardown checks sequentially")] // 与 H1 链路测试同口径的完整组装/断言面。
async fn run_chain(fixture: ChainFixture, fenced: bool, pipelined: bool, banner: bool) {
    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD, banner);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = server_core(&fixture.decryption);
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let (server_config, roots) = h3_tls();
    let outbound_template = h3_outbound("127.0.0.1:1".parse().unwrap(), &fixture.encryption);
    let xhttp = outbound_template.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH3PacketServerEndpoint::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        &xhttp,
        server_config,
    )
    .unwrap();
    let outbound = h3_outbound(server.local_address(), &fixture.encryption);
    let client = Arc::new(
        VlessXhttpH3ClientEndpointPlan::from_outbound(
            &outbound,
            VlessXhttpH3ClientEndpointPolicy::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Duration::from_secs(2),
            )
            .unwrap(),
        )
        .unwrap()
        .spawn(server.local_address(), roots)
        .unwrap(),
    );

    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let socks_plan = Arc::new(socks_config(socks_addr.port()));
    let prepared: PreparedSocksListener =
        prepare_socks_listener(Arc::clone(&socks_plan), 0).unwrap();
    let bound: BoundSocksListener = prepared.adopt(socks_reservation).unwrap();
    let dispatcher = Arc::new(H3SocksDispatcher {
        endpoint: Arc::clone(&client),
    });
    let handshake =
        SocksHandshakePolicy::new(Duration::from_secs(2), Duration::from_millis(20)).unwrap();
    let session_policy =
        SocksSessionPolicy::new(handshake, Duration::from_secs(8), Duration::from_millis(20))
            .unwrap();
    let socks = bound
        .start(
            dispatcher,
            SocksListenerPolicy::new(
                8,
                8,
                Duration::from_millis(20),
                Duration::from_secs(4),
                session_policy,
            )
            .unwrap(),
        )
        .unwrap();

    let application = timeout(ESTABLISH_BUDGET, async {
        loop {
            if let Some(application) = server.take_ready_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    });
    let exchange_client = tokio::task::spawn_blocking({
        let client = fenced.then(|| Arc::clone(&client));
        move || socks_exchange(socks_addr, target_address, client, pipelined)
    });
    let application = application.await.expect("H3 application handoff timed out");
    let application_task =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_application(application));

    let (reply, downlink) = exchange_client.await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    assert_eq!(
        downlink,
        [
            if banner { b"h3-banner".as_slice() } else { &[] },
            TARGET_PAYLOAD
        ]
        .concat()
    );
    assert_eq!(
        timeout(Duration::from_secs(5), application_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        crate::XhttpVlessApplicationTermination::EndOfStream
    );

    target.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let server_observations = server.observations();
    let socks_report = socks.shutdown();
    let client_report = tokio::task::spawn_blocking({
        let client = Arc::clone(&client);
        move || client.shutdown()
    })
    .await
    .unwrap();
    let server_report = server.shutdown().unwrap();

    assert_eq!(client_report.sessions_aborted(), 0);
    assert!(client_report.parent_pools_observed() >= 1);
    assert_eq!(
        client_report.parent_pools_closed(),
        client_report.parent_pools_observed()
    );
    assert_eq!(client_report.parent_pools_failed(), 0);
    assert_eq!(
        client_report.packet_ack_capability(),
        VlessXhttpPacketAckCapability::Supported
    );
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport(), Snapshot::ZERO);
    // 一条 QUIC 连接承载全部请求;fenced 重试才可能新增连接。
    if fenced {
        // G4：级联恢复必须以新 parent 续传（上传新 POST + 下行 resume
        // attach 同在新连接上）。
        assert!(server_report.accepted_connections() >= 2);
        // Rust reliable 客户端的 resume 是 legacy 形态：Ack offset,无
        let mut attaches = server_observations.iter().filter(|observation| {
            observation.method() == "GET"
                && observation.reliable().is_some()
                && observation.ack_only().is_none()
                && observation.close().is_none()
        });
        let initial_attach = attaches.next().expect("initial attach observed");
        assert_eq!(initial_attach.ack(), None, "initial attach carries no ack");
        let resume_attach = attaches
            .next()
            .expect("resume attach must follow parent loss");
        assert!(
            resume_attach.ack().is_some(),
            "resume attach must carry the delivered offset"
        );
    } else {
        assert!(server_report.accepted_connections() >= 1);
    }
    assert!(server_report.accepted_requests() >= 2);
    assert_eq!(
        socks_report.termination(),
        SocksListenerTermination::ShutdownRequested
    );
    assert!(!socks_report.shutdown_bound_exceeded());
    drop(TcpListener::bind(socks_addr).unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn socks_vless_h3_packet_up_echo_encryption_off() {
    run_chain(plain_fixture(), false, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn socks_vless_h3_packet_up_echo_encryption_on() {
    run_chain(encrypted_fixture(), false, false, false).await;
}

/// G4（绑定层故障电池）：parent loss 级联——上传途中 QUIC 层强断全部
/// 物化 parent,L1 在新 parent 上完成余量上传与下行 resume,数据精确。
#[tokio::test(flavor = "current_thread")]
async fn socks_vless_h3_packet_up_echo_fenced_parent_loss_cascade() {
    run_chain(plain_fixture(), true, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn socks_vless_h3_pipelined_banner_encryption_off() {
    run_chain(plain_fixture(), false, true, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn socks_vless_h3_pipelined_banner_encryption_on() {
    run_chain(encrypted_fixture(), false, true, true).await;
}
