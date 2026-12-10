// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{VlessTcpService, XhttpH1PacketApplicationRouter, XhttpH2ApplicationRouter};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;
use weneed_config_adapter::{parse_core_config_json, parse_xhttp_json};
use weneed_routing_core::{DialError, Dialer, FirstAddress, ResolveError, ResolveQuery, Resolver};

const D_BUDGET: Duration = Duration::from_secs(5);
const D_PAYLOAD: &[u8] = b"duplex-first-payload";
const D_REPLY: &[u8] = b"duplex-echo";
const D_BANNER: &[u8] = b"duplex-banner";

struct DResolver;
impl Resolver for DResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("duplex literal destination unexpectedly resolved")
    }
}

struct DDialer(SocketAddr);
impl Dialer for DDialer {
    type Connection = TcpStream;
    fn dial(&self, _: &RoutingDestination) -> Result<TcpStream, DialError> {
        TcpStream::connect(self.0).map_err(|_| DialError::new("duplex loopback connect"))
    }
}

type DService = VlessTcpService<DResolver, DDialer, FirstAddress>;

fn d_service(address: SocketAddr) -> Arc<DService> {
    let core = parse_core_config_json(&format!(
        r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{ID}"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}]}}"#
    )).unwrap();
    Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            DResolver,
            DDialer(address),
            FirstAddress,
        )
        .unwrap(),
    )
}

fn d_target(banner: bool) -> (SocketAddr, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&received);
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(D_BUDGET)).unwrap();
        socket.set_write_timeout(Some(D_BUDGET)).unwrap();
        if banner {
            socket.write_all(D_BANNER).unwrap();
        }
        let mut payload = vec![0; D_PAYLOAD.len()];
        socket.read_exact(&mut payload).unwrap();
        observed.fetch_add(payload.len(), Ordering::SeqCst);
        assert_eq!(payload, D_PAYLOAD);
        socket.write_all(D_REPLY).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    (address, received, worker)
}

fn d_exchange(
    session: EstablishedVlessXhttpClientSession,
    received: &AtomicUsize,
    transport: &str,
    banner: bool,
    started: Instant,
) {
    assert_eq!(received.load(Ordering::SeqCst), 0);
    println!(
        "D1|transport={transport}|target={}|vless_response_before_uplink=true|target_uplink_bytes=0|response_ms={:.3}",
        if banner { "banner" } else { "silent" },
        started.elapsed().as_secs_f64() * 1000.0
    );
    let (mut reader, mut writer) = session.into_parts();
    writer.write_all(D_PAYLOAD).unwrap();
    let expected = [if banner { D_BANNER } else { &[] }, D_REPLY].concat();
    let mut reply = vec![0; expected.len()];
    reader.read_exact(&mut reply).unwrap();
    assert_eq!(reply, expected);
    drop(writer);
    drop(reader);
}

fn d_h1_outbound(address: SocketAddr) -> OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(r#"{{"protocol":"vless","tag":"duplex-h1","settings":{{"address":"{}","port":{},"id":"{ID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"mode":"packet-up","path":"/api/","host":"front.example","headers":{{"User-Agent":"duplex-test"}},"scMaxEachPostBytes":65536,"xmux":{{"maxConnections":2}}}}}}}}"#, address.ip(), address.port())).unwrap()
}

fn d_h1_policy() -> crate::H1ServerPolicy {
    crate::H1ServerPolicy::new(
        8,
        16,
        crate::H1ServerTimeouts::new(D_BUDGET, D_BUDGET, D_BUDGET, D_BUDGET, D_BUDGET, D_BUDGET)
            .unwrap(),
        crate::H1CodecLimits::default(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn d1_h1_inbound_flush_silent_and_banner() {
    d_h1_targets(None).await;
}

#[tokio::test(flavor = "current_thread")]
async fn d_socks_h1_silent_banner_waiting_and_pipelined() {
    for pipelined in [false, true] {
        d_h1_targets(Some(pipelined)).await;
    }
}

async fn d_h1_targets(socks: Option<bool>) {
    for banner in [false, true] {
        let (address, received, target) = d_target(banner);
        let service = d_service(address);
        let template = d_h1_outbound("127.0.0.1:1".parse().unwrap());
        let xhttp = template.stream().unwrap().xhttp().unwrap();
        let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            xhttp,
            d_h1_policy(),
        )
        .unwrap();
        let outbound = d_h1_outbound(server.local_address());
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        let client = Arc::new(
            VlessXhttpH1ClientEndpointPlan::from_outbound(
                &outbound,
                platform,
                h1_endpoint_policy(),
            )
            .unwrap()
            .spawn(server.local_address())
            .unwrap(),
        );
        let worker = tokio::task::spawn_blocking({
            let client = Arc::clone(&client);
            move || {
                let started = Instant::now();
                let destination =
                    RoutingDestination::new(Network::Tcp, Host::Ip(address.ip()), address.port());
                if let Some(pipelined) = socks {
                    let ready = client
                        .begin(&destination, started + D_BUDGET, &CancellationToken::new())
                        .unwrap();
                    d_ready_socks_exchange(ready, banner, pipelined);
                    println!(
                        "D_SOCKS_TRANSPORT|transport=h1|banner={banner}|pipelined={pipelined}|target_payload_copies=1"
                    );
                } else {
                    let session = client
                        .establish(&destination, started + D_BUDGET, &CancellationToken::new())
                        .unwrap();
                    d_exchange(session, &received, "h1", banner, started);
                }
            }
        });
        let application = tokio::time::timeout(D_BUDGET, async {
            loop {
                if let Some(application) = server.take_ready_application().unwrap() {
                    break application;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let application = tokio::spawn(service.handle_xhttp_application(application));
        worker.await.unwrap();
        tokio::time::timeout(D_BUDGET, application)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        target.join().unwrap();
        let report = tokio::task::spawn_blocking(move || client.shutdown())
            .await
            .unwrap();
        assert_eq!(report.live_connections(), 0);
        assert_eq!(report.live_requests(), 0);
        let report = server.shutdown().unwrap();
        assert_eq!(report.live_sessions(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn d1_h2_inbound_flush_silent_and_banner() {
    d_h2_targets(None).await;
}

#[tokio::test(flavor = "current_thread")]
async fn d_socks_h2_silent_banner_waiting_and_pipelined() {
    for pipelined in [false, true] {
        d_h2_targets(Some(pipelined)).await;
    }
}

async fn d_h2_targets(socks: Option<bool>) {
    for banner in [false, true] {
        let (address, received, target) = d_target(banner);
        let service = d_service(address);
        let plan = VlessXhttpClientEndpointPlan::from_outbound(
            &outbound("packet-up", "front.example", "", ""),
            platform(true),
            endpoint_policy(),
        )
        .unwrap();
        let cancellation = CancellationToken::new();
        let (servers, mut incoming) = tokio::sync::mpsc::unbounded_channel();
        let runtime = tokio::runtime::Handle::current();
        let parent_cancellation = cancellation.clone();
        let manager = H2XmuxManager::new(&plan.xmux, SystemPacketRequestRandom::new(), move || {
            RealityH2PacketParentPool::with_duplex_test_spawner(
                runtime.clone(),
                servers.clone(),
                parent_cancellation.clone(),
            )
        })
        .unwrap();
        let client = Arc::new(VlessXhttpClientEndpoint::from_test_packet_plan(
            plan,
            manager,
            cancellation.clone(),
        ));
        let xhttp = parse_xhttp_json(r#"{"mode":"packet-up","host":"front.example","path":"api"}"#)
            .unwrap();
        let router = XhttpH2ApplicationRouter::spawn(&xhttp, cancellation.clone()).unwrap();
        let worker = tokio::task::spawn_blocking({
            let client = Arc::clone(&client);
            move || {
                let started = Instant::now();
                let destination =
                    RoutingDestination::new(Network::Tcp, Host::Ip(address.ip()), address.port());
                if let Some(pipelined) = socks {
                    let ready = client
                        .begin(&destination, started + D_BUDGET, &CancellationToken::new())
                        .unwrap();
                    d_ready_socks_exchange(ready, banner, pipelined);
                    println!(
                        "D_SOCKS_TRANSPORT|transport=h2|banner={banner}|pipelined={pipelined}|target_payload_copies=1"
                    );
                } else {
                    let session = client
                        .establish(&destination, started + D_BUDGET, &CancellationToken::new())
                        .unwrap();
                    d_exchange(session, &received, "h2", banner, started);
                }
            }
        });
        let io = tokio::time::timeout(D_BUDGET, incoming.recv())
            .await
            .unwrap()
            .unwrap();
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(io).await.unwrap();
            let mut requests = tokio::task::JoinSet::new();
            while let Some(request) = connection.accept().await {
                let Ok((request, respond)) = request else {
                    break;
                };
                let router = router.clone();
                let service = Arc::clone(&service);
                requests.spawn(async move {
                    let route = router
                        .route_validated_h2(request, respond, http::HeaderMap::new())
                        .await
                        .unwrap();
                    if let crate::XhttpH2ApplicationRoute::Handled(handled) = route
                        && let Some(application) = handled.into_application()
                    {
                        service.handle_xhttp_application(application).await.unwrap();
                    }
                });
            }
            while let Some(result) = requests.join_next().await {
                result.unwrap();
            }
        });
        worker.await.unwrap();
        target.join().unwrap();
        let report = tokio::task::spawn_blocking(move || client.shutdown())
            .await
            .unwrap();
        assert_eq!(report.parent_workers_remaining(), 0);
        tokio::time::timeout(D_BUDGET, peer).await.unwrap().unwrap();
    }
}

#[cfg(feature = "experimental-h3")]
#[tokio::test(flavor = "current_thread")]
async fn d1_h3_inbound_flush_silent_and_banner() {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    for banner in [false, true] {
        let (address, received, target) = d_target(banner);
        let service = d_service(address);
        let certified = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).unwrap();
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let config =
            weneed_h3_transport::tls::server_config(vec![certificate.clone()], private_key.into())
                .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let xhttp = parse_xhttp_json(r#"{"mode":"packet-up","host":"h3.test","path":"/api/","scMaxEachPostBytes":65536,"xmux":{"maxConnections":1}}"#).unwrap();
        let server = crate::XhttpH3PacketServerEndpoint::spawn(
            "127.0.0.1:0".parse().unwrap(),
            &xhttp,
            config,
        )
        .unwrap();
        let server_address = server.local_address();
        let outbound = parse_outbound_handler_json(&format!(r#"{{"protocol":"vless","tag":"duplex-h3","settings":{{"address":"127.0.0.1","port":{},"id":"{ID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"tls","tlsSettings":{{"serverName":"h3.test","alpn":["h3"]}},"xhttpSettings":{{"mode":"packet-up","host":"h3.test","path":"/api/","scMaxEachPostBytes":65536,"xmux":{{"maxConnections":1}}}}}}}}"#, server_address.port())).unwrap();
        let client = Arc::new(
            VlessXhttpH3ClientEndpointPlan::from_outbound(
                &outbound,
                VlessXhttpH3ClientEndpointPolicy::new("127.0.0.1:0".parse().unwrap(), D_BUDGET)
                    .unwrap(),
            )
            .unwrap()
            .spawn(server_address, roots)
            .unwrap(),
        );
        let worker = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn({
                let client = Arc::clone(&client);
                move || {
                    let started = Instant::now();
                    let destination = RoutingDestination::new(
                        Network::Tcp,
                        Host::Ip(address.ip()),
                        address.port(),
                    );
                    let session = client
                        .establish(&destination, started + D_BUDGET, &CancellationToken::new())
                        .unwrap();
                    d_exchange(session, &received, "h3", banner, started);
                }
            })
            .unwrap();
        let application = tokio::time::timeout(D_BUDGET, async {
            loop {
                if let Some(application) = server.take_ready_application().unwrap() {
                    break application;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let application = tokio::spawn(service.handle_xhttp_application(application));
        tokio::task::spawn_blocking(move || worker.join().unwrap())
            .await
            .unwrap();
        tokio::time::timeout(D_BUDGET, application)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        target.join().unwrap();
        let report = tokio::task::spawn_blocking(move || client.shutdown())
            .await
            .unwrap();
        assert_eq!(report.parent_pools_failed(), 0);
        let report = server.shutdown().unwrap();
        assert_eq!(
            report.transport(),
            weneed_h3_transport::task_runtime::Snapshot::ZERO
        );
        assert_eq!(report.live_sessions(), 0);
    }
}

struct DControlledReader {
    incoming: std::sync::mpsc::Receiver<Vec<u8>>,
    current: Cursor<Vec<u8>>,
    cancellation: CancellationToken,
    request_cancellation: CancellationToken,
    deadline: Instant,
    validated: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    eof: bool,
}

impl Read for DControlledReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.cancellation.is_cancelled() || self.request_cancellation.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "controlled cancellation",
                ));
            }
            // The extra test-owner bound remains after validation so a bad
            // fault fixture cannot turn into an unbounded application read.
            if Instant::now() >= self.deadline + D_BUDGET
                || (!self.validated.load(Ordering::Acquire) && Instant::now() >= self.deadline)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "controlled deadline",
                ));
            }
            let count = self.current.read(output)?;
            if count != 0 || output.is_empty() {
                return Ok(count);
            }
            if self.eof {
                return Ok(0);
            }
            match self.incoming.recv_timeout(Duration::from_millis(10)) {
                Ok(bytes) if bytes.is_empty() => self.eof = true,
                Ok(bytes) => self.current = Cursor::new(bytes),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => self.eof = true,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl PacketVlessReader for DControlledReader {
    fn finish_establishment(&self) {
        self.validated.store(true, Ordering::Release);
    }
    fn close(&mut self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

struct DControlledSession {
    written: Mutex<Vec<u8>>,
    closed: AtomicBool,
    observe: AtomicBool,
    exact_ack: AtomicBool,
    failure: AtomicUsize,
    uploaded: std::sync::mpsc::Sender<Vec<u8>>,
}

impl PacketVlessSession for DControlledSession {
    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
    fn write_payload(
        &self,
        input: &[u8],
        _: H2RequestCancellation,
        _: Option<Instant>,
    ) -> io::Result<PacketPayloadCommit> {
        let failure = self.failure.load(Ordering::Acquire);
        // A record may commit one complete packet before a later packet is
        // provably rejected. Its application plaintext is still uncertain.
        if failure == 3 {
            self.failure.store(1, Ordering::Release);
        }
        if failure == 1 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                PacketPayloadNotSubmitted,
            ));
        }
        let bytes = if failure == 2 { &input[..1] } else { input };
        self.written.lock().unwrap().extend_from_slice(bytes);
        if self.observe.load(Ordering::Acquire) {
            let _ = self.uploaded.send(bytes.to_vec());
        }
        if failure == 2 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "controlled ambiguous request",
            ));
        }
        Ok(PacketPayloadCommit {
            accepted: input.len(),
            exact_ack: self.exact_ack.load(Ordering::Acquire),
        })
    }
}

struct DControlled {
    ready: UploadReadyVlessXhttpClientSession,
    session: Arc<DControlledSession>,
    response: std::sync::mpsc::Sender<Vec<u8>>,
    uploaded: std::sync::mpsc::Receiver<Vec<u8>>,
    validated: Arc<AtomicBool>,
    reader_closed: Arc<AtomicBool>,
    request_cancellation: CancellationToken,
    registry: Arc<VlessXhttpSessionRegistry>,
}

fn d_controlled(max_payload_bytes: usize, budget: Duration) -> DControlled {
    let plan = VlessXhttpClientEndpointPlan::from_outbound(
        &outbound("packet-up", "front.example", "", ""),
        platform(true),
        endpoint_policy(),
    )
    .unwrap();
    let (response, incoming) = std::sync::mpsc::channel();
    let (uploaded, upload_receiver) = std::sync::mpsc::channel();
    let session = Arc::new(DControlledSession {
        written: Mutex::new(Vec::new()),
        closed: AtomicBool::new(false),
        observe: AtomicBool::new(false),
        exact_ack: AtomicBool::new(true),
        failure: AtomicUsize::new(0),
        uploaded,
    });
    let cancellation = CancellationToken::new();
    let request_cancellation = CancellationToken::new();
    let validated = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + budget;
    let reader = DControlledReader {
        incoming,
        current: Cursor::new(Vec::new()),
        cancellation: cancellation.clone(),
        request_cancellation: request_cancellation.clone(),
        deadline,
        validated: Arc::clone(&validated),
        closed: Arc::clone(&reader_closed),
        eof: false,
    };
    let transport = VlessXhttpTransport::Packet(Box::new(PacketVlessTransport {
        reader: Some(Box::new(reader)),
        session: session.clone(),
        cancellation,
        request_cancellation: request_cancellation.clone(),
        max_payload_bytes,
        establishment_deadline: deadline,
        transferred: false,
    }));
    let registry = Arc::new(VlessXhttpSessionRegistry::default());
    let destination =
        RoutingDestination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
    let endpoint_cancellation = CancellationToken::new();
    let ready = VlessEstablishmentContext {
        #[cfg(feature = "experimental-h2-async")]
        h2_ack_qualification: None,
        #[cfg(feature = "experimental-h1-async-client")]
        source_observer: None,
        vless: &plan.vless,
        destination: &destination,
        deadline,
        endpoint_cancellation: &endpoint_cancellation,
        request_cancellation: &request_cancellation,
    }
    .begin(transport, || Ok(()), |control| registry.register(control))
    .unwrap();
    session.written.lock().unwrap().clear();
    session.observe.store(true, Ordering::Release);
    DControlled {
        ready,
        session,
        response,
        uploaded: upload_receiver,
        validated,
        reader_closed,
        request_cancellation,
        registry,
    }
}

#[test]
fn d_response_failures_after_payload_never_expose_header_or_replay() {
    for fault in ["eof", "malformed", "addons", "timeout", "cancel"] {
        let fixture = d_controlled(1024, Duration::from_millis(120));
        let (mut reader, mut writer) = fixture.ready.into_parts();
        assert_eq!(writer.write(D_PAYLOAD).unwrap(), D_PAYLOAD.len());
        assert_eq!(writer.payload_progress().submitted(), D_PAYLOAD.len());
        assert_eq!(writer.payload_progress().acknowledged(), D_PAYLOAD.len());
        match fault {
            "eof" => {
                fixture.response.send(vec![0]).unwrap();
                fixture.response.send(vec![]).unwrap();
            }
            "malformed" => {
                fixture.response.send(vec![1, 0]).unwrap();
                fixture.response.send(vec![]).unwrap();
            }
            "addons" => {
                let mut bytes = Vec::new();
                weneed_vless_wire::encode_response(
                    &mut bytes,
                    &weneed_vless_wire::HeaderAddons {
                        flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                        seed: Vec::new(),
                    },
                )
                .unwrap();
                assert!(bytes[1] > 0, "fault fixture must contain encoded addons");
                fixture.response.send(bytes).unwrap();
                fixture.response.send(vec![]).unwrap();
            }
            "timeout" => {}
            "cancel" => fixture.request_cancellation.cancel(),
            _ => unreachable!(),
        }
        let mut application = [0x55; 16];
        let error = reader.read(&mut application).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{fault}");
        if fault == "addons" {
            assert!(matches!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<crate::VlessRuntimeError>()),
                Some(crate::VlessRuntimeError::UnexpectedResponseAddons)
            ));
        }
        assert_eq!(application, [0x55; 16]);
        assert!(!fixture.validated.load(Ordering::Acquire));
        assert!(reader.read(&mut application).is_err());
        assert!(writer.write(D_PAYLOAD).is_err());
        assert_eq!(&*fixture.session.written.lock().unwrap(), D_PAYLOAD);
        drop(reader);
        drop(writer);
        assert!(fixture.session.closed.load(Ordering::Acquire));
        assert!(fixture.reader_closed.load(Ordering::Acquire));
        assert!(fixture.registry.entries.lock().unwrap().is_empty());
        println!(
            "D_RESPONSE_FAILURE|fault={fault}|target_payload_copies=1|unvalidated_application_bytes=0|leases=0"
        );
    }
}

#[test]
fn d_payload_write_distinguishes_unsubmitted_partial_acknowledged_and_uncertain() {
    for failure in [0, 1] {
        let fixture = d_controlled(3, D_BUDGET);
        let (_reader, mut writer) = fixture.ready.into_parts();
        if failure == 0 {
            fixture.request_cancellation.cancel();
        } else {
            fixture.session.failure.store(1, Ordering::Release);
        }
        let error = writer.write(b"abcdef").unwrap_err();
        let failure = error
            .get_ref()
            .unwrap()
            .downcast_ref::<VlessPayloadWriteFailure>()
            .unwrap();
        assert_eq!(failure.disposition(), VlessPayloadDisposition::NotSubmitted);
        assert_eq!(failure.progress(), VlessPayloadProgress::default());
        assert!(fixture.session.written.lock().unwrap().is_empty());
    }
    let fixture = d_controlled(3, D_BUDGET);
    let (_reader, mut writer) = fixture.ready.into_parts();
    assert_eq!(writer.write(b"abcdef").unwrap(), 3);
    assert_eq!(writer.payload_progress().submitted(), 3);
    assert_eq!(writer.payload_progress().acknowledged(), 3);
    fixture.session.failure.store(2, Ordering::Release);
    let error = writer.write(b"defghi").unwrap_err();
    let failure = error
        .get_ref()
        .unwrap()
        .downcast_ref::<VlessPayloadWriteFailure>()
        .unwrap();
    assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
    assert_eq!(failure.disposition(), VlessPayloadDisposition::Uncertain);
    assert_eq!(failure.offered(), 6);
    assert_eq!(failure.unsubmitted(), 3);
    assert_eq!(failure.progress(), VlessPayloadProgress::for_test(3, 3, 3));
    assert!(writer.write(b"def").is_err());
    assert_eq!(&*fixture.session.written.lock().unwrap(), b"abcd");

    let legacy = d_controlled(1024, D_BUDGET);
    legacy.session.exact_ack.store(false, Ordering::Release);
    let (_reader, mut writer) = legacy.ready.into_parts();
    writer.write_all(D_PAYLOAD).unwrap();
    assert_eq!(writer.payload_progress().submitted(), D_PAYLOAD.len());
    assert_eq!(writer.payload_progress().acknowledged(), 0);
}

struct DReadyDispatcher(Mutex<Option<UploadReadyVlessXhttpClientSession>>);

fn d_ready_socks_exchange(
    ready: UploadReadyVlessXhttpClientSession,
    banner: bool,
    pipelined: bool,
) {
    let dispatcher = DReadyDispatcher(Mutex::new(Some(ready)));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.set_read_timeout(Some(D_BUDGET)).unwrap();
    let (server, _) = listener.accept().unwrap();
    let plan = parse_core_config_json(
        r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1080,"settings":{}}]}"#,
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    std::thread::scope(|scope| {
        let session_worker = scope.spawn(|| {
            crate::serve_socks_session(
                server,
                plan.inbounds()[0].socks().unwrap(),
                &dispatcher,
                Instant::now(),
                crate::SocksSessionPolicy::new(
                    crate::SocksHandshakePolicy::new(
                        Duration::from_secs(1),
                        Duration::from_millis(10),
                    )
                    .unwrap(),
                    D_BUDGET,
                    Duration::from_millis(10),
                )
                .unwrap(),
                &cancellation,
            )
        });
        let mut connect = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187];
        if pipelined {
            connect.extend_from_slice(D_PAYLOAD);
        }
        client.write_all(&connect).unwrap();
        let mut method_and_success = [0; 12];
        client.read_exact(&mut method_and_success).unwrap();
        assert_eq!(&method_and_success[..6], &[5, 0, 5, 0, 0, 1]);
        if !pipelined {
            client.write_all(D_PAYLOAD).unwrap();
        }
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(
            response,
            [if banner { D_BANNER } else { &[] }, D_REPLY].concat()
        );
        client.shutdown(Shutdown::Both).unwrap();
        session_worker.join().unwrap().unwrap();
    });
}

impl crate::SocksSessionDispatcher for DReadyDispatcher {
    fn dispatch_socks(
        &self,
        pending: crate::PendingSocksConnect,
        _: Instant,
        _: &CancellationToken,
    ) -> Result<crate::TcpDispatchOutcome, crate::TcpDispatchError> {
        let (_, _, initial_payload) = pending.into_parts();
        let ready = self
            .0
            .lock()
            .unwrap()
            .take()
            .ok_or(crate::TcpDispatchError::Internal)?;
        Ok(crate::TcpDispatchOutcome::Established(
            crate::EstablishedTcpSession::vless_upload_ready(ready, initial_payload),
        ))
    }
}

#[test]
fn d_real_socks_waiting_and_pipelined_clients_upload_before_response() {
    for pipelined in [false, true] {
        for fault in ["valid", "eof", "malformed", "addons", "timeout", "cancel"] {
            let valid_response = fault == "valid";
            let fixture = d_controlled(
                1024,
                if fault == "timeout" {
                    Duration::from_millis(300)
                } else {
                    D_BUDGET
                },
            );
            let dispatcher = DReadyDispatcher(Mutex::new(Some(fixture.ready)));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.set_read_timeout(Some(D_BUDGET)).unwrap();
            let (server, _) = listener.accept().unwrap();
            let plan = parse_core_config_json(
                r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1080,"settings":{}}]}"#,
            )
            .unwrap();
            let cancellation = CancellationToken::new();
            let uploaded = fixture.uploaded;
            let response_sender = fixture.response;
            let request_cancellation = fixture.request_cancellation.clone();
            let target_session = Arc::clone(&fixture.session);
            std::thread::scope(|scope| {
                let session_worker = scope.spawn(|| {
                    crate::serve_socks_session(
                        server,
                        plan.inbounds()[0].socks().unwrap(),
                        &dispatcher,
                        Instant::now(),
                        crate::SocksSessionPolicy::new(
                            crate::SocksHandshakePolicy::new(
                                Duration::from_secs(1),
                                Duration::from_millis(10),
                            )
                            .unwrap(),
                            D_BUDGET,
                            Duration::from_millis(10),
                        )
                        .unwrap(),
                        &cancellation,
                    )
                });
                let target = scope.spawn(move || {
                    let payload = uploaded.recv_timeout(D_BUDGET).unwrap();
                    assert_eq!(payload, D_PAYLOAD);
                    match fault {
                        "timeout" => {
                            // Keep the source alive until the original response
                            // deadline cancels the upload owner, so channel EOF
                            // cannot accidentally satisfy the timeout fixture.
                            let deadline = Instant::now() + D_BUDGET;
                            while !target_session.closed.load(Ordering::Acquire) {
                                assert!(Instant::now() < deadline);
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        }
                        "cancel" => request_cancellation.cancel(),
                        _ => {
                            response_sender.send(d_fault_response(fault)).unwrap();
                            let _ = response_sender.send(vec![]);
                        }
                    }
                });
                let mut connect = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187];
                if pipelined {
                    connect.extend_from_slice(D_PAYLOAD);
                }
                client.write_all(&connect).unwrap();
                let mut method_and_success = [0; 12];
                client.read_exact(&mut method_and_success).unwrap();
                assert_eq!(&method_and_success[..6], &[5, 0, 5, 0, 0, 1]);
                if !pipelined {
                    client.write_all(D_PAYLOAD).unwrap();
                }
                let mut response = Vec::new();
                client.read_to_end(&mut response).unwrap();
                assert_eq!(response, if valid_response { D_REPLY } else { &[] });
                client.shutdown(Shutdown::Both).unwrap();
                target.join().unwrap();
                let result = session_worker.join().unwrap();
                assert_eq!(result.is_ok(), valid_response, "{fault}: {result:?}");
            });
            assert_eq!(&*fixture.session.written.lock().unwrap(), D_PAYLOAD);
            assert!(fixture.registry.entries.lock().unwrap().is_empty());
            println!(
                "D_SOCKS|pipelined={pipelined}|fault={fault}|response_valid={valid_response}|success_replies=1|target_payload_copies=1|unvalidated_application_bytes=0|leases=0"
            );
        }
    }
}

fn d_fault_response(fault: &str) -> Vec<u8> {
    match fault {
        "valid" => [vec![0, 0], D_REPLY.to_vec()].concat(),
        "eof" => vec![0],
        "malformed" => vec![1, 0],
        "addons" => {
            let mut bytes = Vec::new();
            weneed_vless_wire::encode_response(
                &mut bytes,
                &weneed_vless_wire::HeaderAddons {
                    flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                    seed: vec![],
                },
            )
            .unwrap();
            assert!(bytes[1] > 0);
            bytes
        }
        _ => panic!("fault has no response bytes: {fault}"),
    }
}

include!("vless_xhttp_client_duplex_encryption_tests.rs");

#[tokio::test(flavor = "current_thread")]
async fn d_streaming_upload_precedes_response_and_failure_never_replays() {
    for fault in ["valid", "eof", "malformed", "addons", "timeout", "cancel"] {
        let plan = VlessXhttpClientEndpointPlan::from_outbound(
            &outbound("stream-one", "front.example", "", ""),
            platform(true),
            endpoint_policy(),
        )
        .unwrap();
        let endpoint_cancellation = CancellationToken::new();
        let request_cancellation = CancellationToken::new();
        let (servers, mut incoming) = tokio::sync::mpsc::unbounded_channel();
        let pool = RealityH2PacketParentPool::with_duplex_test_spawner(
            tokio::runtime::Handle::current(),
            servers,
            endpoint_cancellation.clone(),
        );
        let endpoint = Arc::new(VlessXhttpClientEndpoint::from_test_plan(
            plan,
            pool,
            endpoint_cancellation,
        ));
        let begin = tokio::task::spawn_blocking({
            let endpoint = Arc::clone(&endpoint);
            let cancellation = request_cancellation.clone();
            move || {
                endpoint
                    .begin(
                        &RoutingDestination::new(
                            Network::Tcp,
                            Host::Ip(Ipv4Addr::LOCALHOST.into()),
                            443,
                        ),
                        Instant::now()
                            + if fault == "timeout" {
                                Duration::from_millis(300)
                            } else {
                                D_BUDGET
                            },
                        &cancellation,
                    )
                    .unwrap()
            }
        });
        let io = incoming.recv().await.unwrap();
        let peer = tokio::spawn(d_streaming_fault_peer(io, fault));
        // No response head exists yet: begin must still return a usable writer.
        let ready = tokio::time::timeout(D_BUDGET, begin)
            .await
            .unwrap()
            .unwrap();
        let (reader, mut writer) = ready.into_parts();
        let writer = tokio::task::spawn_blocking(move || {
            writer.write_all(D_PAYLOAD).unwrap();
            assert_eq!(writer.payload_progress().submitted(), D_PAYLOAD.len());
            assert_eq!(writer.payload_progress().acknowledged(), 0);
            assert_eq!(writer.payload_progress().uncertain(), 0);
            writer.close_write().unwrap();
            writer
        })
        .await
        .unwrap();
        let (body, driver) = peer.await.unwrap();
        if fault == "cancel" {
            request_cancellation.cancel();
        }
        let read = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut reply = [0x55; 11];
            let result = reader.read(&mut reply);
            (result, reply)
        });
        let (result, bytes) = tokio::time::timeout(D_BUDGET, read).await.unwrap().unwrap();
        if fault == "valid" {
            let count = result.unwrap();
            assert_eq!(&bytes[..count], D_REPLY);
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(bytes, [0x55; 11]);
        }
        drop(writer);
        drop(body);
        let report = tokio::task::spawn_blocking(move || endpoint.shutdown())
            .await
            .unwrap();
        assert_eq!(report.sessions_aborted(), 0);
        assert_eq!(report.parent_workers_remaining(), 0);
        tokio::time::timeout(D_BUDGET, driver.join())
            .await
            .unwrap()
            .unwrap();
        assert!(incoming.try_recv().is_err());
        println!(
            "D_STREAMING|fault={fault}|application_submitted={}|application_acknowledged=0|target_payload_copies=1|leases=0",
            D_PAYLOAD.len()
        );
    }
}

async fn d_streaming_fault_peer(
    io: tokio::io::DuplexStream,
    fault: &str,
) -> (h2::SendStream<Bytes>, TestH2Driver) {
    let mut connection = h2::server::handshake(io).await.unwrap();
    let (mut request, mut respond) = connection.accept().await.unwrap().unwrap();
    let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
    let uploaded = collect_packet_request_body(&mut request).await;
    let mut cursor = Cursor::new(&uploaded);
    decode_request(&mut cursor).unwrap();
    let offset = usize::try_from(cursor.position()).unwrap();
    assert_eq!(&uploaded[offset..], D_PAYLOAD);
    let mut body = respond
        .send_response(
            http::Response::builder().status(200).body(()).unwrap(),
            false,
        )
        .unwrap();
    let bytes = match fault {
        "valid" => Some([vec![0, 0], D_REPLY.to_vec()].concat()),
        "eof" => Some(vec![0]),
        "malformed" => Some(vec![1, 0]),
        "addons" => {
            let mut bytes = Vec::new();
            weneed_vless_wire::encode_response(
                &mut bytes,
                &weneed_vless_wire::HeaderAddons {
                    flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                    seed: vec![],
                },
            )
            .unwrap();
            assert!(bytes[1] > 0);
            Some(bytes)
        }
        "timeout" | "cancel" => None,
        _ => unreachable!(),
    };
    if let Some(bytes) = bytes {
        body.send_data(Bytes::from(bytes), true).unwrap();
    }
    (body, TestH2Driver(driver))
}

#[cfg(feature = "experimental-h3")]
#[test]
fn d_h3_pending_read_releases_driver_for_a_real_upload_waiter() {
    let drive = Arc::new(crate::xhttp_h3_client::H3DriveLock::new());
    let (entered, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (uploaded, uploaded_rx) = std::sync::mpsc::sync_channel(1);
    let reader_drive = Arc::clone(&drive);
    let reader = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let guard = reader_drive.lock_read();
        entered.send(()).unwrap();
        runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                reader_drive.active_operation_waiting(),
            )
            .await
            .expect("upload waiter did not wake the pending reader");
        });
        drop(guard);
    });
    entered_rx.recv_timeout(D_BUDGET).unwrap();
    let write_thread = std::thread::spawn(move || {
        let _guard = drive.lock();
        uploaded.send(()).unwrap();
    });
    uploaded_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("upload could not enter the driver before any response data");
    reader.join().unwrap();
    write_thread.join().unwrap();
}
