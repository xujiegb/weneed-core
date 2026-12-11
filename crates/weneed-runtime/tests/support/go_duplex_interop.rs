// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Duplex interop: real Rust SOCKS -> pinned Xray inbound -> silent/banner TCP.
//! All process tests are explicit opt-in and each invocation creates a new
//! evidence directory. The H2 public endpoint is Reality/H2; H1 and H3 use the
//! registered ordinary TLS fixture. No synthetic SOCKS relay is used here.

use super::*;
use std::net::UdpSocket;
use std::sync::Mutex;
use rustls::pki_types::pem::PemObject;
use weneed_runtime::{
    EstablishedTcpSession, PendingSocksConnect, SocksConnectHost, SocksListenerService,
    SocksListenerTermination, SocksSessionDispatcher, TcpDispatchError, TcpDispatchOutcome,
    UploadReadyVlessXhttpClientSession, VlessXhttpClientEndpoint,
    VlessXhttpClientEndpointPlan, VlessXhttpH1ClientEndpoint, prepare_socks_listener,
};
#[cfg(feature = "experimental-h3")]
use weneed_runtime::{
    VlessXhttpH3ClientEndpoint, VlessXhttpH3ClientEndpointPlan, VlessXhttpH3ClientEndpointPolicy,
};

const D_IO: Duration = Duration::from_secs(10);
const D_TARGET: Duration = Duration::from_secs(90);
const D_FIRST: usize = 1024;
const D_BYTES: usize = 49152;
const D_BANNER: &[u8] = b"duplex-interop-banner\n";
const CERT_DIR: &str = ".audit/network-evolution-20260824/h3-candidate-b-quic-go-cache-bound-interop-v4/certs";
const CERT_IDENTITIES: [(&str, &str); 3] = [
    ("cert.pem", "546bbd701cdad4976baafcee284e2609974d1b0f3b70ebdea000b959f389e9ba"),
    ("priv.key", "1a0066fcd8be2b1397002fe040bb28c221c539ef44d165556d56eb107f78c4c2"),
    ("ca.pem", "1dabfeda5e2efd6c2e08c0fc296751e85343e07be2bbef62f228c931bca3a7c4"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Transport {
    H1,
    H2,
    #[cfg(feature = "experimental-h3")]
    H3,
}

impl Transport {
    const fn label(self) -> &'static str {
        match self {
            Self::H1 => "h1-tls",
            Self::H2 => "h2-reality",
            #[cfg(feature = "experimental-h3")]
            Self::H3 => "h3-tls",
        }
    }

    const fn is_udp(self) -> bool {
        match self {
            Self::H1 | Self::H2 => false,
            #[cfg(feature = "experimental-h3")]
            Self::H3 => true,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the four independent frozen matrix axes"
)]
struct Case {
    transport: Transport,
    encrypted: bool,
    banner: bool,
    pipelined: bool,
    fenced: bool,
}

impl Case {
    fn label(self) -> String {
        format!("{}-enc{}-{}-{}-{}", self.transport.label(), self.encrypted,
            if self.banner { "banner" } else { "silent" },
            if self.pipelined { "pipelined" } else { "waiting" },
            if self.fenced { "fenced" } else { "base" })
    }
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h1_duplex_matrix() {
    run_matrix(Transport::H1).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h2_duplex_matrix() {
    run_matrix(Transport::H2).unwrap_or_else(|error| panic!("{error}"));
}

#[cfg(feature = "experimental-h3")]
#[test]
#[ignore = "requires Xray peer via XRAY_BIN and local TLS fixture"]
fn xray_real_socks_h3_duplex_matrix() {
    run_matrix(Transport::H3).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and a fresh WENEED_INTEROP_DIR"]
fn xray_h1_rust_client_original_matrix() {
    original_h1_matrix(true).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN and a fresh WENEED_INTEROP_DIR"]
fn xray_h1_go_client_original_matrix() {
    original_h1_matrix(false).unwrap_or_else(|error| panic!("{error}"));
}

fn original_h1_matrix(rust_client: bool) -> Result<(), String> {
    if std::env::var_os("WENEED_INTEROP_DIR").is_none() {
        return Err("set WENEED_INTEROP_DIR to a fresh duplex interop run root; historical defaults are forbidden for this wrapper".to_owned());
    }
    let binary = peer_binary(PeerKind::Xray)?;
    let root = interop_root().join("runtime");
    let securities = if rust_client { H1InteropSecurity::RUST_CLIENT_CASES.as_slice() }
        else { H1InteropSecurity::GO_CLIENT_CASES.as_slice() };
    // Match existing helper paths before running anything that can truncate a log.
    for security in securities {
        for encrypted in H1_INTEROP_ENCRYPTION_CASES {
            let case = if rust_client {
                format!("h1-rust-client-to-xray-{}-encryption-{}", security.label(), h1_encryption_label(encrypted))
            } else {
                format!("h1-xray-{}-encryption-{}-client-to-rust", security.label(), h1_encryption_label(encrypted))
            };
            if root.join(&case).exists() { return Err(format!("refusing to overwrite original H1 evidence: {case}")); }
        }
    }
    fs::create_dir_all(&root).map_err(display_error)?;
    let direction = if rust_client { "rust-client" } else { "go-client" };
    let mut identity = OpenOptions::new().write(true).create_new(true)
        .open(root.join(format!("xray-only-{direction}-identity.txt"))).map_err(display_error)?;
    writeln!(identity, "binary={}\nsha256={}\ncells={}\n", binary.display(), peer_binary_sha256(&binary)?, securities.len() * 2).map_err(display_error)?;
    for security in securities {
        for encrypted in H1_INTEROP_ENCRYPTION_CASES {
            if rust_client { run_rust_h1_client_to_go_server(PeerKind::Xray, *security, encrypted)?; }
            else { run_go_h1_client_to_rust_server(PeerKind::Xray, *security, encrypted)?; }
        }
    }
    Ok(())
}

fn run_matrix(transport: Transport) -> Result<(), String> {
    let binary = peer_binary(PeerKind::Xray)?;
    let certs = workspace_root().join(CERT_DIR);
    for (name, expected) in CERT_IDENTITIES {
        let actual = hex_encode(digest(&SHA256, &fs::read(certs.join(name)).map_err(display_error)?).as_ref());
        if actual != expected {
            return Err(format!("registered TLS {name} hash mismatch: {actual}"));
        }
    }
    let evidence = std::env::var_os("WENEED_R2_1_DUPLEX_DIR").map_or_else(
        || workspace_root().join(".audit/r2-1-astra-20260905/d-go-duplex"), PathBuf::from);
    fs::create_dir_all(&evidence).map_err(display_error)?;
    let root = evidence.join(format!("{}-{}-{}", transport.label(), unix_millis(), std::process::id()));
    // create_dir deliberately rejects reuse; no prior final artifact is overwritten.
    fs::create_dir(&root).map_err(display_error)?;
    fs::write(root.join("identity.txt"), format!(
        "go_binary={}\ngo_sha256={}\ncert_dir={}\ncert_identities={CERT_IDENTITIES:?}\nrust_test_binary={}\nrust_test_sha256={}\ntransport={}\nio_seconds=10\npayload_bytes={D_BYTES}\nfirst_phase_bytes={D_FIRST}\ncell_count=16\n",
        binary.display(), peer_binary_sha256(&binary)?, certs.display(),
        std::env::current_exe().map_err(display_error)?.display(),
        hex_encode(digest(&SHA256, &fs::read(std::env::current_exe().map_err(display_error)?).map_err(display_error)?).as_ref()),
        transport.label(),
    )).map_err(display_error)?;
    for encrypted in [false, true] {
        for banner in [false, true] {
            for pipelined in [false, true] {
                for fenced in [false, true] {
                    let case = Case { transport, encrypted, banner, pipelined, fenced };
                    let directory = root.join(case.label());
                    fs::create_dir(&directory).map_err(display_error)?;
                    let result = run_case(case, &binary, &certs, &directory);
                    fs::write(directory.join("result.txt"), format!("case={}\nresult={result:?}\n", case.label())).map_err(display_error)?;
                    result.map_err(|error| format!("{}: {error}; evidence={}", case.label(), directory.display()))?;
                }
            }
        }
    }
    println!("GO_DUPLEX_MATRIX|transport={}|passed=16|evidence={}", transport.label(), root.display());
    Ok(())
}

struct GoPeer {
    process: ManagedXray,
    address: SocketAddr,
    observation: Option<ObservationTarget>,
    udp: bool,
}

impl GoPeer {
    fn spawn(case: Case, binary: &Path, certs: &Path, directory: &Path) -> Result<Self, String> {
        let observation = if case.transport == Transport::H2 {
            Some(ObservationTarget::spawn(false)?)
        } else { None };
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        let address = tcp.local_addr().map_err(display_error)?;
        let udp = if case.transport.is_udp() {
            Some(UdpSocket::bind(address).map_err(display_error)?)
        } else { None };
        let config = match &observation {
            Some(observation) => server_json(StreamingCase {
                name: "r2-1-go-duplex", peer: PeerKind::Xray, flow: "", mode: "packet-up",
                encrypted: case.encrypted, mldsa65: false,
            }, address, observation.address(), None),
            None => tls_server_json(case, address, certs),
        };
        let config_path = directory.join("server.json");
        fs::write(&config_path, &config).map_err(display_error)?;
        fs::write(directory.join("config-identity.txt"), format!("redacted_sha256={}\n", redacted_config_sha256(&config))).map_err(display_error)?;
        run_xray_config_preflight(binary, &config_path, directory, PeerKind::Xray)?;
        drop((tcp, udp));
        let process = ManagedXray::spawn(binary, &config_path, directory.join("go.log"), directory.join("go-process.txt"), false)?;
        let mut peer = Self { process, address, observation, udp: case.transport.is_udp() };
        if peer.udp {
            // Go's owned startup log is readiness only. The actual authenticated
            // H3 exchange below, not a TCP probe, proves the UDP listener works.
            let deadline = Instant::now() + PROCESS_START_TIMEOUT;
            loop {
                if let Some(status) = peer.process.try_status()? {
                    return Err(format!("Go exited before H3 readiness: {status}"));
                }
                if fs::read_to_string(&peer.process.log_path).unwrap_or_default().contains(" started") { break; }
                if Instant::now() >= deadline { return Err("Go H3 startup log deadline".to_owned()); }
                thread::sleep(POLL);
            }
        } else {
            wait_for_server_ready(address, &mut peer.process)?;
        }
        Ok(peer)
    }

    fn shutdown(mut self) -> Result<String, String> {
        let pid = self.process.pid();
        if let Some(status) = self.process.try_status()? {
            return Err(format!("Go unexpectedly exited before controlled fixture shutdown: {status}"));
        }
        self.process.record("controlled-fixture-termination", None)?;
        let status = self.process.terminate()?;
        if let Some(observation) = self.observation.take() {
            let address = observation.address();
            validate_observation_report(&observation.shutdown()?)?;
            assert_rebind(address, "Reality observation")?;
        }
        assert_rebind(self.address, "Go TCP listener")?;
        if self.udp { udp_rebind(self.address, "Go H3 listener")?; }
        Ok(format!("owned_go_pid={pid}|owned_go_remaining=0|go_shutdown=controlled-fixture-termination|go_exit={:?}|go_tcp_rebind=true|go_udp_rebind={}", status.code(), self.udp))
    }
}

fn tls_server_json(case: Case, address: SocketAddr, certs: &Path) -> String {
    let alpn = if case.transport.is_udp() { "h3" } else { "http/1.1" };
    let decryption = if case.encrypted {
        format!("mlkem768x25519plus.random.60s.100-35-35.{}", test_vless_encryption_secret())
    } else { "none".to_owned() };
    let certificate = certs.join("cert.pem").to_string_lossy().replace('\\', "/");
    let key = certs.join("priv.key").to_string_lossy().replace('\\', "/");
    format!(r#"{{"log":{{"loglevel":"debug"}},"inbounds":[{{"tag":"duplex","listen":"{}","port":{},"protocol":"vless","settings":{{"clients":[{{"id":"{VLESS_UUID}"}}],"decryption":"{decryption}"}},"streamSettings":{{"network":"xhttp","security":"tls","tlsSettings":{{"serverName":"localhost","alpn":["{alpn}"],"certificates":[{{"certificateFile":{certificate:?},"keyFile":{key:?}}}]}},"xhttpSettings":{{"host":"localhost","path":"/xhttp/","mode":"packet-up","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8}}}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#, address.ip(), address.port())
}

enum Endpoint {
    H1(Box<VlessXhttpH1ClientEndpoint>),
    H2(Box<VlessXhttpClientEndpoint>),
    #[cfg(feature = "experimental-h3")]
    H3(Box<VlessXhttpH3ClientEndpoint>, SocketAddr),
}

impl Endpoint {
    fn spawn(case: Case, address: SocketAddr, certs: &Path) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(certs.join("ca.pem")).map_err(display_error)? {
            roots.add(certificate.map_err(display_error)?).map_err(display_error)?;
        }
        let provider = h1_crypto_provider();
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots.clone()), Arc::clone(&provider)).build().map_err(display_error)?;
        let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp).with(PlatformNetworkPurpose::RealityTcp));
        let outbound_plan = client_outbound(case, address)?;
        let outbound = &outbound_plan.outbounds()[0];
        match case.transport {
            Transport::H1 => VlessXhttpH1ClientEndpointPlan::from_outbound(outbound, platform, h1_client_policy())
                .map_err(display_error)?.spawn_tls(address, &provider, verifier).map(Box::new).map(Self::H1).map_err(display_error),
            Transport::H2 => VlessXhttpClientEndpointPlan::from_outbound(outbound, platform, client_security().endpoint_policy())
                .map_err(display_error)?.spawn(address, [26, 6, 27], provider, verifier).map(Box::new).map(Self::H2).map_err(display_error),
            #[cfg(feature = "experimental-h3")]
            Transport::H3 => {
                let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
                let bind = reservation.local_addr().map_err(display_error)?;
                let plan = VlessXhttpH3ClientEndpointPlan::from_outbound(outbound,
                    VlessXhttpH3ClientEndpointPolicy::new(bind, D_IO).map_err(display_error)?)
                    .map_err(display_error)?;
                drop(reservation);
                plan.spawn(address, roots).map(|client| Self::H3(Box::new(client), bind)).map_err(display_error)
            }
        }
    }

    fn begin(&self, target: &Destination, deadline: Instant, cancellation: &CancellationToken)
        -> Result<UploadReadyVlessXhttpClientSession, weneed_runtime::VlessXhttpClientSessionError> {
        match self {
            Self::H1(client) => client.begin(target, deadline, cancellation),
            Self::H2(client) => client.begin(target, deadline, cancellation),
            #[cfg(feature = "experimental-h3")]
            Self::H3(client, _) => client.begin(target, deadline, cancellation),
        }
    }

    fn fence(&self) -> Result<(), String> {
        match self {
            #[cfg(feature = "experimental-h3")]
            Self::H3(client, _) => { client.close_connections_abrupt(0x100, b"r2.1 duplex parent loss"); Ok(()) }
            Self::H1(_) | Self::H2(_) => Err("TCP parent loss requires the owned relay".to_owned()),
        }
    }

    fn shutdown(&self) -> Result<String, String> {
        match self {
            Self::H1(client) => {
                let report = client.shutdown();
                if report.sessions_aborted() != 0 || report.live_connections() != 0 || report.live_requests() != 0
                    || report.parent_pools_observed() == 0 || report.parent_pools_closed() != report.parent_pools_observed()
                    || report.pool_shutdown_overruns() != 0 {
                    return Err(format!("H1 endpoint not clean: {report:?}"));
                }
                Ok(format!("endpoint={report:?}"))
            }
            Self::H2(client) => {
                let report = client.shutdown();
                if report.sessions_aborted() != 0 || report.parent_workers_observed() == 0
                    || report.parent_workers_remaining() != 0 || report.worker_join_error().is_some() {
                    return Err(format!("H2 endpoint not clean: {report:?}"));
                }
                Ok(format!("endpoint={report:?}"))
            }
            #[cfg(feature = "experimental-h3")]
            Self::H3(client, bind) => {
                let report = client.shutdown();
                if report.sessions_aborted() != 0 || report.parent_pools_observed() == 0
                    || report.parent_pools_closed() != report.parent_pools_observed() || report.parent_pools_failed() != 0 {
                    return Err(format!("H3 endpoint not clean: {report:?}"));
                }
                // Every successful pool shutdown already requires zero owners
                // and its single internal UDP rebind after runtime drain.
                Ok(format!("endpoint={report:?}|client_udp_rebind=true|client_udp_rebind_source=pool-shutdown|client_configured_bind={bind}"))
            }
        }
    }
}

fn client_outbound(case: Case, address: SocketAddr) -> Result<weneed_config_adapter::CoreConfigPlan, String> {
    let (security, http_version, xmux) = if case.transport == Transport::H2 {
        (
            format!(r#""security":{{"type":"reality","settings":{{"fingerprint":"chrome","serverName":"{SERVER_NAME}","publicKey":"{REALITY_PUBLIC_KEY}","shortId":"{REALITY_SHORT_ID}"}}}}"#),
            "h2",
            r#""maxConnections":1,"maxRequests":1000"#,
        )
    } else if case.transport.is_udp() {
        (
            r#""security":{"type":"tls","settings":{"serverName":"localhost","alpn":["h3"]}}"#.to_owned(),
            "h3",
            r#""maxConnections":1,"maxRequests":1000"#,
        )
    } else {
        (
            r#""security":{"type":"tls","settings":{"serverName":"localhost","alpn":["http/1.1"]}}"#.to_owned(),
            "h1",
            r#""maxEntries":1,"maxConnectionsPerEntry":2,"maxRequests":1000"#,
        )
    };
    let host = if case.transport == Transport::H2 { SERVER_NAME } else { "localhost" };
    let encryption_field = if case.encrypted {
        format!(
            r#","encryption":{{"scheme":"mlkem768x25519plus","mode":"random","rtt":"0rtt","publicKeys":["{}"],"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]}}"#,
            test_vless_encryption_public()
        )
    } else {
        String::new()
    };
    let core = weneed_config_adapter::parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"r2-1-duplex","protocol":"vless","server":{{"address":"{}","port":{}}},"settings":{{"uuid":"{VLESS_UUID}"{encryption_field}}},"transport":{{"type":"xhttp","settings":{{"host":"{host}","path":"/xhttp/","mode":"packet-up","httpVersion":"{http_version}","headers":{{"User-Agent":"curl"}},"padding":{{"bytes":100}},"placement":{{"uplinkData":{{"in":"body"}}}},"packetUp":{{"maxEachPostBytes":4096}},"xmux":{{{xmux}}}}}}},{security}}}],"route":{{"final":"r2-1-duplex"}}}}"#,
        address.ip(),
        address.port()
    ))
    .map_err(display_error)?;
    Ok(core)
}

struct Dispatcher {
    endpoint: Arc<Endpoint>,
    calls: Arc<AtomicUsize>,
    prefix: Arc<AtomicUsize>,
    error: Arc<Mutex<Option<String>>>,
}

impl SocksSessionDispatcher for Dispatcher {
    fn cancellation_bound(&self) -> Option<Duration> { Some(Duration::from_millis(100)) }

    fn dispatch_socks(&self, pending: PendingSocksConnect, deadline: Instant, cancellation: &CancellationToken)
        -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let (host, port, initial) = pending.into_parts();
        self.prefix.store(initial.len(), Ordering::Release);
        let SocksConnectHost::Ip(ip) = host else { return Err(TcpDispatchError::InvalidDestination); };
        let destination = Destination::new(Network::Tcp, Host::Ip(ip), port);
        let endpoint = Arc::clone(&self.endpoint);
        let cancellation = cancellation.clone();
        // Same explicit debug TLS stack bound as the existing H3 chain fixture.
        let result = thread::Builder::new().name("r2-1-duplex-begin".to_owned()).stack_size(8 * 1024 * 1024)
            .spawn(move || endpoint.begin(&destination, deadline, &cancellation))
            .map_err(|_| TcpDispatchError::Internal)?.join().map_err(|_| TcpDispatchError::Internal)?;
        match result {
            Ok(session) => Ok(TcpDispatchOutcome::Established(EstablishedTcpSession::vless_upload_ready(session, initial))),
            Err(error) => {
                *self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(format!("{error:?}"));
                Err(TcpDispatchError::Internal)
            }
        }
    }
}

fn start_socks(endpoint: Arc<Endpoint>, calls: Arc<AtomicUsize>, prefix: Arc<AtomicUsize>, error: Arc<Mutex<Option<String>>>) -> Result<SocksListenerService, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    let address = listener.local_addr().map_err(display_error)?;
    let config = Arc::new(weneed_config_adapter::parse_native_config_json(&format!(r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"unused","protocol":"direct"}}],"route":{{"final":"unused"}}}}"#, address.port())).map_err(display_error)?);
    let bound = prepare_socks_listener(config, 0).map_err(display_error)?.adopt(listener).map_err(display_error)?;
    let handshake = SocksHandshakePolicy::new(D_IO, POLL).map_err(display_error)?;
    let session = SocksSessionPolicy::new(handshake, D_IO, POLL).map_err(display_error)?;
    let policy = SocksListenerPolicy::new(2, 2, POLL, Duration::from_secs(5), session).map_err(display_error)?;
    bound.start(Arc::new(Dispatcher { endpoint, calls, prefix, error }), policy).map_err(display_error)
}

#[derive(Default, Debug)]
struct TargetReport {
    connections: usize,
    bytes: usize,
    half_closed: bool,
    uplink_terminal: &'static str,
    uplink_terminal_phase: usize,
}

struct Target {
    address: SocketAddr,
    bytes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    cleanup_phase: Arc<AtomicUsize>,
    owner: Option<JoinHandle<Result<TargetReport, String>>>,
}

impl Target {
    fn spawn(banner: bool) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        listener.set_nonblocking(true).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let bytes = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let cleanup_phase = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&bytes);
        let cancelled = Arc::clone(&stop);
        let phase = Arc::clone(&cleanup_phase);
        let owner = thread::Builder::new().name("r2-1-duplex-target".to_owned()).spawn(move || {
            run_target(&listener, banner, &observed, &cancelled, &phase)
        }).map_err(display_error)?;
        Ok(Self { address, bytes, stop, cleanup_phase, owner: Some(owner) })
    }

    fn shutdown(mut self) -> Result<TargetReport, String> {
        self.stop.store(true, Ordering::Release);
        self.owner.take().ok_or("target already joined")?.join().map_err(|_| "target panicked".to_owned())?
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(owner) = self.owner.take() { let _ = owner.join(); }
    }
}

fn run_target(listener: &TcpListener, banner: bool, observed: &AtomicUsize, stop: &AtomicBool, cleanup_phase: &AtomicUsize) -> Result<TargetReport, String> {
    let deadline = Instant::now() + D_TARGET;
    let mut report = TargetReport::default();
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        let mut socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => { thread::sleep(POLL); continue; }
            Err(error) => return Err(display_error(error)),
        };
        report.connections += 1;
        if report.connections != 1 { return Err("target saw a duplicate connection / outer establish replay".to_owned()); }
        socket.set_read_timeout(Some(OBSERVATION_IO_POLL)).map_err(display_error)?;
        socket.set_write_timeout(Some(D_IO)).map_err(display_error)?;
        if banner { socket.write_all(D_BANNER).map_err(display_error)?; }
        let expected = payload();
        for phase in [&expected[..D_FIRST], &expected[D_FIRST..]] {
            let mut received = vec![0; phase.len()];
            target_read_exact(&mut socket, &mut received, observed, stop, Instant::now() + D_IO)?;
            report.bytes += received.len();
            if received != phase { return Err(format!("target payload differs in phase ending at {}", report.bytes)); }
            socket.write_all(&received).map_err(display_error)?;
        }
        socket.shutdown(Shutdown::Write).map_err(display_error)?;
        report.half_closed = true;
        // Packet-up has no independent uplink FIN. Target-initiated write
        // half-close and the client's natural downlink EOF are the wire claim.
        // Observe the reverse terminal separately, including its cleanup phase;
        // a fixture kill must never masquerade as a protocol half-close.
        loop {
            match socket.read(&mut [0; 1]) {
                Ok(0) => { report.uplink_terminal = "eof"; break; }
                Ok(_) => return Err("target received trailing / duplicate payload".to_owned()),
                Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                    if stop.load(Ordering::Acquire) {
                        report.uplink_terminal = "not-observed-before-target-stop";
                        break;
                    }
                    if Instant::now() >= deadline { return Err("target owner absolute deadline while observing uplink".to_owned()); }
                }
                Err(error) if is_closed_connection(error.kind()) && cleanup_phase.load(Ordering::Acquire) != 0 => {
                    report.uplink_terminal = "reset-during-owned-cleanup";
                    break;
                }
                Err(error) => return Err(format!("target uplink failed before owned cleanup: {error}")),
            }
        }
        report.uplink_terminal_phase = cleanup_phase.load(Ordering::Acquire);
        // Keep accepting until all client and Go owners are gone, so a second
        // establish cannot hide behind dropping the target listener early.
    }
    if Instant::now() >= deadline { return Err("target owner absolute deadline".to_owned()); }
    // Include connects already queued when the stop bit became visible.
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => return Err("duplicate target connection queued at shutdown".to_owned()),
        Err(error) => return Err(display_error(error)),
    }
    if report.connections != 1 || report.bytes != D_BYTES || !report.half_closed {
        return Err(format!("incomplete target: {report:?}"));
    }
    Ok(report)
}

fn target_read_exact(socket: &mut TcpStream, buffer: &mut [u8], observed: &AtomicUsize, stop: &AtomicBool, deadline: Instant) -> Result<(), String> {
    let mut filled = 0;
    while filled != buffer.len() {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline { return Err(format!("target read deadline at {filled}/{}", buffer.len())); }
        match socket.read(&mut buffer[filled..]) {
            Ok(0) => return Err(format!("target early EOF at {filled}/{}", buffer.len())),
            Ok(count) => { filled += count; observed.fetch_add(count, Ordering::AcqRel); }
            Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(error) => return Err(display_error(error)),
        }
    }
    Ok(())
}

// The historical ParentRelay handles one physical connection at a time. H1
// needs concurrent packet-up and stream-down connections. This owner joins
// all of them, with the frozen R2.1 ten-second I/O bound in each direction.
struct Relay {
    address: SocketAddr,
    control: Arc<ParentRelayControl>,
    owner: Option<JoinHandle<Result<ParentRelayReport, String>>>,
}

impl Relay {
    fn spawn(upstream: SocketAddr) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
        listener.set_nonblocking(true).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let control = Arc::new(ParentRelayControl::default());
        let shared = Arc::clone(&control);
        let owner = thread::Builder::new().name("r2-1-duplex-relay".to_owned()).spawn(move || {
            let mut workers = Vec::new();
            let mut accepted = 0;
            let result = (|| {
                while !shared.stop.load(Ordering::Acquire) {
                    let client = match listener.accept() {
                        Ok((socket, _)) => socket,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => { thread::sleep(POLL); continue; }
                        Err(error) => return Err(display_error(error)),
                    };
                    accepted += 1;
                    if accepted > 32 { return Err("duplex relay connection bound".to_owned()); }
                    let server = TcpStream::connect_timeout(&upstream, D_IO).map_err(display_error)?;
                    let generation = shared.drop_generation.load(Ordering::Acquire);
                    let shared = Arc::clone(&shared);
                    workers.push(thread::Builder::new().name("r2-1-duplex-parent".to_owned()).spawn(move || {
                        let result = relay_pair(client, server, &shared, generation);
                        if shared.drop_generation.load(Ordering::Acquire) > generation {
                            shared.dropped_parents.fetch_add(1, Ordering::AcqRel);
                        }
                        result
                    }).map_err(display_error)?);
                }
                Ok(())
            })();
            shared.stop.store(true, Ordering::Release);
            let mut cleanup = Ok(());
            for worker in workers {
                let joined = worker.join().map_err(|_| "duplex relay worker panicked".to_owned()).and_then(std::convert::identity);
                if let Err(error) = joined { cleanup = Err(error); }
            }
            result?;
            cleanup?;
            Ok(ParentRelayReport { accepted_parents: accepted, dropped_parents: shared.dropped_parents.load(Ordering::Acquire) })
        }).map_err(display_error)?;
        Ok(Self { address, control, owner: Some(owner) })
    }

    fn fence(&self) -> Result<(), String> {
        if self.control.drop_generation.fetch_add(1, Ordering::AcqRel) != 0 { return Err("duplicate fence trigger".to_owned()); }
        let deadline = Instant::now() + D_IO;
        while self.control.dropped_parents.load(Ordering::Acquire) == 0 {
            if Instant::now() >= deadline { return Err("no physical TCP parent closed at fence".to_owned()); }
            thread::sleep(POLL);
        }
        Ok(())
    }

    fn shutdown(mut self) -> Result<ParentRelayReport, String> {
        self.control.stop.store(true, Ordering::Release);
        self.owner.take().ok_or("relay already joined")?.join().map_err(|_| "relay owner panicked".to_owned())?
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.control.stop.store(true, Ordering::Release);
        if let Some(owner) = self.owner.take() { let _ = owner.join(); }
    }
}

fn relay_pair(client: TcpStream, server: TcpStream, control: &ParentRelayControl, generation: usize) -> Result<(), String> {
    let client_reader = client.try_clone().map_err(display_error)?;
    let server_reader = server.try_clone().map_err(display_error)?;
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let uplink = scope.spawn(|| relay_direction(client_reader, server, control, generation, &done));
        let downlink = scope.spawn(|| relay_direction(server_reader, client, control, generation, &done));
        // Join both even when one direction fails.
        let up = uplink.join().map_err(|_| "relay uplink panicked".to_owned());
        let down = downlink.join().map_err(|_| "relay downlink panicked".to_owned());
        up??;
        down??;
        Ok(())
    })
}

fn relay_direction(mut reader: TcpStream, mut writer: TcpStream, control: &ParentRelayControl, generation: usize, done: &AtomicBool) -> Result<(), String> {
    let result = (|| {
        reader.set_read_timeout(Some(OBSERVATION_IO_POLL)).map_err(display_error)?;
        writer.set_write_timeout(Some(D_IO)).map_err(display_error)?;
        let mut buffer = [0; 16384];
        while !parent_relay_should_stop(control, generation, done) {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if let Err(error) = writer.write_all(&buffer[..count]) {
                        if is_closed_connection(error.kind()) { break; }
                        return Err(display_error(error));
                    }
                }
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
                Err(error) if is_closed_connection(error.kind()) => break,
                Err(error) => return Err(display_error(error)),
            }
        }
        Ok(())
    })();
    close_parent_direction(&reader, &writer, done);
    result
}

fn payload() -> Vec<u8> {
    (0..D_BYTES).map(|index| u8::try_from((index * 31 + 7) % 256).expect("modulo byte")).collect()
}

fn exchange(case: Case, socks: SocketAddr, target: &Target, endpoint: &Endpoint, relay: Option<&Relay>) -> Result<String, String> {
    let mut socket = TcpStream::connect_timeout(&socks, D_IO).map_err(display_error)?;
    socket.set_read_timeout(Some(D_IO)).map_err(display_error)?;
    socket.set_write_timeout(Some(D_IO)).map_err(display_error)?;
    let payload = payload();
    let request = socks_connect_request(target.address);
    let started = Instant::now();
    if case.pipelined {
        socket.write_all(&[request.as_slice(), &payload[..D_FIRST]].concat()).map_err(display_error)?;
    } else {
        socket.write_all(&request).map_err(display_error)?;
    }
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] { return Err(format!("SOCKS method: {method:?}")); }
    let mut success = [0; 10];
    socket.read_exact(&mut success).map_err(display_error)?;
    if success[..4] != [5, 0, 0, 1] { return Err(format!("SOCKS did not succeed: {success:?}")); }
    let success_us = started.elapsed().as_micros();
    let bytes_at_success = target.bytes.load(Ordering::Acquire);
    if !case.pipelined {
        if bytes_at_success != 0 { return Err(format!("target received {bytes_at_success} before waiting client sent any application bytes")); }
        socket.write_all(&payload[..D_FIRST]).map_err(display_error)?;
    }
    let first = [if case.banner { D_BANNER } else { &[] }, &payload[..D_FIRST]].concat();
    let mut received = vec![0; first.len()];
    socket.read_exact(&mut received).map_err(display_error)?;
    if received != first { return Err("phase 1 / banner mismatch, or duplicate SOCKS reply".to_owned()); }
    if case.fenced {
        if let Some(relay) = relay { relay.fence()?; } else { endpoint.fence()?; }
    }
    socket.write_all(&payload[D_FIRST..]).map_err(display_error)?;
    let mut received = vec![0; D_BYTES - D_FIRST];
    socket.read_exact(&mut received).map_err(display_error)?;
    if received != payload[D_FIRST..] { return Err("phase 2 echo differs / duplicated bytes after parent loss".to_owned()); }
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Ok(_) => return Err("downlink trailing bytes / duplicate SOCKS reply".to_owned()),
        Err(error) => return Err(format!("downlink failed to end normally: {error}")),
    }
    socket.shutdown(Shutdown::Write).map_err(display_error)?;
    Ok(format!("success_us={success_us}|target_bytes_at_success={bytes_at_success}|application_up={D_BYTES}|application_down={D_BYTES}|banner_bytes={}|target_half_close_observed=true|socks_success_count=1", if case.banner { D_BANNER.len() } else { 0 }))
}

fn run_case(case: Case, binary: &Path, certs: &Path, directory: &Path) -> Result<(), String> {
    let peer = GoPeer::spawn(case, binary, certs, directory)?;
    let relay = if case.transport.is_udp() { None } else { Some(Relay::spawn(peer.address)?) };
    let physical = relay.as_ref().map_or(peer.address, |relay| relay.address);
    let endpoint = Arc::new(Endpoint::spawn(case, physical, certs)?);
    let calls = Arc::new(AtomicUsize::new(0));
    let prefix = Arc::new(AtomicUsize::new(0));
    let dispatch_error = Arc::new(Mutex::new(None));
    let socks = start_socks(Arc::clone(&endpoint), Arc::clone(&calls), Arc::clone(&prefix), Arc::clone(&dispatch_error))?;
    let socks_addr = socks.local_addr();
    let target = Target::spawn(case.banner)?;
    let target_addr = target.address;
    let exchange = exchange(case, socks_addr, &target, &endpoint, relay.as_ref());
    let natural_completion = if exchange.is_ok() {
        wait_socks_completion(&socks)
    } else { Err("exchange failed before natural completion".to_owned()) };
    // Complete all independent cleanup and preserve it even when exchange fails.
    target.cleanup_phase.store(1, Ordering::Release);
    let socks_report = socks.shutdown();
    let endpoint_report = endpoint.shutdown();
    let relay_addr = relay.as_ref().map(|relay| relay.address);
    let relay_report = relay.map(Relay::shutdown).transpose();
    target.cleanup_phase.store(2, Ordering::Release);
    let peer_report = peer.shutdown();
    let target_report = target.shutdown();
    let rebind = (|| {
        assert_rebind(socks_addr, "Rust SOCKS")?;
        assert_rebind(target_addr, "duplex target")?;
        if let Some(address) = relay_addr { assert_rebind(address, "TCP parent relay")?; }
        Ok::<(), String>(())
    })();
    let detail = format!("case={}\nexchange={exchange:?}\nnatural_completion={natural_completion:?}\nsocks={socks_report:?}\nendpoint={endpoint_report:?}\nrelay={relay_report:?}\ngo={peer_report:?}\ntarget={target_report:?}\nuplink_terminal_phases=0:before-cleanup,1:client-endpoint-relay-cleanup,2:Go-controlled-termination\nuplink_fin_available=false; packet-up has no independent uplink FIN\nrebind={rebind:?}\ndispatch_calls={}\npipelined_prefix={}\ndispatch_error={:?}\nfenced_scope=physical-parent-loss-and-legacy-resume; typed offer/attempt compatibility is covered separately\n",
        case.label(), calls.load(Ordering::Acquire), prefix.load(Ordering::Acquire),
        dispatch_error.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    fs::write(directory.join("terminal.txt"), &detail).map_err(display_error)?;
    let exchange = exchange?;
    natural_completion?;
    endpoint_report?;
    peer_report?;
    let target_report = target_report?;
    rebind?;
    let counts = socks_report.report();
    if socks_report.termination() != SocksListenerTermination::ShutdownRequested || socks_report.shutdown_bound_exceeded()
        || counts.accepted() != 1 || counts.completed() != 1 || counts.active() != 0 || counts.pending() != 0
        || counts.failed() != 0 || counts.panicked() != 0 || counts.cancelled() != 0
        || calls.load(Ordering::Acquire) != 1 || (case.pipelined && prefix.load(Ordering::Acquire) == 0) {
        return Err(format!("SOCKS / unique dispatch evidence failed: {detail}"));
    }
    if let Some(report) = relay_report?
        && (report.accepted_parents == 0
            || (case.fenced
                && (report.dropped_parents == 0
                    || report.accepted_parents <= report.dropped_parents)))
    {
        return Err(format!("TCP parent loss / recovery not observed: {report:?}"));
    }
    println!("GO_DUPLEX|case={}|{exchange}|dispatch_calls=1|target_connections={}|target_payload_copies=1|target_uplink_terminal={}|target_uplink_terminal_phase={}|uplink_fin_available=false|socks_active=0|socks_pending=0|owned_go_remaining=0|tcp_rebind=true|status=pass", case.label(), target_report.connections, target_report.uplink_terminal, target_report.uplink_terminal_phase);
    Ok(())
}

fn wait_socks_completion(socks: &SocksListenerService) -> Result<(), String> {
    let deadline = Instant::now() + D_IO;
    loop {
        let report = socks.report();
        if report.active() == 0 && report.pending() == 0 && report.completed() == 1 { return Ok(()); }
        if report.failed() != 0 || report.cancelled() != 0 || report.panicked() != 0 {
            return Err(format!("SOCKS natural completion failed: {report:?}"));
        }
        if Instant::now() >= deadline { return Err(format!("SOCKS natural completion deadline: {report:?}")); }
        thread::sleep(POLL);
    }
}

fn udp_rebind(address: SocketAddr, owner: &str) -> Result<(), String> {
    UdpSocket::bind(address).map(drop).map_err(|error| format!("{owner} UDP {address} not released: {error}"))
}
