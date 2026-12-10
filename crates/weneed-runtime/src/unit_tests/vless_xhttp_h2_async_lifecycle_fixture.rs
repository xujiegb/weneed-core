// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real configuration-driven Reality/H2 fixture with target TCP EOF barriers.
use super::*;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Condvar;
use std::thread::{self, JoinHandle as ThreadHandle};

use crate::{
    AllowAllSocketPolicy, ConfigDrivenNetworkBuildFailure, ConfigDrivenNetworkDependencies,
    ConfigDrivenRealityH2Policy, ConfigDrivenRealityH2RunReport, ConfigDrivenRealityH2Runtime,
    ConfigDrivenResolver, ConfigDrivenTcpDialer, PlatformNetworkCoverage,
    RealityClientDeadlinePolicy, RealityServerExecutionLimits, RealityXhttpH2EndpointPolicy,
};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{RealityTargetPlan, parse_core_config_json, parse_outbound_handler_json};
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver,
};

pub(super) const POLL: Duration = Duration::from_millis(10);
pub(super) const IO: Duration = Duration::from_secs(15);
pub(super) const OBSERVE: Duration = Duration::from_secs(3);
const CAPACITY: usize = 2048;
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
pub(super) const NAME: &str = "www.microsoft.com";
pub(super) const PRIVATE: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
pub(super) const PUBLIC: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";
pub(super) const SHORT: &str = "1020304050607080";
const CERT: &[u8] = include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");

pub(super) fn fail(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
pub(super) fn require(value: bool, message: &str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::other(message.to_owned()))
    }
}

#[derive(Default)]
pub(super) struct Gate {
    released: Mutex<bool>,
    changed: Condvar,
    pub(super) expired: AtomicBool,
}
impl Gate {
    pub(super) fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
    pub(super) fn wait(&self) {
        let deadline = Instant::now() + IO;
        let mut released = self.released.lock().unwrap();
        while !*released {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.expired.store(true, Ordering::Release);
                return;
            }
            released = self.changed.wait_timeout(released, remaining).unwrap().0;
        }
    }
}

pub(super) struct Worker<T> {
    stop: CancellationToken,
    thread: Option<ThreadHandle<T>>,
}
impl<T: Send + 'static> Worker<T> {
    fn spawn(run: impl FnOnce(CancellationToken) -> T + Send + 'static) -> Self {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        Self {
            stop,
            thread: Some(thread::spawn(move || run(worker_stop))),
        }
    }
    pub(super) fn join(&mut self) -> T {
        self.stop.cancel();
        self.thread.take().unwrap().join().unwrap()
    }
}
impl<T> Drop for Worker<T> {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
pub(super) fn listener() -> io::Result<TcpListener> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
fn accept(listener: &TcpListener, stop: &CancellationToken) -> io::Result<Option<TcpStream>> {
    loop {
        if stop.is_cancelled() {
            return Ok(None);
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(IO))?;
                socket.set_write_timeout(Some(IO))?;
                return Ok(Some(socket));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(error),
        }
    }
}
pub(super) fn observation(listener: TcpListener) -> Worker<io::Result<usize>> {
    Worker::spawn(move |stop| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(fail)?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .map_err(fail)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let mut count = 0;
        while let Some(mut socket) = accept(&listener, &stop)? {
            let mut tls = ServerConnection::new(Arc::clone(&config)).map_err(fail)?;
            while !tls.wants_write() {
                if tls.read_tls(&mut socket)? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                tls.process_new_packets().map_err(fail)?;
            }
            while tls.wants_write() {
                if tls.write_tls(&mut socket)? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            socket.flush()?;
            let mut tail = [0u8; 256];
            loop {
                match socket.read(&mut tail) {
                    Ok(0) => break,
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                    Err(error) => return Err(error),
                }
            }
            count += 1;
        }
        Ok(count)
    })
}

pub(super) fn observation_with_config(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> Worker<io::Result<usize>> {
    Worker::spawn(move |stop| {
        let mut count = 0;
        while let Some(mut socket) = accept(&listener, &stop)? {
            let mut tls = ServerConnection::new(config.clone()).map_err(fail)?;
            while !tls.wants_write() {
                if tls.read_tls(&mut socket)? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                tls.process_new_packets().map_err(fail)?;
            }
            while tls.wants_write() {
                if tls.write_tls(&mut socket)? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            socket.flush()?;
            let mut tail = [0u8; 256];
            loop {
                match socket.read(&mut tail) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                    Err(error) => return Err(error),
                }
            }
            count += 1;
        }
        Ok(count)
    })
}

#[derive(Clone, Default)]
struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "lifecycle fixture permits literal IPv4 only",
        ))
    }
}
impl ConfigDrivenResolver for NoDns {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {}
}
struct TargetDialer {
    address: SocketAddr,
    additional_targets: Vec<SocketAddr>,
    stop: CancellationToken,
    platform: PlatformNetwork,
    round_deadline: Instant,
    hold: Option<Arc<TargetDialHold>>,
}
impl Dialer for TargetDialer {
    type Connection = TcpStream;
    fn dial(&self, destination: &RoutingDestination) -> Result<TcpStream, DialError> {
        let address = std::iter::once(&self.address)
            .chain(&self.additional_targets)
            .find(|address| {
                destination.host() == &Host::Ip(address.ip())
                    && destination.port() == address.port()
            })
            .copied();
        if self.stop.is_cancelled() || destination.network() != Network::Tcp || address.is_none() {
            return Err(DialError::new("fixture target rejected"));
        }
        let deadline = (Instant::now() + IO).min(self.round_deadline);
        if let Some(hold) = &self.hold {
            return hold.enter_and_wait(deadline).and_then(|()| {
                Err(DialError::new(
                    "fixture held target dial released without connecting",
                ))
            });
        }
        let socket = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                address.expect("destination matched an explicitly registered fixture target"),
                None,
                deadline,
                POLL,
                &self.stop,
            )
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_nodelay(false)
            .map_err(|error| DialError::new(error.to_string()))?;
        Ok(socket)
    }
}
impl ConfigDrivenTcpDialer for TargetDialer {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {
        self.stop.cancel();
        if let Some(hold) = &self.hold {
            hold.release(false);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct TargetDialHoldSnapshot {
    pub(super) entered: Option<Instant>,
    pub(super) released: Option<(Instant, bool)>,
    pub(super) finished: Option<Instant>,
    pub(super) timed_out: bool,
    pub(super) duplicate_entry: bool,
}

#[derive(Default)]
pub(super) struct TargetDialHold {
    state: Mutex<TargetDialHoldSnapshot>,
    changed: Condvar,
}

impl TargetDialHold {
    pub(super) fn snapshot(&self) -> TargetDialHoldSnapshot {
        self.state.lock().unwrap().clone()
    }
    pub(super) fn release(&self, local_proof: bool) {
        let mut state = self.state.lock().unwrap();
        state.released.get_or_insert((Instant::now(), local_proof));
        drop(state);
        self.changed.notify_all();
    }
    pub(super) fn wait_entered(&self, deadline: Instant) -> io::Result<Instant> {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(at) = state.entered {
                require(
                    at <= deadline && !state.duplicate_entry,
                    "invalid held target entry",
                )?;
                return Ok(at);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            require(
                !remaining.is_zero(),
                "original held target entry deadline expired",
            )?;
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
    }
    fn enter_and_wait(&self, deadline: Instant) -> Result<(), DialError> {
        let mut state = self.state.lock().unwrap();
        if state.entered.is_some() {
            state.duplicate_entry = true;
            self.changed.notify_all();
            return Err(DialError::new("duplicate held target dial"));
        }
        state.entered = Some(Instant::now());
        self.changed.notify_all();
        while state.released.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.timed_out = true;
                state.finished = Some(Instant::now());
                return Err(DialError::new("original held target IO deadline expired"));
            }
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
        state.finished = Some(Instant::now());
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct TargetState {
    eof: Mutex<BTreeMap<u8, Vec<u8>>>,
    changed: Notify,
    pub(super) gates: [Arc<Gate>; 2],
    core_observation: Mutex<Option<CoreTargetObservation>>,
}
impl TargetState {
    pub(super) fn core_observation(&self) -> Option<CoreTargetObservation> {
        self.core_observation.lock().unwrap().clone()
    }

    pub(super) fn release_all(&self) {
        for gate in &self.gates {
            gate.release();
        }
    }
    pub(super) async fn wait_eof(&self, tag: u8) -> io::Result<Vec<u8>> {
        tokio::time::timeout(IO, async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if let Some(bytes) = self.eof.lock().unwrap().get(&tag).cloned() {
                    return bytes;
                }
                changed.await;
            }
        })
        .await
        .map_err(fail)
    }
}
fn target(
    listener: TcpListener,
    state: Arc<TargetState>,
    behavior: TargetBehavior,
) -> Worker<io::Result<usize>> {
    Worker::spawn(move |stop| {
        let mut workers = Vec::new();
        while let Some(mut socket) = accept(&listener, &stop)? {
            let state = Arc::clone(&state);
            workers.push(thread::spawn(move || -> io::Result<()> {
                if let TargetBehavior::Core { packet, banner } = behavior {
                    return core_target_exchange(&mut socket, &state, packet, banner);
                }
                let TargetBehavior::Lifecycle { tails } = behavior else {
                    unreachable!()
                };
                let mut bytes = Vec::new();
                let mut buffer = [0u8; 64];
                loop {
                    let count = socket.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buffer[..count]);
                    require(bytes.len() <= 128, "unexpected target payload/replay")?;
                }
                if tails {
                    let tag = *bytes.first().ok_or_else(|| fail("missing target tag"))?;
                    let index = match tag {
                        b'A' => 0,
                        b'B' => 1,
                        _ => return Err(fail("bad target tag")),
                    };
                    state.eof.lock().unwrap().insert(tag, bytes);
                    state.changed.notify_waiters();
                    state.gates[index].wait();
                    require(
                        !state.gates[index].expired.load(Ordering::Acquire),
                        "target release gate expired",
                    )?;
                    socket.write_all(if tag == b'A' {
                        b"tail-A-after-TCP-EOF"
                    } else {
                        b"tail-B-after-TCP-EOF"
                    })?;
                    socket.shutdown(Shutdown::Write)?;
                }
                Ok(())
            }));
        }
        let count = workers.len();
        let mut errors = Vec::new();
        for worker in workers {
            if let Err(error) = worker
                .join()
                .map_err(|_| fail("target owner panicked"))
                .and_then(|result| result)
            {
                errors.push(error.to_string());
            }
        }
        require(errors.is_empty(), &format!("target errors: {errors:?}"))?;
        Ok(count)
    })
}

pub(super) struct Fixture {
    pub(super) mode: &'static str,
    pub(super) target_address: SocketAddr,
    pub(super) target_state: Arc<TargetState>,
    server: Option<ConfigDrivenRealityH2Runtime>,
    observation: Worker<io::Result<usize>>,
    targets: Option<Worker<io::Result<usize>>>,
}
#[derive(Debug)]
pub(super) struct FixtureReport {
    pub(super) targets: usize,
    pub(super) observations: usize,
    pub(super) server: ConfigDrivenRealityH2RunReport,
}
impl Fixture {
    pub(super) fn start_remote54(
        mode: &'static str,
        address: SocketAddr,
        path: &str,
    ) -> io::Result<Self> {
        Self::start_with_behavior_and_hold_at_path(
            mode,
            TargetBehavior::External(address),
            None,
            Some(path),
            Vec::new(),
        )
    }
    pub(super) fn remote54_server_address(&self) -> SocketAddr {
        self.server.as_ref().unwrap().local_addr()
    }

    pub(super) fn start_complete_response63(address: SocketAddr, path: &str) -> io::Result<Self> {
        Self::start_with_behavior_and_hold_at_path(
            "stream-one",
            TargetBehavior::External(address),
            None,
            Some(path),
            Vec::new(),
        )
    }
    pub(super) fn start(mode: &'static str, tails: bool) -> io::Result<Self> {
        Self::start_with_behavior(mode, TargetBehavior::Lifecycle { tails })
    }
    pub(super) fn start_external_target(
        mode: &'static str,
        address: SocketAddr,
    ) -> io::Result<Self> {
        Self::start_with_behavior(mode, TargetBehavior::External(address))
    }
    pub(super) fn start_external_targets(
        mode: &'static str,
        addresses: &[SocketAddr],
    ) -> io::Result<Self> {
        if !(1..=3).contains(&addresses.len())
            || addresses.iter().any(|address| {
                !address.is_ipv4() || !address.ip().is_loopback() || address.port() == 0
            })
        {
            return Err(fail(
                "one to three explicit loopback fixture targets required",
            ));
        }
        Self::start_with_behavior_and_hold_at_path(
            mode,
            TargetBehavior::External(addresses[0]),
            None,
            None,
            addresses[1..].to_vec(),
        )
    }
    pub(super) fn start_held_target(
        mode: &'static str,
        address: SocketAddr,
        hold: Arc<TargetDialHold>,
    ) -> io::Result<Self> {
        Self::start_with_behavior_and_hold(mode, TargetBehavior::External(address), Some(hold))
    }
    pub(super) fn start_core_exchange(mode: &'static str, banner: bool) -> io::Result<Self> {
        Self::start_with_behavior(
            mode,
            TargetBehavior::Core {
                packet: mode == "packet-up",
                banner,
            },
        )
    }
    pub(super) fn core_config(&self, socks: SocketAddr, auth: CoreAuth, routes: bool) -> String {
        core_config_json(
            self.mode,
            socks,
            self.server.as_ref().unwrap().local_addr(),
            auth,
            routes,
        )
    }
    fn start_with_behavior(mode: &'static str, behavior: TargetBehavior) -> io::Result<Self> {
        Self::start_with_behavior_and_hold(mode, behavior, None)
    }
    fn start_with_behavior_and_hold(
        mode: &'static str,
        behavior: TargetBehavior,
        hold: Option<Arc<TargetDialHold>>,
    ) -> io::Result<Self> {
        Self::start_with_behavior_and_hold_at_path(mode, behavior, hold, None, Vec::new())
    }
    fn start_with_behavior_and_hold_at_path(
        mode: &'static str,
        behavior: TargetBehavior,
        hold: Option<Arc<TargetDialHold>>,
        path: Option<&str>,
        additional_targets: Vec<SocketAddr>,
    ) -> io::Result<Self> {
        let observed = listener()?;
        let observation_address = observed.local_addr()?;
        let observation = observation(observed);
        let target_state = Arc::new(TargetState::default());
        let (target_address, targets) = if let TargetBehavior::External(address) = behavior {
            (address, None)
        } else {
            let target_listener = listener()?;
            let address = target_listener.local_addr()?;
            (
                address,
                Some(target(target_listener, Arc::clone(&target_state), behavior)),
            )
        };
        let reservation = listener()?;
        let port = reservation.local_addr()?.port();
        let json = format!(
            r#"{{"inbounds":[{{"tag":"h2-lifecycle","listen":"127.0.0.1","port":{port},"protocol":"vless","settings":{{"clients":[{{"id":"{UUID}","flow":""}}],"decryption":"none"}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"target":"{observation_address}","serverNames":["{NAME}"],"privateKey":"{PRIVATE}","shortIds":["{SHORT}"]}},"xhttpSettings":{{"host":"{NAME}","path":"/xhttp/","mode":"{mode}","xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20}}}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}],"routing":{{"domainStrategy":"AsIs","rules":[{{"type":"field","network":"tcp","outboundTag":"direct"}}]}}}}"#
        );
        let json = if let Some(path) = path {
            json.replace("/xhttp/", path)
        } else {
            json
        };
        let plan = parse_core_config_json(&json).map_err(fail)?;
        let round_deadline = Instant::now() + Duration::from_mins(3);
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        let policy = ConfigDrivenRealityH2Policy::new(
            RealityServerExecutionLimits::new(CAPACITY, CAPACITY, POLL).map_err(fail)?,
            RealityXhttpH2EndpointPolicy::new(CAPACITY, CAPACITY, POLL, OBSERVE).map_err(fail)?,
        );
        drop(reservation);
        let server = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            move |_: &RealityTargetPlan| {
                Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                    observation_address,
                    NoDns,
                    TargetDialer {
                        address: target_address,
                        additional_targets,
                        stop: CancellationToken::new(),
                        platform,
                        round_deadline,
                        hold,
                    },
                    FirstAddress,
                ))
            },
            policy,
        )
        .map_err(fail)?;
        Ok(Self {
            mode,
            target_address,
            target_state,
            server: Some(server),
            observation,
            targets,
        })
    }
    pub(super) fn endpoint(
        &self,
        driver: &VlessXhttpH2AsyncDriver,
    ) -> io::Result<VlessXhttpH2AsyncClientEndpoint> {
        let address = self.server.as_ref().unwrap().local_addr();
        let json = outbound_json(self.mode, address);
        let outbound = parse_outbound_handler_json(&json).map_err(fail)?;
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
        );
        let client = core_security()?;
        VlessXhttpClientEndpointPlan::from_outbound(&outbound, platform, client.endpoint_policy())
            .map_err(fail)?
            .spawn_async_h2(
                driver,
                address,
                client.client_version(),
                Arc::clone(client.crypto_provider()),
                Arc::clone(client.fallback_verifier()),
            )
            .map_err(fail)
    }
    pub(super) fn start_control_transport(path: &str) -> io::Result<Self> {
        // No target dial is used by these exact H2 transport fixture requests.
        Self::start_with_behavior_and_hold_at_path(
            "packet-up",
            TargetBehavior::External("127.0.0.1:9".parse().expect("literal fixture address")),
            None,
            Some(path),
            Vec::new(),
        )
    }
    pub(super) fn control_connector(
        &self,
    ) -> io::Result<(Arc<crate::RealityClientConnector>, SocketAddr)> {
        let plan = weneed_config_adapter::parse_reality_json(&format!(
            r#"{{"fingerprint":"chrome","serverName":"{NAME}","publicKey":"{PUBLIC}","shortId":"{SHORT}"}}"#
        )).map_err(fail)?;
        let weneed_config_adapter::RealityPlan::Client(plan) = plan else {
            return Err(fail("client Reality plan required"));
        };
        let security = core_security()?;
        let connector = crate::RealityClientConnector::from_plan_with_platform(
            &plan,
            security.client_version(),
            Arc::clone(security.crypto_provider()),
            Arc::clone(security.fallback_verifier()),
            security.endpoint_policy().reality(),
            core_platform(false),
        )
        .map_err(fail)?;
        Ok((
            Arc::new(connector),
            self.server.as_ref().unwrap().local_addr(),
        ))
    }
    pub(super) fn destination(&self) -> RoutingDestination {
        RoutingDestination::new(
            Network::Tcp,
            Host::Ip(self.target_address.ip()),
            self.target_address.port(),
        )
    }
    pub(super) fn driver() -> io::Result<VlessXhttpH2AsyncDriver> {
        VlessXhttpH2AsyncDriver::new(CAPACITY, Duration::from_secs(5))
    }
    pub(super) fn finish(mut self) -> io::Result<FixtureReport> {
        self.stop_join()
    }
    fn stop_join(&mut self) -> io::Result<FixtureReport> {
        self.target_state.release_all();
        let server = self.server.take().unwrap().shutdown();
        let targets = self.targets.as_mut().map_or(Ok(0), Worker::join);
        let observations = self.observation.join();
        Ok(FixtureReport {
            server: server.map_err(fail)?,
            targets: targets?,
            observations: observations?,
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.server.is_some() {
            let _ = self.stop_join();
        }
    }
}

pub(super) async fn streaming(
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    destination: &RoutingDestination,
) -> io::Result<(
    VlessXhttpH2AsyncReadHalf,
    VlessXhttpH2AsyncStreamingWriteHalf,
)> {
    match endpoint
        .begin(destination, Instant::now() + IO, &CancellationToken::new())
        .await
        .map_err(fail)?
        .wait_response()
        .await
        .map_err(fail)?
    {
        UploadReadyVlessXhttpH2AsyncSession::Streaming { reader, writer } => Ok((reader, writer)),
        UploadReadyVlessXhttpH2AsyncSession::Packet { .. } => Err(fail("expected streaming mode")),
    }
}
pub(super) async fn read_tail(reader: &mut VlessXhttpH2AsyncReadHalf) -> io::Result<Vec<u8>> {
    tokio::time::timeout(IO, async {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 64];
        loop {
            let count = reader.read(&mut buffer).await?;
            if count == 0 {
                return Ok(bytes);
            }
            bytes.extend_from_slice(&buffer[..count]);
            require(bytes.len() <= 128, "unexpected tail/replay")?;
        }
    })
    .await
    .map_err(fail)?
}

pub(super) fn outbound_json(mode: &str, address: SocketAddr) -> String {
    format!(
        r#"{{"protocol":"vless","settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none","flow":""}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"fingerprint":"chrome","serverName":"{NAME}","publicKey":"{PUBLIC}","shortId":"{SHORT}"}},"xhttpSettings":{{"host":"{NAME}","path":"/xhttp/","mode":"{mode}","xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20}}}}}}"#,
        address.ip(),
        address.port()
    )
}

pub(super) fn core_security() -> io::Result<crate::CoreVlessClientConfig> {
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        POLL,
    )
    .map_err(fail)?;
    let policy = VlessXhttpClientEndpointPolicy::new(
        reality,
        Duration::from_secs(8),
        POLL,
        Duration::from_secs(5),
    )
    .map_err(fail)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(fail)?;
    Ok(crate::CoreVlessClientConfig::new(
        policy,
        [26, 6, 27],
        provider,
        verifier,
    ))
}

pub(super) const CORE_UPLINK: &[u8] = b"core05-uplink";
pub(super) const CORE_DOWNLINK: &[u8] = b"core05-downlink";
pub(super) const CORE_BANNER: &[u8] = b"core05-ready";

#[derive(Clone, Copy)]
enum TargetBehavior {
    External(SocketAddr),
    Lifecycle { tails: bool },
    Core { packet: bool, banner: bool },
}

#[derive(Clone, Debug)]
pub(super) struct CoreTargetObservation {
    pub(super) received: Vec<u8>,
    pub(super) sent_bytes: usize,
    pub(super) target_eof: bool,
    pub(super) banner_before_uplink: bool,
    pub(super) tail_after_uplink_eof: bool,
}

fn core_target_exchange(
    socket: &mut TcpStream,
    state: &TargetState,
    packet: bool,
    banner: bool,
) -> io::Result<()> {
    if banner {
        socket.write_all(CORE_BANNER)?;
        socket.flush()?;
    }
    let mut received = vec![0; CORE_UPLINK.len()];
    socket.read_exact(&mut received)?;
    require(received == CORE_UPLINK, "Core target received wrong bytes")?;
    let read_eof = |socket: &mut TcpStream| -> io::Result<()> {
        let mut extra = [0_u8; 1];
        require(
            socket.read(&mut extra)? == 0,
            "Core target received a duplicate/excess payload",
        )
    };
    if !packet {
        read_eof(socket)?;
    }
    // Packet cannot require an independent FIN before producing its response.
    // Streaming deliberately proves the TCP tail is available after upload EOF.
    socket.write_all(CORE_DOWNLINK)?;
    socket.flush()?;
    socket.shutdown(Shutdown::Write)?;
    if packet {
        read_eof(socket)?;
    }
    let mut observation = state.core_observation.lock().unwrap();
    require(observation.is_none(), "unexpected second target connection")?;
    *observation = Some(CoreTargetObservation {
        received,
        sent_bytes: CORE_DOWNLINK.len() + if banner { CORE_BANNER.len() } else { 0 },
        target_eof: true,
        banner_before_uplink: banner,
        tail_after_uplink_eof: !packet,
    });
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CoreAuth {
    NoAuth,
    Password,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CoreBuilder {
    Injected,
    Configured,
}

pub(super) fn core_config_json(
    mode: &str,
    socks: SocketAddr,
    server: SocketAddr,
    auth: CoreAuth,
    routes: bool,
) -> String {
    let settings = match auth {
        CoreAuth::NoAuth => r#"{"auth":"noauth","udp":false}"#,
        CoreAuth::Password => {
            r#"{"auth":"password","accounts":[{"user":"user","pass":"secret"}],"udp":false}"#
        }
    };
    let raw = outbound_json(mode, server);
    let outbound = format!(
        "{{\"tag\":\"proxy\",{}",
        raw.strip_prefix('{').expect("known outbound object")
    );
    let blackhole = if routes {
        r#",{"protocol":"blackhole","tag":"blocked","settings":{}}"#
    } else {
        ""
    };
    let routing = if routes {
        r#", "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["127.0.0.2/32"],"outboundTag":"blocked"},{"type":"field","network":"tcp","outboundTag":"proxy"}]}"#
    } else {
        ""
    };
    format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"core05-socks","listen":"{}","port":{},"settings":{settings}}}],"outbounds":[{outbound}{blackhole}]{routing}}}"#,
        socks.ip(),
        socks.port()
    )
}

pub(super) fn core_policy() -> io::Result<crate::CoreHostPolicy> {
    // Exactly the already-used C1 Core policy; no new product deadline.
    let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(3), POLL).map_err(fail)?;
    let session = crate::SocksSessionPolicy::new(handshake, IO, POLL).map_err(fail)?;
    let listener =
        crate::SocksListenerPolicy::new(CAPACITY, CAPACITY, POLL, Duration::from_secs(5), session)
            .map_err(fail)?;
    crate::CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(8)).map_err(fail)
}

pub(super) fn core_platform(all: bool) -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        if all {
            PlatformNetworkCoverage::all()
        } else {
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp)
        },
    )
}

struct CoreCountResolver(Arc<AtomicUsize>);
impl Resolver for CoreCountResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Err(ResolveError::failed(
            "Core05 must not resolve literal/rejected destinations",
        ))
    }
}

pub(super) fn prepare_core(
    config: weneed_config_adapter::CoreConfigPlan,
    builder: CoreBuilder,
    network: PlatformNetwork,
    calls: Arc<AtomicUsize>,
) -> Result<crate::PreparedCorePlan, crate::CorePrepareError> {
    let policy = core_policy().expect("existing Core policy");
    let client = core_security().expect("existing security policy");
    match builder {
        CoreBuilder::Injected => crate::CoreInstanceBuilder::new(
            config,
            CoreCountResolver(calls),
            FirstAddress,
            network,
            policy,
        )
        .with_vless_client(client)
        .with_socks_execution_mode(crate::CoreSocksExecutionMode::NativeH2Experimental)
        .prepare(),
        CoreBuilder::Configured => {
            crate::ConfiguredCoreInstanceBuilder::new(config, FirstAddress, network, policy)
                .with_vless_client(client)
                .with_socks_execution_mode(crate::CoreSocksExecutionMode::NativeH2Experimental)
                .prepare()
        }
    }
}

pub(super) struct StartedCore {
    pub(super) core: crate::CoreInstance,
    pub(super) control: crate::CoreControl,
    pub(super) address: SocketAddr,
    pub(super) network: PlatformNetwork,
    pub(super) resolver_calls: Arc<AtomicUsize>,
}

pub(super) fn start_core(
    json: &str,
    reservation: TcpListener,
    builder: CoreBuilder,
) -> io::Result<StartedCore> {
    let address = reservation.local_addr()?;
    let config = parse_core_config_json(json)
        .map_err(|error| fail(format!("fixture JSON/parser setup failed: {error}")))?;
    let network = core_platform(false);
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let prepared = prepare_core(
        config,
        builder,
        network.clone(),
        Arc::clone(&resolver_calls),
    )
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    Ok(StartedCore {
        core,
        control,
        address,
        network,
        resolver_calls,
    })
}

pub(super) fn test_encryption() -> String {
    // The registered synthetic X25519 public key is used only to parse a valid
    // Encryption plan that Native must reject; no encryption session is run.
    format!("mlkem768x25519plus.random.1rtt.100-35-35.{PUBLIC}")
}

pub(super) fn prepare_remote54(
    config: weneed_config_adapter::CoreConfigPlan,
    network: PlatformNetwork,
    calls: Arc<AtomicUsize>,
    registry: Arc<crate::h2_recovery_probe40::Registry>,
) -> Result<crate::PreparedCorePlan, crate::CorePrepareError> {
    let mut security = core_security().expect("existing security");
    security.recovery40 = Some(registry);
    crate::CoreInstanceBuilder::new(
        config,
        CoreCountResolver(calls),
        FirstAddress,
        network,
        core_policy().expect("existing policy"),
    )
    .with_vless_client(security)
    .with_socks_execution_mode(crate::CoreSocksExecutionMode::NativeH2Experimental)
    .prepare()
}

pub(super) fn prepare_packet_submission_core(
    config: weneed_config_adapter::CoreConfigPlan,
    network: PlatformNetwork,
    calls: Arc<AtomicUsize>,
    registry: Arc<crate::h2_recovery_probe40::Registry>,
    qualification: crate::H2AckQualification,
) -> Result<crate::PreparedCorePlan, crate::CorePrepareError> {
    let mut security = core_security().expect("existing security")
        .with_h2_ack_qualification(qualification);
    security.recovery40 = Some(registry);
    crate::CoreInstanceBuilder::new(
        config, CoreCountResolver(calls), FirstAddress, network,
        core_policy().expect("existing policy"),
    )
    .with_vless_client(security)
    .with_socks_execution_mode(crate::CoreSocksExecutionMode::NativeH2Experimental)
    .prepare()
}
