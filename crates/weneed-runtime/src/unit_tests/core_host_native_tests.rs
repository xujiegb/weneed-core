// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit, bounded CoreHost/SOCKS qualifications against the existing default
//! H1 bridge. Include as a cfg(experimental-h1-async-socks) child of
//! `vless_xhttp_async_client_tests`; these tests are intentionally ignored.
//!
//! Fixed first batch: three repeats per case, H=4/A=8, handshake and total
//! establishment=3s, listener drain=3s, Core=20s. Fixture I/O uses the existing
//! parent's 8s watchdog; no Packet ACK/Close product deadline is modified.
//! `DefaultServer` consumes one application, so each business case has its own
//! server. These cases do not claim same-config native-to-sync business fallback,
//! multi-session isolation, ACK timing, Go interop or the complete C qualification.
//! Business cases enable a bounded (1 session / 150 periods / 128 events) Close
//! diagnostic only. No steady ACK window is started or counted as qualification.

#[path = "core_host_native_backpressure_tests.rs"]
mod backpressure;
#[path = "core_host_native_rst_tests.rs"]
mod inbound_rst;
#[path = "core_host_native_owner_tests.rs"]
mod owner_faults;
#[path = "core_host_native_protocol_tests.rs"]
mod protocol_boundaries;
#[path = "core_host_sync_password_pipeline_tests.rs"]
mod sync_password_pipeline;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use weneed_config_adapter::parse_core_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use super::{BANNER, BUDGET, DefaultServer, UUID, failure, require};
use crate::{
    AllowAllSocketPolicy, AsyncSocksSessionTermination, ConfiguredCoreInstanceBuilder, CoreControl,
    CoreHostPolicy, CoreInstanceBuilder, CoreNativeSocksSessionRecord, CoreNativeSocksSnapshot,
    CoreRunReport, CoreSocksExecutionMode, CoreStartFailure, CoreVlessClientConfig,
    H1AckQualification, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationSnapshot, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    PreparedCorePlan, RealityClientDeadlinePolicy, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy, VlessXhttpClientEndpointPolicy, XhttpVlessApplicationTermination,
};

const REPEATS: usize = 3;
const POLL: Duration = Duration::from_millis(5);
const FRAGMENT_DELAY: Duration = Duration::from_millis(1);
const PHASE_BUDGET: Duration = Duration::from_secs(3);
const TARGET_CLOSE_POLL: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Authentication {
    NoAuth,
    Password,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wire {
    Normal,
    Fragmented,
    CombinedPipeline,
}

#[derive(Clone, Copy, Debug)]
struct BusinessCase {
    label: &'static str,
    auth: Authentication,
    wire: Wire,
    banner: bool,
    configured: bool,
    mode: Option<CoreSocksExecutionMode>,
}

struct CountResolver(Arc<AtomicUsize>);

impl Resolver for CountResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ResolveError::failed(
            "literal SOCKS qualification unexpectedly requested DNS",
        ))
    }
}

pub(super) fn policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(PHASE_BUDGET, POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, PHASE_BUDGET, POLL).unwrap();
    let listener = SocksListenerPolicy::new(4, 8, POLL, PHASE_BUDGET, session).unwrap();
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(20)).unwrap()
}

pub(super) fn client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        PHASE_BUDGET,
        Duration::from_secs(2),
        Duration::from_secs(2),
        POLL,
    )
    .unwrap();
    let endpoint =
        VlessXhttpClientEndpointPolicy::new(reality, Duration::from_secs(2), POLL, PHASE_BUDGET)
            .unwrap();
    CoreVlessClientConfig::new(endpoint, [0, 0, 1], provider, verifier)
}

pub(super) fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    )
}

pub(super) fn config_json(
    listener: SocketAddr,
    server: SocketAddr,
    auth: Authentication,
    blackhole: bool,
) -> String {
    let settings = match auth {
        Authentication::NoAuth => r#"{"auth":"noauth"}"#,
        Authentication::Password => {
            r#"{"auth":"password","accounts":[{"user":"user","pass":"secret"}]}"#
        }
    };
    let extra = if blackhole {
        r#",{"protocol":"blackhole","tag":"blocked"}"#
    } else {
        ""
    };
    let routing = if blackhole {
        r#", "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["127.0.0.2/32"],"outboundTag":"blocked"}]}"#
    } else {
        ""
    };
    // Keep every H1 transport metadata/buffer field identical to super::outbound.
    // A parsed OutboundHandlerPlan cannot be serialized back into Core JSON.
    format!(
        r#"{{
        "inbounds":[{{"protocol":"socks","tag":"local","listen":"{}","port":{},"settings":{settings}}}],
        "outbounds":[{{
            "protocol":"vless","tag":"native-h1-qualification",
            "settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none"}},
            "streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{
                "host":"example.com","path":"/xhttp/","mode":"packet-up",
                "headers":{{"User-Agent":"curl"}},"uplinkDataPlacement":"body",
                "scMaxEachPostBytes":131072,"scMaxBufferedPosts":4,
                "xmux":{{"maxConnections":1,"hMaxRequestTimes":100000}}
            }}}}
        }}{extra}]{routing}
    }}"#,
        listener.ip(),
        listener.port(),
        server.ip(),
        server.port()
    )
}

pub(super) fn prepare(
    json: &str,
    mode: Option<CoreSocksExecutionMode>,
    configured: bool,
    network: PlatformNetwork,
    resolver_calls: &Arc<AtomicUsize>,
) -> io::Result<PreparedCorePlan> {
    prepare_observed(json, mode, configured, network, resolver_calls, None)
}

fn prepare_observed(
    json: &str,
    mode: Option<CoreSocksExecutionMode>,
    configured: bool,
    network: PlatformNetwork,
    resolver_calls: &Arc<AtomicUsize>,
    qualification: Option<H1AckQualification>,
) -> io::Result<PreparedCorePlan> {
    let config = parse_core_config_json(json).map_err(failure)?;
    let client_security = match qualification {
        Some(run) => client_config().with_h1_ack_qualification(run),
        None => client_config(),
    };
    if configured {
        let builder = ConfiguredCoreInstanceBuilder::new(config, FirstAddress, network, policy())
            .with_vless_client(client_security);
        let builder = match mode {
            Some(mode) => builder.with_socks_execution_mode(mode),
            None => builder,
        };
        builder.prepare().map_err(failure)
    } else {
        let builder = CoreInstanceBuilder::new(
            config,
            CountResolver(Arc::clone(resolver_calls)),
            FirstAddress,
            network,
            policy(),
        )
        .with_vless_client(client_security);
        let builder = match mode {
            Some(mode) => builder.with_socks_execution_mode(mode),
            None => builder,
        };
        builder.prepare().map_err(failure)
    }
}

pub(super) fn client_socket(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpStream::connect_timeout(&address, PHASE_BUDGET)?;
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(BUDGET))?;
    socket.set_write_timeout(Some(BUDGET))?;
    Ok(socket)
}

pub(super) fn connect_request(address: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(address) = address else {
        panic!("fixture IPv4 address required")
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&address.ip().octets());
    request.extend_from_slice(&address.port().to_be_bytes());
    request
}

fn password_request(password: &[u8]) -> Vec<u8> {
    let mut request = vec![1, 4];
    request.extend_from_slice(b"user");
    request.push(u8::try_from(password.len()).unwrap());
    request.extend_from_slice(password);
    request
}

fn write_wire(client: &mut TcpStream, bytes: &[u8], wire: Wire) -> io::Result<()> {
    if wire == Wire::Fragmented {
        for byte in bytes {
            client.write_all(&[*byte])?;
            thread::sleep(FRAGMENT_DELAY);
        }
        Ok(())
    } else {
        client.write_all(bytes)
    }
}

pub(super) fn read_two(client: &mut TcpStream, expected: [u8; 2]) -> io::Result<()> {
    let mut reply = [0_u8; 2];
    client.read_exact(&mut reply)?;
    require(
        reply == expected,
        "SOCKS method/authentication reply changed",
    )
}

pub(super) fn read_connect_reply(client: &mut TcpStream, code: u8) -> io::Result<()> {
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply)?;
    require(
        reply[..4] == [5, code, 0, 1],
        "SOCKS CONNECT reply code or IPv4 framing changed",
    )
}

pub(super) fn read_no_trailing(client: &mut TcpStream) -> io::Result<()> {
    let count = client.read(&mut [0_u8; 1])?;
    require(
        count == 0,
        "SOCKS emitted a second reply or unexpected application suffix",
    )
}

#[derive(Debug)]
struct TargetReport {
    received: usize,
    close_error: Option<io::ErrorKind>,
}

#[derive(Clone, Copy, Debug, Default)]
struct TargetTimeline {
    started: Option<Instant>,
    deadline: Option<Instant>,
    accepted: Option<Instant>,
    payload_done: Option<Instant>,
    response_done: Option<Instant>,
    close_wait_start: Option<Instant>,
    close_return: Option<Instant>,
    deadline_observed: Option<Instant>,
    cancellation_observed: Option<Instant>,
    finished: Option<Instant>,
    failure_kind: Option<io::ErrorKind>,
}

type SharedTargetTimeline = Arc<Mutex<TargetTimeline>>;

fn update_target(timeline: &SharedTargetTimeline, update: impl FnOnce(&mut TargetTimeline)) {
    update(
        &mut timeline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
}

fn target_snapshot(timeline: &SharedTargetTimeline) -> TargetTimeline {
    *timeline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy, Debug, Default)]
struct ClientTimeline {
    connected: Option<Instant>,
    success_received: Option<Instant>,
    payload_sent: Option<Instant>,
    write_eof_sent: Option<Instant>,
    read_ended: Option<Instant>,
    read_end_bytes: Option<usize>,
    read_end_error: Option<io::ErrorKind>,
    eof_seen: Option<Instant>,
    finished: Option<Instant>,
    failure_kind: Option<io::ErrorKind>,
    sync_initial_prefix_bytes: Option<usize>,
    sync_initial_prefix_write_calls: usize,
}

#[derive(Clone, Copy, Debug)]
struct ClientOutcome {
    peer_addr: SocketAddr,
    eof_seen: Instant,
}

/// Constructed before the fixture owners, so unwinding joins those owners
/// before this final bounded log snapshot. Early setup failures remain visible.
struct BusinessDiagnostics {
    label: &'static str,
    repeat: usize,
    origin: Instant,
    target: Option<SharedTargetTimeline>,
    client: ClientTimeline,
    core_shutdown_begin: Option<Instant>,
    core_shutdown_end: Option<Instant>,
    qualification: H1AckQualification,
    timing_check: Option<Result<(), String>>,
}

impl BusinessDiagnostics {
    fn new(label: &'static str, repeat: usize) -> io::Result<Self> {
        Ok(Self {
            label,
            repeat,
            origin: Instant::now(),
            target: None,
            client: ClientTimeline::default(),
            core_shutdown_begin: None,
            core_shutdown_end: None,
            qualification: H1AckQualification::new(1, 150, 128)?,
            timing_check: None,
        })
    }
}

impl Drop for BusinessDiagnostics {
    fn drop(&mut self) {
        let target = self.target.as_ref().map(target_snapshot);
        let qualification = self.qualification.snapshot();
        eprintln!(
            "CORE_SOCKS_TIMELINE case={} repeat={} origin={:?} target={target:?} client={:?} core_shutdown_begin={:?} core_shutdown_end={:?} timing_check={:?} ack_window_started={:?} ack_periods_are_qualification=false",
            self.label,
            self.repeat,
            self.origin,
            self.client,
            self.core_shutdown_begin,
            self.core_shutdown_end,
            self.timing_check,
            qualification.steady_started,
        );
        for session in &qualification.sessions {
            eprintln!(
                "CORE_SOCKS_CLOSE_EVENTS case={} repeat={} sequence={} protocol_session={:?} event_overflow={} invalid_transitions={} ack_alive={} events={:?}",
                self.label,
                self.repeat,
                session.sequence,
                session.protocol_session_id,
                session.event_overflow,
                session.invalid_transitions,
                session.ack_alive,
                session.events,
            );
        }
    }
}

struct TargetOwner {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<TargetReport>>>,
    timeline: SharedTargetTimeline,
}

impl TargetOwner {
    fn start(expected: Vec<u8>, response: Vec<u8>, banner: bool) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let timeline = Arc::new(Mutex::new(TargetTimeline::default()));
        let worker_timeline = Arc::clone(&timeline);
        let worker = thread::Builder::new()
            .name("core-socks-target-fixture".to_owned())
            .spawn(move || {
                let result = target_exchange(
                    &listener,
                    &expected,
                    &response,
                    banner,
                    &worker_stop,
                    &worker_timeline,
                );
                update_target(&worker_timeline, |timeline| {
                    timeline.finished = Some(Instant::now());
                    timeline.failure_kind = result.as_ref().err().map(io::Error::kind);
                });
                result
            })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
            timeline,
        })
    }

    fn finish(mut self) -> io::Result<TargetReport> {
        self.worker
            .take()
            .ok_or_else(|| failure("target already joined"))?
            .join()
            .map_err(|_| failure("target fixture panicked"))?
    }
}

impl Drop for TargetOwner {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _joined = worker.join();
        }
    }
}

fn target_lifetime(
    stop: &CancellationToken,
    deadline: Instant,
    timeline: &SharedTargetTimeline,
) -> io::Result<()> {
    if stop.is_cancelled() {
        update_target(timeline, |timeline| {
            timeline
                .cancellation_observed
                .get_or_insert_with(Instant::now);
        });
        return Err(failure("target fixture cancelled"));
    }
    if Instant::now() >= deadline {
        update_target(timeline, |timeline| {
            timeline.deadline_observed.get_or_insert_with(Instant::now);
        });
        return Err(failure("target fixture watchdog expired"));
    }
    Ok(())
}

fn target_read(
    socket: &mut TcpStream,
    output: &mut [u8],
    stop: &CancellationToken,
    deadline: Instant,
    timeline: &SharedTargetTimeline,
) -> io::Result<usize> {
    loop {
        target_lifetime(stop, deadline, timeline)?;
        match socket.read(output) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            result => return result,
        }
    }
}

fn target_write(
    socket: &mut TcpStream,
    mut input: &[u8],
    stop: &CancellationToken,
    deadline: Instant,
    timeline: &SharedTargetTimeline,
) -> io::Result<()> {
    while !input.is_empty() {
        target_lifetime(stop, deadline, timeline)?;
        match socket.write(input) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => input = &input[count..],
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn target_exchange(
    listener: &TcpListener,
    expected: &[u8],
    response: &[u8],
    banner: bool,
    stop: &CancellationToken,
    timeline: &SharedTargetTimeline,
) -> io::Result<TargetReport> {
    let started = Instant::now();
    let deadline = started + BUDGET;
    update_target(timeline, |timeline| {
        timeline.started = Some(started);
        timeline.deadline = Some(deadline);
    });
    let mut socket = loop {
        target_lifetime(stop, deadline, timeline)?;
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(error),
        }
    };
    update_target(timeline, |timeline| {
        timeline.accepted = Some(Instant::now());
    });
    socket.set_read_timeout(Some(TARGET_CLOSE_POLL))?;
    socket.set_write_timeout(Some(TARGET_CLOSE_POLL))?;
    if banner {
        target_write(&mut socket, BANNER, stop, deadline, timeline)?;
    }
    let mut received = vec![0_u8; expected.len()];
    let mut offset = 0;
    while offset < received.len() {
        let count = target_read(
            &mut socket,
            &mut received[offset..],
            stop,
            deadline,
            timeline,
        )?;
        if count == 0 {
            return Err(failure("target upload ended before its exact request"));
        }
        offset += count;
    }
    require(
        received == expected,
        "target payload bytes changed or replayed",
    )?;
    update_target(timeline, |timeline| {
        timeline.payload_done = Some(Instant::now());
    });
    target_write(&mut socket, response, stop, deadline, timeline)?;
    update_target(timeline, |timeline| {
        timeline.response_done = Some(Instant::now());
    });
    // Remain open so the client's write EOF must trigger the approved full
    // packet-session Close. This fixture does not manufacture downstream EOF.
    update_target(timeline, |timeline| {
        timeline.close_wait_start = Some(Instant::now());
    });
    let close_result = target_read(&mut socket, &mut [0_u8; 1], stop, deadline, timeline);
    update_target(timeline, |timeline| {
        timeline.close_return = Some(Instant::now());
    });
    let close_error = match close_result {
        Ok(0) => None,
        Ok(_) => {
            return Err(failure(
                "target received duplicate or trailing upload bytes",
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Some(error.kind())
        }
        Err(error) => return Err(error),
    };
    Ok(TargetReport {
        received: received.len(),
        close_error,
    })
}

fn payload(salt: u8) -> Vec<u8> {
    (0_u16..512)
        .map(|value| value.to_le_bytes()[0].wrapping_add(salt))
        .collect()
}

fn exchange_client(
    listener: SocketAddr,
    target: SocketAddr,
    upload: &[u8],
    response: &[u8],
    case: BusinessCase,
    timeline: &mut ClientTimeline,
) -> io::Result<ClientOutcome> {
    let mut client = client_socket(listener)?;
    timeline.connected = Some(Instant::now());
    let peer_addr = client.local_addr()?;
    let prefix_probe = if is_sync_password_pipeline(case) {
        Some(crate::socks_session::packet_eof_test_hooks::install(
            peer_addr,
            false,
            Instant::now() + BUDGET,
        )?)
    } else {
        None
    };
    let method = if case.auth == Authentication::Password {
        2
    } else {
        0
    };
    let greeting = [5, 1, method];
    let connect = connect_request(target);
    if case.wire == Wire::CombinedPipeline {
        let mut combined = greeting.to_vec();
        if case.auth == Authentication::Password {
            combined.extend_from_slice(&password_request(b"secret"));
        }
        combined.extend_from_slice(&connect);
        combined.extend_from_slice(upload);
        client.write_all(&combined)?;
        timeline.payload_sent = Some(Instant::now());
        read_two(&mut client, [5, method])?;
        if case.auth == Authentication::Password {
            read_two(&mut client, [1, 0])?;
        }
    } else {
        write_wire(&mut client, &greeting, case.wire)?;
        read_two(&mut client, [5, method])?;
        if case.auth == Authentication::Password {
            write_wire(&mut client, &password_request(b"secret"), case.wire)?;
            read_two(&mut client, [1, 0])?;
        }
        write_wire(&mut client, &connect, case.wire)?;
    }
    // A silent target cannot produce application data before upload. If Core
    // erroneously waits for the VLESS response before success, this read fails.
    read_connect_reply(&mut client, 0)?;
    timeline.success_received = Some(Instant::now());
    if case.banner {
        let mut banner = vec![0; BANNER.len()];
        client.read_exact(&mut banner)?;
        require(
            banner == BANNER,
            "banner did not arrive before client upload",
        )?;
    }
    if case.wire != Wire::CombinedPipeline {
        client.write_all(upload)?;
        timeline.payload_sent = Some(Instant::now());
    }
    let mut received = vec![0_u8; response.len()];
    client.read_exact(&mut received)?;
    require(
        received == response,
        "SOCKS downlink bytes changed or replayed",
    )?;
    client.shutdown(Shutdown::Write)?;
    timeline.write_eof_sent = Some(Instant::now());
    let ended = client.read(&mut [0_u8; 1]);
    let at = Instant::now();
    timeline.read_ended = Some(at);
    timeline.read_end_bytes = ended.as_ref().ok().copied();
    timeline.read_end_error = ended.as_ref().err().map(io::Error::kind);
    require(
        ended? == 0,
        "SOCKS emitted a second reply or unexpected application suffix",
    )?;
    timeline.eof_seen = Some(at);
    if let Some(registration) = &prefix_probe {
        let observed = registration.probe().snapshot();
        timeline.sync_initial_prefix_bytes = observed.initial_prefix_bytes;
        timeline.sync_initial_prefix_write_calls = observed.initial_prefix_write_calls;
    }
    Ok(ClientOutcome {
        peer_addr,
        eof_seen: at,
    })
}

fn is_sync_password_pipeline(case: BusinessCase) -> bool {
    case.auth == Authentication::Password
        && case.wire == Wire::CombinedPipeline
        && case.mode == Some(CoreSocksExecutionMode::Sync)
}

pub(super) fn assert_native_cleanup(report: &CoreRunReport) -> io::Result<()> {
    let native = report
        .native_socks()
        .ok_or_else(|| failure("native report missing"))?;
    require(
        native.resource_cleanup_clean,
        "native resource cleanup failed",
    )?;
    let state = native.snapshot;
    require(
        !state.owner_alive
            && !state.listener_alive
            && state.active == 0
            && state.handshakes == 0
            && state.sockets == 0
            && state.reserved_active == 0
            && state.reserved_handshakes == 0,
        "native frontend or semaphore ownership remains",
    )?;
    require(
        state.tasks_started == state.tasks_finished
            && state.tasks_started == state.tasks_joined
            && state.task_panics == 0
            && state.tasks_aborted == 0
            && state.owner_panics == 0,
        "native frontend tasks did not join without panic/abort",
    )?;
    require(
        state.driver.worker_threads == 0
            && state.driver.tasks == 0
            && state.driver.sessions == 0
            && state.driver.admissions == 0
            && state.driver.timer_subscriptions == 0
            && !state.driver.timer_helper_alive,
        "native protocol runtime ownership remains",
    )?;
    require(
        state.auth.worker_alive == 0
            && state.auth.queued == 0
            && state.auth.active == 0
            && state.auth.submitted == state.auth.finished
            && state.auth.panics == 0,
        "native authentication owner did not completely retire",
    )?;
    require(
        state.records_dropped == 0,
        "qualification lost a required session record",
    )?;
    require(
        report.cleanup_failures().is_empty() && !report.shutdown_bound_exceeded(),
        "Core cleanup failed or exceeded its budget",
    )
}

fn assert_business_record(
    record: &CoreNativeSocksSessionRecord,
    upload: usize,
    download: usize,
    case: BusinessCase,
) -> io::Result<()> {
    let report = &record.report;
    require(
        matches!(
            report.result,
            Ok(AsyncSocksSessionTermination::PacketClosed { .. })
        ),
        "business did not complete through packet-session EOF Close",
    )?;
    require(
        report.close_error.is_none(),
        "business Close reported a cleanup error",
    )?;
    require(
        report.counters.uplink.read_bytes == upload as u64
            && report.counters.uplink.committed_bytes == upload as u64
            && report.counters.downlink.committed_bytes == download as u64,
        "session record did not retain exact application byte boundaries",
    )?;
    require(
        report.counters.pipeline_committed == report.counters.pipeline_bytes,
        "pipeline prefix was not completely committed exactly once",
    )?;
    if case.wire == Wire::CombinedPipeline {
        require(
            report.counters.pipeline_bytes != 0,
            "combined fixture did not cover an actual in-buffer CONNECT pipeline",
        )?;
    }
    let success = report
        .timings
        .connect_reply
        .ok_or_else(|| failure("success milestone missing"))?;
    let submitted = report
        .timings
        .first_upload_submitted
        .ok_or_else(|| failure("native application submission milestone missing"))?;
    let acknowledged = report
        .timings
        .first_upload_exact_acked
        .ok_or_else(|| failure("exact Packet ACK milestone missing"))?;
    require(
        success <= submitted && submitted <= acknowledged,
        "success/submission/exact-ACK ordering changed",
    )?;
    let packet = report
        .packet
        .ok_or_else(|| failure("terminal packet counters missing"))?;
    require(
        packet.active_operations == 0
            && packet.failed_operations == 0
            && packet.unconfirmed_deliveries == 0,
        "native Packet operation was left live, failed or uncertain",
    )
}

fn one_close_event(
    snapshot: &H1AckQualificationSnapshot,
    kind: H1AckQualificationEventKind,
) -> io::Result<&H1AckQualificationEvent> {
    let [session] = snapshot.sessions.as_slice() else {
        return Err(failure(
            "Close diagnostic did not observe exactly one real session",
        ));
    };
    let mut events = session.events.iter().filter(|event| event.kind == kind);
    let event = events
        .next()
        .ok_or_else(|| failure(format!("Close diagnostic phase missing: {kind:?}")))?;
    require(
        events.next().is_none(),
        "Close diagnostic phase was unexpectedly repeated",
    )?;
    Ok(event)
}

#[allow(
    clippy::too_many_lines,
    reason = "Compare one complete real Close timeline with mode-specific owner boundaries"
)]
fn verify_close_timeline(
    selected: CoreSocksExecutionMode,
    client: Option<&ClientOutcome>,
    records: &[CoreNativeSocksSessionRecord],
    diagnostics: &BusinessDiagnostics,
) -> io::Result<()> {
    let client =
        client.ok_or_else(|| failure("client EOF observation missing after failed exchange"))?;
    let core_begin = diagnostics
        .core_shutdown_begin
        .ok_or_else(|| failure("Core shutdown begin missing"))?;
    let core_end = diagnostics
        .core_shutdown_end
        .ok_or_else(|| failure("Core shutdown end missing"))?;
    let target = diagnostics
        .target
        .as_ref()
        .map(target_snapshot)
        .ok_or_else(|| failure("target timeline missing"))?;
    require(
        target.started.is_some()
            && target.deadline.is_some()
            && target.accepted.is_some()
            && target.payload_done.is_some()
            && target.response_done.is_some()
            && target.close_wait_start.is_some()
            && target.close_return.is_some()
            && target.finished.is_some(),
        "target did not observe every required business/Close phase",
    )?;
    require(
        target.deadline_observed.is_none()
            && target.cancellation_observed.is_none()
            && target.failure_kind.is_none(),
        "target Close timeline contains a watchdog or I/O failure",
    )?;
    let observed = diagnostics.client;
    require(
        observed.connected.is_some()
            && observed.success_received.is_some()
            && observed.payload_sent.is_some()
            && observed.write_eof_sent.is_some()
            && observed.read_ended.is_some()
            && observed.eof_seen == Some(client.eof_seen)
            && observed.finished.is_some()
            && observed.failure_kind.is_none()
            && observed.read_end_bytes == Some(0)
            && observed.read_end_error.is_none(),
        "client EOF diagnostic contains missing phases or an I/O failure",
    )?;
    require(
        client.eof_seen <= core_begin && core_begin <= core_end,
        "client EOF/Core shutdown observations are out of order",
    )?;
    let snapshot = diagnostics.qualification.snapshot();
    require(
        snapshot.sessions.len() == 1
            && snapshot.sessions.iter().all(|session| {
                session.event_overflow == 0
                    && session.invalid_transitions == 0
                    && session.protocol_session_id.is_some()
            }),
        "Close diagnostics lost events or had an invalid observation transition",
    )?;
    require(
        snapshot.steady_started.is_none(),
        "Close diagnostics must not start an ACK timing qualification window",
    )?;
    if selected == CoreSocksExecutionMode::NativeH1Experimental {
        let [record] = records else {
            return Err(failure("native Close milestone record missing"));
        };
        require(
            record.peer_addr == client.peer_addr,
            "native Close record belongs to another SOCKS peer",
        )?;
        let duration = record
            .report
            .timings
            .close_finished
            .ok_or_else(|| failure("native completed Close milestone missing"))?;
        let closed = record
            .admitted_at
            .checked_add(duration)
            .ok_or_else(|| failure("native Close timestamp overflow"))?;
        require(
            closed <= client.eof_seen,
            "native SOCKS EOF preceded completion of its packet-session Close",
        )?;
        let finished = record
            .admitted_at
            .checked_add(record.report.timings.session_finished)
            .ok_or_else(|| failure("native session timestamp overflow"))?;
        require(
            closed <= finished && finished <= core_end,
            "native session outlived completed Core shutdown",
        )
    } else {
        let started = one_close_event(
            &snapshot,
            H1AckQualificationEventKind::FrontendPacketCloseStarted,
        )?;
        let closed = one_close_event(
            &snapshot,
            H1AckQualificationEventKind::FrontendPacketCloseFinished,
        )?;
        let read_ended =
            one_close_event(&snapshot, H1AckQualificationEventKind::FrontendReadEnded)?;
        let finished = one_close_event(&snapshot, H1AckQualificationEventKind::SessionFinished)?;
        require(
            closed.detail == "result=Ok(())",
            "Sync packet-session close_write did not report success",
        )?;
        require(
            read_ended.detail.contains("packet_close=true"),
            "Sync downlink completion did not identify the packet Close phase",
        )?;
        require(
            started.at <= closed.at && closed.at <= client.eof_seen,
            "Sync SOCKS EOF preceded its actual packet Close completion",
        )?;
        require(
            closed.at <= finished.at && read_ended.at <= finished.at && finished.at <= core_end,
            "Sync session completion was missing from the completed Core owner boundary",
        )
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "All four fixture owners are retired before business assertions"
)]
fn run_business(case: BusinessCase, repeat: usize) -> io::Result<()> {
    let mut diagnostics = BusinessDiagnostics::new(case.label, repeat)?;
    let upload = payload(u8::try_from(repeat).unwrap());
    let response = payload(91);
    let target = TargetOwner::start(upload.clone(), response.clone(), case.banner)?;
    diagnostics.target = Some(Arc::clone(&target.timeline));
    let server = DefaultServer::new(target.address)?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let json = config_json(listener, server_addr, case.auth, false);
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let network = platform();
    let prepared = prepare_observed(
        &json,
        case.mode,
        case.configured,
        network.clone(),
        &resolver_calls,
        Some(diagnostics.qualification.clone()),
    )?;
    require(
        network.report().sockets_created() == 0,
        "Core preparation performed outbound I/O",
    )?;
    require(
        prepared.control().native_socks_snapshot().is_none(),
        "Core preparation created a native runtime",
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let selected = case.mode.unwrap_or(CoreSocksExecutionMode::Sync);
    require(
        control.h1_client_resources() == Some(crate::VlessXhttpH1ResourceSnapshot::default()),
        "started but unused H1 endpoint resource observation is absent or nonzero",
    )?;
    require(
        control.status().socks_execution_mode() == selected,
        "Core selected an implicit execution mode",
    )?;
    let business = exchange_client(
        listener,
        target.address,
        &upload,
        &response,
        case,
        &mut diagnostics.client,
    );
    diagnostics.client.finished = Some(Instant::now());
    diagnostics.client.failure_kind = business.as_ref().err().map(io::Error::kind);
    if business.is_err() {
        target.stop.cancel();
    }
    diagnostics.core_shutdown_begin = Some(Instant::now());
    let resources_before_shutdown = control.h1_client_resources();
    let core_report = core.shutdown().map_err(failure);
    diagnostics.core_shutdown_end = Some(Instant::now());
    let records = control.drain_native_socks_sessions();
    let target_report = target.finish();
    let server_report = server.finish();
    let timing_check =
        verify_close_timeline(selected, business.as_ref().ok(), &records, &diagnostics);
    diagnostics.timing_check = Some(timing_check.as_ref().copied().map_err(ToString::to_string));
    eprintln!(
        "CORE_SOCKS_BUSINESS case={} repeat={repeat} mode={selected:?} configured={} business={business:?} target={target_report:?} server={server_report:?} core={core_report:?} records={records:?} resolver_calls={} dials={}",
        case.label,
        case.configured,
        resolver_calls.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst)
    );
    let client = business?;
    let target_report = target_report?;
    let server_report = server_report?;
    let report = core_report?;
    eprintln!(
        "CORE_SOCKS_H1_RESOURCES before_shutdown={resources_before_shutdown:?} terminal={:?} held_control={:?}",
        report.h1_client_resources(),
        control.h1_client_resources()
    );
    require(
        resources_before_shutdown.is_some_and(|resources| resources.live_pools > 0)
            && report.h1_client_resources() == Some(crate::VlessXhttpH1ResourceSnapshot::default())
            && control.h1_client_resources() == report.h1_client_resources(),
        "actual pool observation was missing, lost its live owner, or retained terminal resources",
    )?;
    timing_check?;
    require(
        report.is_clean(),
        "successful business Core reported an error",
    )?;
    require(
        target_report.received == upload.len(),
        "target byte count changed",
    )?;
    if is_sync_password_pipeline(case) {
        eprintln!(
            "SYNC_PASSWORD_ACTUAL_PREFIX peer={:?} bytes={:?} write_calls={}",
            client.peer_addr,
            diagnostics.client.sync_initial_prefix_bytes,
            diagnostics.client.sync_initial_prefix_write_calls
        );
        require(
            diagnostics
                .client
                .sync_initial_prefix_bytes
                .is_some_and(|bytes| bytes > 0 && bytes <= upload.len())
                && diagnostics.client.sync_initial_prefix_write_calls > 0,
            "Sync Password pipeline did not exercise a real nonempty initial prefix",
        )?;
    }
    // Preserve the actual target-side Close kind; do not relabel RST as EOF.
    eprintln!(
        "CORE_SOCKS_TARGET_CLOSE kind={:?}",
        target_report.close_error
    );
    require(
        dials.load(Ordering::SeqCst) == 1 && resolver_calls.load(Ordering::SeqCst) == 0,
        "business duplicated target dial or entered DNS",
    )?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream,
        "default bridge did not finish with its expected EOF contract",
    )?;
    let server_shutdown = server_report.shutdown.map_err(failure)?;
    require(
        server_shutdown.live_sessions() == 0,
        "default server retained a logical session",
    )?;
    let transport = server_shutdown.transport().snapshot();
    require(
        transport.live_connections() == 0
            && transport.live_requests() == 0
            && transport.live_workers() == 0,
        "default server retained transport owners",
    )?;
    if selected == CoreSocksExecutionMode::NativeH1Experimental {
        assert_native_cleanup(&report)?;
        require(
            records.len() == 1 && records[0].peer_addr == client.peer_addr,
            "native session record did not match its actual SOCKS peer",
        )?;
        assert_business_record(
            &records[0],
            upload.len(),
            response.len() + if case.banner { BANNER.len() } else { 0 },
            case,
        )?;
        if case.configured {
            require(
                report.configured_network().is_none(),
                "native configured Core created a DNS owner",
            )?;
        }
    } else {
        require(
            report.native_socks().is_none() && records.is_empty(),
            "Sync created native owners or records",
        )?;
        let [listener] = report.listeners() else {
            return Err(failure("Sync business listener report missing"));
        };
        let counters = listener.report().report();
        require(
            counters.failed() == 0 && counters.panicked() == 0 && counters.completed() == 1,
            "Sync business did not complete its packet-session Close without a relay failure",
        )?;
    }
    let repeated = control.shutdown_and_wait().map_err(failure)?;
    require(
        Arc::ptr_eq(&report, &repeated),
        "held control returned a different terminal report",
    )?;
    drop(TcpListener::bind(listener)?);
    drop(TcpListener::bind(server_addr)?);
    Ok(())
}

#[test]
#[ignore = "bounded real CoreHost/SOCKS native qualification; explicit local TCP run required"]
fn core_socks_noauth_success_before_payload_banner_and_explicit_modes() -> io::Result<()> {
    let cases = [
        BusinessCase {
            label: "native-silent",
            auth: Authentication::NoAuth,
            wire: Wire::Fragmented,
            banner: false,
            configured: false,
            mode: Some(CoreSocksExecutionMode::NativeH1Experimental),
        },
        BusinessCase {
            label: "native-banner",
            auth: Authentication::NoAuth,
            wire: Wire::Normal,
            banner: true,
            configured: true,
            mode: Some(CoreSocksExecutionMode::NativeH1Experimental),
        },
        BusinessCase {
            label: "default-sync",
            auth: Authentication::NoAuth,
            wire: Wire::Normal,
            banner: false,
            configured: false,
            mode: None,
        },
        BusinessCase {
            label: "explicit-sync",
            auth: Authentication::NoAuth,
            wire: Wire::Normal,
            banner: false,
            configured: false,
            mode: Some(CoreSocksExecutionMode::Sync),
        },
    ];
    for repeat in 0..REPEATS {
        for case in cases {
            run_business(case, repeat)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "bounded real CoreHost/SOCKS Password/pipeline qualification; explicit local TCP run required"]
fn core_socks_password_fragmented_and_combined_pipeline() -> io::Result<()> {
    for repeat in 0..REPEATS {
        for (wire, configured, label) in [
            (Wire::Fragmented, false, "password-fragmented"),
            (Wire::CombinedPipeline, true, "password-combined-pipeline"),
        ] {
            run_business(
                BusinessCase {
                    label,
                    auth: Authentication::Password,
                    wire,
                    banner: false,
                    configured,
                    mode: Some(CoreSocksExecutionMode::NativeH1Experimental),
                },
                repeat,
            )?;
        }
    }
    Ok(())
}

fn authenticate_password(client: &mut TcpStream) -> io::Result<()> {
    client.write_all(&[5, 1, 2])?;
    read_two(client, [5, 2])?;
    client.write_all(&password_request(b"secret"))?;
    read_two(client, [1, 0])
}

#[derive(Clone, Copy, Debug)]
enum Rejection {
    Domain,
    Ipv6,
    Bind,
    Password,
    Method,
    Blackhole,
}

fn reject_client(listener: SocketAddr, case: Rejection) -> io::Result<SocketAddr> {
    let mut client = client_socket(listener)?;
    let peer = client.local_addr()?;
    if matches!(case, Rejection::Method) {
        client.write_all(&[5, 1, 0])?;
        read_two(&mut client, [5, 255])?;
    } else if matches!(case, Rejection::Password) {
        client.write_all(&[5, 1, 2])?;
        read_two(&mut client, [5, 2])?;
        let mut request = password_request(b"wrong");
        request.extend_from_slice(&connect_request("127.0.0.1:7".parse().unwrap()));
        request.extend_from_slice(b"must-not-escape");
        client.write_all(&request)?;
        read_two(&mut client, [1, 1])?;
    } else {
        authenticate_password(&mut client)?;
        let (request, code) = match case {
            Rejection::Domain => {
                let domain = b"literal-only.invalid";
                let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
                request.extend_from_slice(domain);
                request.extend_from_slice(&80_u16.to_be_bytes());
                (request, 8)
            }
            Rejection::Ipv6 => {
                let mut request = vec![5, 1, 0, 4];
                request.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                request.extend_from_slice(&80_u16.to_be_bytes());
                (request, 8)
            }
            Rejection::Bind => {
                let mut request = connect_request("127.0.0.1:7".parse().unwrap());
                request[1] = 2;
                (request, 7)
            }
            Rejection::Blackhole => (connect_request("127.0.0.2:7".parse().unwrap()), 2),
            Rejection::Password | Rejection::Method => unreachable!(),
        };
        client.write_all(&request)?;
        read_connect_reply(&mut client, code)?;
    }
    read_no_trailing(&mut client)?;
    Ok(peer)
}

fn assert_no_outbound(listener: &TcpListener) -> io::Result<()> {
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
        Ok((socket, _)) => {
            drop(socket);
            Err(failure(
                "rejected SOCKS request reached the physical outbound",
            ))
        }
    }
}

#[test]
#[ignore = "bounded real SOCKS rejection and zero-DNS qualification; explicit local TCP run required"]
fn core_socks_address_command_auth_and_blackhole_rejections_have_no_outbound_io() -> io::Result<()>
{
    for repeat in 0..REPEATS {
        let sentinel = TcpListener::bind("127.0.0.1:0")?;
        sentinel.set_nonblocking(true)?;
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let json = config_json(
            listener,
            sentinel.local_addr()?,
            Authentication::Password,
            true,
        );
        let network = platform();
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let prepared = prepare(
            &json,
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            network.clone(),
            &resolver_calls,
        )?;
        drop(reservation);
        let core = prepared.start().map_err(failure)?;
        let control = core.control();
        let business = [
            Rejection::Domain,
            Rejection::Ipv6,
            Rejection::Bind,
            Rejection::Password,
            Rejection::Method,
            Rejection::Blackhole,
        ]
        .into_iter()
        .map(|case| reject_client(listener, case))
        .collect::<io::Result<Vec<_>>>();
        let report = core.shutdown().map_err(failure)?;
        let records = control.drain_native_socks_sessions();
        eprintln!(
            "CORE_SOCKS_REJECTIONS repeat={repeat} requests={business:?} core={report:?} records={records:?}"
        );
        let peers = business?;
        assert_native_cleanup(&report)?;
        require(
            records.len() == peers.len()
                && records
                    .iter()
                    .all(|record| peers.contains(&record.peer_addr)),
            "rejection records lost their real peer identity",
        )?;
        require(
            network.report().sockets_created() == 0 && resolver_calls.load(Ordering::SeqCst) == 0,
            "rejected requests created an outbound socket or entered DNS",
        )?;
        assert_no_outbound(&sentinel)?;
        let state = report.native_socks().unwrap().snapshot;
        require(
            state.address_rejected == 2
                && state.blocked == 1
                && state.session_errors == 3
                && state.reports_completed == 6,
            "bounded terminal counters lost rejection categories",
        )?;
        drop(TcpListener::bind(listener)?);
    }
    Ok(())
}

fn wait_snapshot(
    control: &CoreControl,
    predicate: impl Fn(CoreNativeSocksSnapshot) -> bool,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if control.native_socks_snapshot().is_some_and(&predicate) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(failure("native owner observation gate was not reached"));
        }
        thread::sleep(POLL);
    }
}

#[test]
#[ignore = "bounded real native bind rollback/held-Control/Drop qualification; explicit local TCP run required"]
fn core_socks_binding_rollback_and_held_control_drop_release_all_owners() -> io::Result<()> {
    for repeat in 0..REPEATS {
        let sentinel = TcpListener::bind("127.0.0.1:0")?;
        sentinel.set_nonblocking(true)?;
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let json = config_json(
            listener,
            sentinel.local_addr()?,
            Authentication::NoAuth,
            false,
        );
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let network = platform();
        let prepared = prepare(
            &json,
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            network.clone(),
            &resolver_calls,
        )?;
        let retained_before_start = prepared.control();
        require(
            retained_before_start.native_socks_snapshot().is_none()
                && network.report().sockets_created() == 0,
            "preparation acquired native runtime or physical socket ownership",
        )?;
        let error = prepared
            .start()
            .expect_err("reserved listener must reject native binding");
        let rollback = Arc::clone(error.report());
        require(
            matches!(
                error.failure(),
                CoreStartFailure::NativeSocks {
                    kind: io::ErrorKind::AddrInUse
                }
            ),
            "bind conflict lost its primary error category",
        )?;
        assert_native_cleanup(&rollback)?;
        require(
            rollback.native_socks().unwrap().exit_error == Some(io::ErrorKind::AddrInUse),
            "rollback lost the owner's primary bind error",
        )?;
        let waited = retained_before_start.wait().map_err(failure)?;
        require(
            Arc::ptr_eq(&rollback, &waited),
            "retained preparation Control saw another rollback report",
        )?;
        drop(reservation);
        let core = prepare(
            &json,
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            network,
            &resolver_calls,
        )?
        .start()
        .map_err(failure)?;
        let control = core.control();
        let retained = control.clone();
        let mut partial = client_socket(listener)?;
        partial.write_all(&[5])?;
        wait_snapshot(&control, |state| state.active == 1 && state.handshakes == 1)?;
        drop(core);
        let report = retained.wait().map_err(failure)?;
        let again = control.shutdown_and_wait().map_err(failure)?;
        require(
            Arc::ptr_eq(&report, &again),
            "repeated shutdown did not return the immutable terminal report",
        )?;
        assert_native_cleanup(&report)?;
        let state = report.native_socks().unwrap().snapshot;
        require(
            state.cancelled == 1 && state.tasks_started == 1,
            "Core Drop did not cancel and join the admitted half-handshake",
        )?;
        require(
            resolver_calls.load(Ordering::SeqCst) == 0,
            "rollback or half-handshake entered DNS",
        )?;
        assert_no_outbound(&sentinel)?;
        drop(partial);
        drop(TcpListener::bind(listener)?);
        eprintln!("CORE_SOCKS_LIFECYCLE repeat={repeat} rollback={rollback:?} final={report:?}");
    }
    Ok(())
}
