// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! 兼 R2 数据闸门岛侧输入）。结构与验收口径对齐 H1 v2 soak 的
//! `h1_concurrency.rs` 第三 sink 形态:每轮构造/析构完整 H3 客户端
//! endpoint、H3 服务端 endpoint、VLESS application owner 与 TCP echo
//! target;混合生命周期 profile、fresh-process 轮次结构由外部 supervisor
//! 驱动。`--resident-rounds` 在同一对 endpoint 中运行有界多轮会话,
//! 不把 fresh endpoint 的循环误写成 endpoint 常驻。`experimental-h3`
//! 必需（required-features）。

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use weneed_config_adapter::{parse_core_config_json, parse_outbound_handler_json};
use weneed_routing_core::{
    Destination as RoutingDestination, DialError, Dialer, DomainName, FirstAddress, Host, Network,
    ResolveError, ResolveQuery, Resolver,
};
use weneed_runtime::{
    CancellationToken, VlessBodyMode, VlessTcpService, VlessXhttpClientSessionError,
    VlessXhttpH3ClientEndpoint, VlessXhttpH3ClientEndpointPlan, VlessXhttpH3ClientEndpointPolicy,
    VlessXhttpH3ClientEndpointReport, VlessXhttpPacketAckCapability, XhttpH3PacketEndpointReport,
    XhttpH3PacketServerEndpoint, XhttpVlessApplicationTermination,
};

mod runner_compat;

const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const ESTABLISH_BUDGET: Duration = Duration::from_secs(30);
const MAX_CONCURRENCY: usize = 1_000; // 服务端 registry 默认上限 1,024,留控制余量
const LISTENER_BACKLOG: i32 = 4_096;
#[cfg(windows)]
const TARGET_LISTENER_BACKLOG_ARGUMENT: i32 = -LISTENER_BACKLOG;
#[cfg(not(windows))]
const TARGET_LISTENER_BACKLOG_ARGUMENT: i32 = LISTENER_BACKLOG;
const SLOW_IO_CHUNK_BYTES: usize = 256;
const SLOW_IO_DELAY: Duration = Duration::from_millis(2);
const LONG_SESSION_DELAY: Duration = Duration::from_millis(250);
const H3_SERVER_NAME: &str = "h3-bench.example.com";
const H3_MIN_XMUX_CONNECTIONS: usize = 1; // 共享拓扑：上传/下行复用会话自身 XMUX 池
const H3_MAX_REQUEST_TIMES: usize = 100_000;
const TARGET_READY: &[u8; 8] = b"H3READY!";
const CLIENT_THREAD_STACK_BYTES: usize = 8 * 1_024 * 1_024; // aws-lc-rs ML-KEM 握手帧量级
const REGISTRY_DEFAULT_CAP: usize = 1_024;

/// Bench-specific options taking a value, mirrored from `Args::parse` so the
/// standard libtest argument extractor can forward them untouched.
const BENCH_VALUE_OPTIONS: &[&str] = &[
    "--concurrency",
    "--rounds",
    "--warmup",
    "--payload-bytes",
    "--waves",
    "--profile",
    "--resident-rounds",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    Short,
    Mixed,
    Churn,
}

impl Profile {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "short" => Ok(Self::Short),
            "mixed" => Ok(Self::Mixed),
            "churn" => Ok(Self::Churn),
            _ => Err(format!(
                "profile must be short, mixed, or churn; got {value}"
            )),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Mixed => "mixed",
            Self::Churn => "churn",
        }
    }

    const fn logical_sessions_per_parent(self) -> usize {
        match self {
            Self::Short | Self::Mixed => 3,
            Self::Churn => 1,
        }
    }

    const fn c_max_reuse_times(self) -> usize {
        match self {
            Self::Short | Self::Mixed => 0,
            Self::Churn => 8,
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct Args {
    concurrency: usize,
    rounds: usize,
    warmup: usize,
    payload_bytes: usize,
    waves: usize,
    profile: Profile,
    resident_rounds: usize,
}

impl Args {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut parsed = Self {
            concurrency: 1,
            rounds: 1,
            warmup: 0,
            payload_bytes: 1_024,
            waves: 1,
            profile: Profile::Short,
            resident_rounds: 1,
        };
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--concurrency" => &mut parsed.concurrency,
                "--rounds" => &mut parsed.rounds,
                "--warmup" => &mut parsed.warmup,
                "--payload-bytes" => &mut parsed.payload_bytes,
                "--waves" => &mut parsed.waves,
                "--resident-rounds" => &mut parsed.resident_rounds,
                "--profile" => {
                    let value = arguments
                        .next()
                        .ok_or_else(|| "missing value after --profile".to_owned())?;
                    parsed.profile = Profile::parse(value)?;
                    continue;
                }
                _ => return Err(format!("unknown argument: {argument}")),
            };
            let value = arguments
                .next()
                .ok_or_else(|| format!("missing value after {argument}"))?;
            *target = parse_usize_argument(argument, value)?;
        }
        parsed.validate()
    }

    fn validate(self) -> Result<Self, String> {
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(format!(
                "concurrency must be in 1..={MAX_CONCURRENCY}, got {}",
                self.concurrency
            ));
        }
        if self.rounds == 0 {
            return Err("rounds must be non-zero".to_owned());
        }
        if self.waves == 0 {
            return Err("waves must be non-zero".to_owned());
        }
        if self.resident_rounds == 0 || self.resident_rounds > 100 {
            return Err("resident rounds must be in 1..=100".to_owned());
        }
        if self.payload_bytes == 0 || self.payload_bytes > 1024 * 1024 {
            return Err(format!(
                "payload bytes must be in 1..=1048576, got {}",
                self.payload_bytes
            ));
        }
        if self.logical_sessions() > REGISTRY_DEFAULT_CAP {
            return Err(format!(
                "logical sessions {} exceed H3 server registry default cap {REGISTRY_DEFAULT_CAP}",
                self.logical_sessions()
            ));
        }
        Ok(self)
    }

    const fn parent_cap(self) -> usize {
        self.concurrency
            .div_ceil(self.profile.logical_sessions_per_parent())
    }

    const fn xmux_connection_cap(self) -> usize {
        if self.parent_cap() < H3_MIN_XMUX_CONNECTIONS {
            H3_MIN_XMUX_CONNECTIONS
        } else {
            self.parent_cap()
        }
    }

    const fn logical_sessions(self) -> usize {
        self.concurrency
            .saturating_mul(self.waves)
            .saturating_mul(self.resident_rounds)
    }
}

fn parse_usize_argument(argument: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("invalid integer for {argument}: {value}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionShape {
    Short,
    SlowUpload,
    SlowDownload,
    Long,
    SlowBoth,
}

impl SessionShape {
    const fn for_sequence(profile: Profile, sequence: usize) -> Self {
        if !matches!(profile, Profile::Mixed) {
            return Self::Short;
        }
        match sequence % 5 {
            0 => Self::Short,
            1 => Self::SlowUpload,
            2 => Self::SlowDownload,
            3 => Self::Long,
            _ => Self::SlowBoth,
        }
    }

    const fn marker(self) -> u8 {
        match self {
            Self::Short => 0x11,
            Self::SlowUpload => 0x22,
            Self::SlowDownload => 0x33,
            Self::Long => 0x44,
            Self::SlowBoth => 0x55,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::SlowUpload => "slow-upload",
            Self::SlowDownload => "slow-download",
            Self::Long => "long",
            Self::SlowBoth => "slow-both",
        }
    }

    const fn from_marker(marker: u8) -> Option<Self> {
        match marker {
            0x11 => Some(Self::Short),
            0x22 => Some(Self::SlowUpload),
            0x33 => Some(Self::SlowDownload),
            0x44 => Some(Self::Long),
            0x55 => Some(Self::SlowBoth),
            _ => None,
        }
    }

    const fn slow_upload(self) -> bool {
        matches!(self, Self::SlowUpload | Self::SlowBoth)
    }

    const fn slow_download(self) -> bool {
        matches!(self, Self::SlowDownload | Self::SlowBoth)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ShapeCounts {
    short: usize,
    slow_upload: usize,
    slow_download: usize,
    long: usize,
    slow_both: usize,
}

impl ShapeCounts {
    fn record(&mut self, shape: SessionShape) {
        let count = match shape {
            SessionShape::Short => &mut self.short,
            SessionShape::SlowUpload => &mut self.slow_upload,
            SessionShape::SlowDownload => &mut self.slow_download,
            SessionShape::Long => &mut self.long,
            SessionShape::SlowBoth => &mut self.slow_both,
        };
        *count = count.saturating_add(1);
    }

    fn expected(args: Args) -> Self {
        let mut counts = Self::default();
        for sequence in 0..args.logical_sessions() {
            counts.record(SessionShape::for_sequence(args.profile, sequence));
        }
        counts
    }
}

#[derive(Debug)]
struct ClientSuccess {
    establishment: Duration,
    total: Duration,
    bytes: usize,
    shape: SessionShape,
}

#[derive(Debug)]
struct ClientFailure {
    category: &'static str,
    sequence: usize,
    shape: SessionShape,
    stage: &'static str,
    io_kind: Option<io::ErrorKind>,
    raw_os_error: Option<i32>,
    bytes_completed: Option<usize>,
    bytes_expected: usize,
    elapsed: Duration,
}

impl ClientFailure {
    const fn non_io(
        category: &'static str,
        sequence: usize,
        shape: SessionShape,
        stage: &'static str,
        bytes_completed: Option<usize>,
        bytes_expected: usize,
        elapsed: Duration,
    ) -> Self {
        Self {
            category,
            sequence,
            shape,
            stage,
            io_kind: None,
            raw_os_error: None,
            bytes_completed,
            bytes_expected,
            elapsed,
        }
    }
}

#[derive(Clone, Copy)]
struct ClientFailureContext {
    sequence: usize,
    shape: SessionShape,
    started: Instant,
}

impl ClientFailureContext {
    fn non_io(
        self,
        category: &'static str,
        stage: &'static str,
        bytes_completed: Option<usize>,
        bytes_expected: usize,
    ) -> ClientFailure {
        ClientFailure::non_io(
            category,
            self.sequence,
            self.shape,
            stage,
            bytes_completed,
            bytes_expected,
            self.started.elapsed(),
        )
    }

    fn io(
        self,
        category: &'static str,
        stage: &'static str,
        error: &io::Error,
        bytes_completed: Option<usize>,
        bytes_expected: usize,
    ) -> ClientFailure {
        ClientFailure {
            category,
            sequence: self.sequence,
            shape: self.shape,
            stage,
            io_kind: Some(error.kind()),
            raw_os_error: error.raw_os_error(),
            bytes_completed,
            bytes_expected,
            elapsed: self.started.elapsed(),
        }
    }
}

type ClientResult = Result<ClientSuccess, ClientFailure>;

#[derive(Clone, Debug, Default)]
struct TargetReport {
    accepted: usize,
    completed: usize,
    bytes_read: u64,
    bytes_written: u64,
    io_errors: usize,
    task_timeouts: usize,
    task_panics: usize,
    owner_errors: usize,
    shapes: ShapeCounts,
}

#[derive(Clone, Debug, Default)]
struct ApplicationReport {
    claimed: usize,
    end_of_stream: usize,
    cancelled: usize,
    blocked: usize,
    errors: usize,
    task_timeouts: usize,
    task_panics: usize,
    claim_errors: usize,
    owner_errors: usize,
}

#[derive(Debug)]
struct RoundResult {
    elapsed: Duration,
    shutdown: Duration,
    successes: Vec<ClientSuccess>,
    failures: BTreeMap<&'static str, usize>,
    client_failures: Vec<ClientFailure>,
    target: TargetReport,
    applications: ApplicationReport,
    client: Arc<VlessXhttpH3ClientEndpointReport>,
    server: Option<XhttpH3PacketEndpointReport>,
    dial_calls: usize,
    target_rebind: bool,
    server_rebind: bool,
}

#[derive(Default)]
struct StartGate {
    state: Mutex<bool>,
    ready: Condvar,
}

impl StartGate {
    fn wait(&self) {
        let mut open = self.state.lock().expect("start gate poisoned");
        while !*open {
            open = self.ready.wait(open).expect("start gate poisoned");
        }
    }

    fn open(&self) {
        *self.state.lock().expect("start gate poisoned") = true;
        self.ready.notify_all();
    }
}

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("AsIs routing must not resolve the benchmark domain")
    }
}

struct RecordingDialer {
    endpoint: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for RecordingDialer {
    type Connection = std::net::TcpStream;

    fn dial(&self, _target: &RoutingDestination) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let stream = std::net::TcpStream::connect(self.endpoint)
            .map_err(|error| DialError::new(error.to_string()))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|error| DialError::new(error.to_string()))?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|error| DialError::new(error.to_string()))?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

type BenchmarkService = VlessTcpService<NeverResolver, RecordingDialer, FirstAddress>;

fn h3_tls() -> (
    weneed_h3_transport::quinn::ServerConfig,
    rustls::RootCertStore,
) {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let certified = rcgen::generate_simple_self_signed(vec![H3_SERVER_NAME.to_owned()])
        .expect("rcgen certificate");
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server =
        weneed_h3_transport::tls::server_config(vec![certificate.clone()], private_key.into())
            .expect("H3 benchmark server TLS");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("H3 benchmark root");
    (server, roots)
}

fn benchmark_core() -> weneed_config_adapter::CoreConfigPlan {
    parse_core_config_json(&format!(
        r#"{{
            "inbounds":[{{
                "protocol":"vless","port":443,
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","email":"h3-bench@example.com"}}],
                    "decryption":"none"
                }}
            }}],
            "outbounds":[{{"protocol":"direct","tag":"selected"}}]
        }}"#
    ))
    .expect("valid H3 benchmark core")
}

fn benchmark_outbound(server: SocketAddr, args: Args) -> weneed_config_adapter::OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"h3-concurrency-benchmark",
            "settings":{{
                "address":"{}","port":{},"id":"{VLESS_UUID}","encryption":"none"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"tls",
                "tlsSettings":{{"serverName":"{H3_SERVER_NAME}","alpn":["h3"]}},
                "xhttpSettings":{{
                    "host":"{H3_SERVER_NAME}","path":"/xhttp/","mode":"packet-up",
                    "uplinkDataPlacement":"body","scMaxEachPostBytes":4096,
                    "scMaxBufferedPosts":8,"scStreamUpServerSecs":20,
                    "xmux":{{
                        "maxConcurrency":{},
                        "maxConnections":{},
                        "cMaxReuseTimes":{},
                        "hMaxRequestTimes":{H3_MAX_REQUEST_TIMES},
                        "hMaxReusableSecs":600
                    }}
                }}
            }}
        }}"#,
        server.ip(),
        server.port(),
        args.profile.logical_sessions_per_parent(),
        args.xmux_connection_cap(),
        args.profile.c_max_reuse_times(),
    ))
    .expect("valid H3 benchmark outbound")
}

fn client_policy() -> VlessXhttpH3ClientEndpointPolicy {
    VlessXhttpH3ClientEndpointPolicy::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), IO_TIMEOUT)
        .expect("valid H3 benchmark endpoint policy")
}

fn bind_target_listener() -> std::io::Result<StdTcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    socket.listen(TARGET_LISTENER_BACKLOG_ARGUMENT)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

fn rebinds_tcp(address: SocketAddr) -> bool {
    StdTcpListener::bind(address).is_ok()
}

fn spawn_target_owner(
    listener: StdTcpListener,
    expected: usize,
    payload_bytes: usize,
    cancellation: CancellationToken,
) -> thread::JoinHandle<TargetReport> {
    thread::Builder::new()
        .name("h3-bench-target-owner".to_owned())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            else {
                return TargetReport {
                    owner_errors: 1,
                    ..TargetReport::default()
                };
            };
            runtime.block_on(run_target(listener, expected, payload_bytes, cancellation))
        })
        .expect("spawn H3 benchmark target owner")
}

async fn run_target(
    listener: StdTcpListener,
    expected: usize,
    payload_bytes: usize,
    cancellation: CancellationToken,
) -> TargetReport {
    let Ok(listener) = TcpListener::from_std(listener) else {
        return TargetReport {
            owner_errors: 1,
            ..TargetReport::default()
        };
    };
    let mut result = TargetReport::default();
    let mut connections = JoinSet::new();
    while result.accepted < expected {
        tokio::select! {
            () = cancellation.cancelled() => break,
            accepted = listener.accept() => if let Ok((socket, _)) = accepted {
                result.accepted = result.accepted.saturating_add(1);
                connections.spawn(async move {
                    match timeout(IO_TIMEOUT, serve_target(socket, payload_bytes)).await {
                        Ok(result) => TargetAttempt::Completed(result),
                        Err(_) => TargetAttempt::TimedOut,
                    }
                });
            } else {
                result.io_errors = result.io_errors.saturating_add(1);
                break;
            },
        }
    }
    drop(listener);
    while let Some(joined) = connections.join_next().await {
        match joined {
            Ok(TargetAttempt::Completed(Ok((bytes_read, bytes_written, shape)))) => {
                result.completed = result.completed.saturating_add(1);
                result.bytes_read = result.bytes_read.saturating_add(bytes_read as u64);
                result.bytes_written = result.bytes_written.saturating_add(bytes_written as u64);
                result.shapes.record(shape);
            }
            Ok(TargetAttempt::Completed(Err(()))) => {
                result.io_errors = result.io_errors.saturating_add(1);
            }
            Ok(TargetAttempt::TimedOut) => {
                result.task_timeouts = result.task_timeouts.saturating_add(1);
            }
            Err(_) => result.task_panics = result.task_panics.saturating_add(1),
        }
    }
    result
}

enum TargetAttempt {
    Completed(Result<(usize, usize, SessionShape), ()>),
    TimedOut,
}

async fn serve_target(
    mut socket: tokio::net::TcpStream,
    payload_bytes: usize,
) -> Result<(usize, usize, SessionShape), ()> {
    let _ = socket.set_nodelay(true);
    socket.write_all(TARGET_READY).await.map_err(|_| ())?;
    socket.flush().await.map_err(|_| ())?;
    let mut payload = vec![0_u8; payload_bytes];
    socket.read_exact(&mut payload).await.map_err(|_| ())?;
    let shape = payload
        .first()
        .and_then(|marker| SessionShape::from_marker(*marker))
        .ok_or(())?;
    if shape == SessionShape::Long {
        sleep(LONG_SESSION_DELAY).await;
    }
    if shape.slow_download() {
        for chunk in payload.chunks(SLOW_IO_CHUNK_BYTES) {
            socket.write_all(chunk).await.map_err(|_| ())?;
            socket.flush().await.map_err(|_| ())?;
            sleep(SLOW_IO_DELAY).await;
        }
    } else {
        socket.write_all(&payload).await.map_err(|_| ())?;
    }
    socket.flush().await.map_err(|_| ())?;
    socket.shutdown().await.map_err(|_| ())?;
    Ok((payload.len(), payload.len() + TARGET_READY.len(), shape))
}

fn spawn_application_owner(
    server: Arc<XhttpH3PacketServerEndpoint>,
    service: Arc<BenchmarkService>,
    expected: usize,
    cancellation: CancellationToken,
) -> thread::JoinHandle<ApplicationReport> {
    thread::Builder::new()
        .name("h3-bench-application-owner".to_owned())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            else {
                return ApplicationReport {
                    owner_errors: 1,
                    ..ApplicationReport::default()
                };
            };
            runtime.block_on(run_applications(server, service, expected, cancellation))
        })
        .expect("spawn H3 benchmark application owner")
}

async fn run_applications(
    server: Arc<XhttpH3PacketServerEndpoint>,
    service: Arc<BenchmarkService>,
    expected: usize,
    cancellation: CancellationToken,
) -> ApplicationReport {
    let mut result = ApplicationReport::default();
    let mut applications = JoinSet::new();
    while result.claimed < expected {
        tokio::select! {
            () = cancellation.cancelled() => break,
            () = sleep(POLL_INTERVAL) => match server.take_ready_application() {
                Ok(Some(application)) => {
                    result.claimed = result.claimed.saturating_add(1);
                    let service = Arc::clone(&service);
                    applications.spawn(async move {
                        match timeout(IO_TIMEOUT, service.handle_xhttp_application(application)).await {
                            Ok(result) => ApplicationAttempt::Completed(result.map_err(|_| ())),
                            Err(_) => ApplicationAttempt::TimedOut,
                        }
                    });
                }
                Ok(None) => {}
                Err(_) => {
                    result.claim_errors = result.claim_errors.saturating_add(1);
                    break;
                }
            },
        }
    }
    while let Some(joined) = applications.join_next().await {
        match joined {
            Ok(ApplicationAttempt::Completed(Ok(
                XhttpVlessApplicationTermination::EndOfStream,
            ))) => result.end_of_stream = result.end_of_stream.saturating_add(1),
            Ok(ApplicationAttempt::Completed(Ok(XhttpVlessApplicationTermination::Cancelled))) => {
                result.cancelled = result.cancelled.saturating_add(1);
            }
            Ok(ApplicationAttempt::Completed(Ok(XhttpVlessApplicationTermination::Blocked))) => {
                result.blocked = result.blocked.saturating_add(1);
            }
            Ok(ApplicationAttempt::Completed(Err(()))) => {
                result.errors = result.errors.saturating_add(1);
            }
            Ok(ApplicationAttempt::TimedOut) => {
                result.task_timeouts = result.task_timeouts.saturating_add(1);
            }
            Err(_) => result.task_panics = result.task_panics.saturating_add(1),
        }
    }
    result
}

enum ApplicationAttempt {
    Completed(Result<XhttpVlessApplicationTermination, ()>),
    TimedOut,
}
fn read_exact_counted<R>(reader: &mut R, buffer: &mut [u8]) -> Result<usize, (io::Error, usize)>
where
    R: Read + ?Sized,
{
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err((
                    io::Error::new(io::ErrorKind::UnexpectedEof, "short read"),
                    filled,
                ));
            }
            Ok(count) => filled += count,
            Err(error) => return Err((error, filled)),
        }
    }
    Ok(filled)
}

fn read_target_ready<R>(reader: &mut R, context: ClientFailureContext) -> Result<(), ClientFailure>
where
    R: Read + ?Sized,
{
    let mut ready = [0_u8; TARGET_READY.len()];
    read_exact_counted(reader, &mut ready).map_err(|(error, bytes_read)| {
        context.io(
            "client-ready-read",
            "ready-read",
            &error,
            Some(bytes_read),
            ready.len(),
        )
    })?;
    if &ready != TARGET_READY {
        return Err(context.non_io(
            "target-ready-mismatch",
            "ready-verify",
            Some(ready.len()),
            ready.len(),
        ));
    }
    Ok(())
}

fn write_client_payload<W>(
    writer: &mut W,
    payload: &[u8],
    context: ClientFailureContext,
) -> Result<(), ClientFailure>
where
    W: Write + ?Sized,
{
    if context.shape.slow_upload() {
        for chunk in payload.chunks(SLOW_IO_CHUNK_BYTES) {
            writer.write_all(chunk).map_err(|error| {
                context.io("client-write", "upload-write", &error, None, chunk.len())
            })?;
            writer
                .flush()
                .map_err(|error| context.io("client-flush", "upload-flush", &error, None, 0))?;
            thread::sleep(SLOW_IO_DELAY);
        }
    } else {
        writer.write_all(payload).map_err(|error| {
            context.io("client-write", "upload-write", &error, None, payload.len())
        })?;
    }
    writer
        .flush()
        .map_err(|error| context.io("client-flush", "upload-flush", &error, None, 0))
}

fn read_client_response<R>(
    reader: &mut R,
    payload: &[u8],
    context: ClientFailureContext,
) -> Result<(), ClientFailure>
where
    R: Read + ?Sized,
{
    let mut response = vec![0_u8; payload.len()];
    read_exact_counted(reader, &mut response).map_err(|(error, bytes_read)| {
        context.io(
            "client-read",
            "response-read",
            &error,
            Some(bytes_read),
            response.len(),
        )
    })?;
    if response != payload {
        return Err(context.non_io(
            "payload-mismatch",
            "response-verify",
            Some(response.len()),
            response.len(),
        ));
    }
    let mut eof = [0_u8; 1];
    match reader.read(&mut eof) {
        Ok(0) => {}
        Ok(read) => {
            return Err(context.non_io(
                "missing-response-eof",
                "response-eof-verify",
                Some(read),
                0,
            ));
        }
        Err(error) => {
            return Err(context.io("client-eof-read", "response-eof-read", &error, Some(0), 0));
        }
    }
    Ok(())
}

fn run_client(
    client: &VlessXhttpH3ClientEndpoint,
    sequence: usize,
    payload_bytes: usize,
    target_port: u16,
    profile: Profile,
    request_cancellation: &CancellationToken,
) -> ClientResult {
    let started = Instant::now();
    let shape = SessionShape::for_sequence(profile, sequence);
    let context = ClientFailureContext {
        sequence,
        shape,
        started,
    };
    let destination = RoutingDestination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        target_port,
    );
    let session = client
        .establish(
            &destination,
            started + ESTABLISH_BUDGET,
            request_cancellation,
        )
        .map_err(|error| context.non_io(establishment_failure(error), "establish", None, 0))?;
    let establishment = started.elapsed();
    if session.body_mode() != VlessBodyMode::Plain {
        return Err(context.non_io("unexpected-body-mode", "body-mode", None, 0));
    }
    let payload = benchmark_payload(sequence, payload_bytes, shape);
    let (mut reader, mut writer) = session.into_parts();
    read_target_ready(&mut reader, context)?;
    write_client_payload(&mut writer, &payload, context)?;
    read_client_response(&mut reader, &payload, context)?;
    drop((reader, writer));
    Ok(ClientSuccess {
        establishment,
        total: started.elapsed(),
        bytes: payload_bytes,
        shape,
    })
}

const fn establishment_failure(error: VlessXhttpClientSessionError) -> &'static str {
    match error {
        VlessXhttpClientSessionError::Cancelled => "establish-cancelled",
        VlessXhttpClientSessionError::DeadlineExceeded => "establish-deadline",
        VlessXhttpClientSessionError::Transport => "establish-transport",
        VlessXhttpClientSessionError::Vless => "establish-vless",
        VlessXhttpClientSessionError::Internal => "establish-internal",
    }
}

fn benchmark_payload(sequence: usize, payload_bytes: usize, shape: SessionShape) -> Vec<u8> {
    let sequence = sequence as u64;
    let mut payload = (0..payload_bytes)
        .map(|offset| {
            let offset = offset as u64;
            sequence
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left((offset & 63) as u32)
                .wrapping_add(offset.wrapping_mul(0xd6e8_feb8_6659_fd93))
                .to_le_bytes()[0]
        })
        .collect::<Vec<u8>>();
    if let Some(first) = payload.first_mut() {
        *first = shape.marker();
    }
    payload
}
#[allow(clippy::too_many_lines, reason = "H3 concurrency benchmark round executes target setup, QUIC/H3 client load wave, shutdown, and metric collection sequentially")] // 与 H1 bench 同口径的完整组装面。
fn run_round(
    args: Args,
    server_config: &weneed_h3_transport::quinn::ServerConfig,
    roots: &rustls::RootCertStore,
    phase: &str,
    round: usize,
) -> RoundResult {
    let normal_deadline = Instant::now() + weneed_h3_transport::endpoint::NORMAL_SHUTDOWN_BUDGET;
    let target_listener = bind_target_listener().expect("bind H3 benchmark target listener");
    let target_address = target_listener
        .local_addr()
        .expect("read H3 benchmark target address");
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let core = benchmark_core();
    let service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&dial_calls),
            },
            FirstAddress,
        )
        .expect("build H3 benchmark VLESS service"),
    );
    let placeholder = benchmark_outbound("127.0.0.1:1".parse().expect("literal address"), args);
    let xhttp = placeholder
        .stream()
        .expect("benchmark outbound stream")
        .xhttp()
        .expect("benchmark XHTTP plan")
        .clone();
    let server = Arc::new(
        XhttpH3PacketServerEndpoint::spawn(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &xhttp,
            server_config.clone(),
        )
        .expect("spawn H3 benchmark server"),
    );
    let server_address = server.local_address();
    let server_observer = server.observer();

    let outbound = benchmark_outbound(server_address, args);
    let client = Arc::new(
        VlessXhttpH3ClientEndpointPlan::from_outbound(&outbound, client_policy())
            .expect("compile H3 benchmark client")
            .spawn(server_address, roots.clone())
            .expect("spawn H3 benchmark client"),
    );

    let target_cancellation = CancellationToken::new();
    let target_owner = spawn_target_owner(
        target_listener,
        args.logical_sessions(),
        args.payload_bytes,
        target_cancellation.clone(),
    );
    let application_cancellation = CancellationToken::new();
    let application_owner = spawn_application_owner(
        Arc::clone(&server),
        Arc::clone(&service),
        args.logical_sessions(),
        application_cancellation.clone(),
    );

    let request_cancellation = CancellationToken::new();
    let mut failures = BTreeMap::new();
    let mut successes = Vec::with_capacity(args.logical_sessions());
    let mut client_failures = Vec::new();
    let mut started = None;
    let residence_started = Instant::now();
    for wave in 0..args.waves.saturating_mul(args.resident_rounds) {
        let wave_started = Instant::now();
        let successes_before_wave = successes.len();
        let gate = Arc::new(StartGate::default());
        let mut client_threads = Vec::with_capacity(args.concurrency);
        for sequence_in_wave in 0..args.concurrency {
            let sequence = wave
                .saturating_mul(args.concurrency)
                .saturating_add(sequence_in_wave);
            let gate = Arc::clone(&gate);
            let client = Arc::clone(&client);
            let request_cancellation = request_cancellation.clone();
            if let Ok(worker) = thread::Builder::new()
                .name(format!("h3-bench-client-{wave}-{sequence_in_wave}"))
                .stack_size(CLIENT_THREAD_STACK_BYTES)
                .spawn(move || {
                    gate.wait();
                    run_client(
                        &client,
                        sequence,
                        args.payload_bytes,
                        target_address.port(),
                        args.profile,
                        &request_cancellation,
                    )
                })
            {
                client_threads.push((sequence, worker));
            } else {
                let failure = ClientFailure::non_io(
                    "client-thread-spawn",
                    sequence,
                    SessionShape::for_sequence(args.profile, sequence),
                    "thread-spawn",
                    None,
                    0,
                    Duration::ZERO,
                );
                *failures.entry(failure.category).or_insert(0) += 1;
                client_failures.push(failure);
            }
        }
        let round_started = *started.get_or_insert_with(Instant::now);
        gate.open();
        for (sequence, client_thread) in client_threads {
            match client_thread.join() {
                Ok(Ok(success)) => successes.push(success),
                Ok(Err(failure)) => {
                    *failures.entry(failure.category).or_insert(0) += 1;
                    client_failures.push(failure);
                }
                Err(_) => {
                    let failure = ClientFailure::non_io(
                        "client-thread-panic",
                        sequence,
                        SessionShape::for_sequence(args.profile, sequence),
                        "thread-join",
                        None,
                        0,
                        round_started.elapsed(),
                    );
                    *failures.entry(failure.category).or_insert(0) += 1;
                    client_failures.push(failure);
                }
            }
        }
        println!(
            "H3_CONCURRENCY_RESIDENT_ROUND|phase={phase}|round={round}|resident_round={}|wave={}|resident_rounds={}|sessions={}|success={}|failure={}|server_address={server_address}|same_server_endpoint=true|same_client_endpoint=true|elapsed_us={}|residence_elapsed_us={}",
            wave / args.waves + 1,
            wave % args.waves + 1,
            args.resident_rounds,
            args.concurrency,
            successes.len().saturating_sub(successes_before_wave),
            args.concurrency
                .saturating_sub(successes.len().saturating_sub(successes_before_wave)),
            wave_started.elapsed().as_micros(),
            residence_started.elapsed().as_micros(),
        );
        let _ = io::stdout().flush();
    }
    let elapsed = started.expect("at least one wave is configured").elapsed();
    println!(
        "H3_CONCURRENCY_DATA_COMPLETE|phase={phase}|round={round}|logical_sessions={}|success={}|failure={}|verified_payload_bytes={}|elapsed_us={}",
        args.logical_sessions(),
        successes.len(),
        args.logical_sessions().saturating_sub(successes.len()),
        successes.iter().map(|success| success.bytes).sum::<usize>(),
        elapsed.as_micros(),
    );
    let _ = io::stdout().flush();
    print_server_lifecycle(phase, round, "before_terminal", &server_observer.snapshot());

    let shutdown_started = Instant::now();
    terminal_stage(phase, round, "stop_accept_owners", "start", None);
    let stage_started = Instant::now();
    if successes.len() != args.logical_sessions() {
        request_cancellation.cancel();
    }
    target_cancellation.cancel();
    application_cancellation.cancel();
    terminal_stage(
        phase,
        round,
        "stop_accept_owners",
        "ok",
        Some(stage_started.elapsed()),
    );
    terminal_stage(phase, round, "target_join", "start", None);
    let stage_started = Instant::now();
    let target = if let Ok(report) = target_owner.join() {
        report
    } else {
        *failures.entry("target-owner-panic").or_insert(0) += 1;
        TargetReport {
            owner_errors: 1,
            ..TargetReport::default()
        }
    };
    terminal_stage(
        phase,
        round,
        "target_join",
        "complete",
        Some(stage_started.elapsed()),
    );
    terminal_stage(phase, round, "application_join", "start", None);
    let stage_started = Instant::now();
    let applications = if let Ok(report) = application_owner.join() {
        report
    } else {
        *failures.entry("application-owner-panic").or_insert(0) += 1;
        ApplicationReport {
            owner_errors: 1,
            ..ApplicationReport::default()
        }
    };
    terminal_stage(
        phase,
        round,
        "application_join",
        "complete",
        Some(stage_started.elapsed()),
    );

    terminal_stage(phase, round, "client_pool_total", "start", None);
    let stage_started = Instant::now();
    let client_report = client.shutdown_with_deadline(normal_deadline);
    drop(client);
    let client_pool_shutdown = stage_started.elapsed();
    terminal_stage(
        phase,
        round,
        "client_pool_total",
        "complete",
        Some(client_pool_shutdown),
    );
    drop(service);
    terminal_stage(phase, round, "server_total", "start", None);
    let stage_started = Instant::now();
    let server_report = match Arc::try_unwrap(server) {
        Ok(server) => match server.shutdown_with_deadline(normal_deadline) {
            Ok(report) => Some(report),
            Err(error) => {
                println!("H3_CONCURRENCY_SERVER_SHUTDOWN_ERROR|{error}");
                *failures.entry("server-shutdown-error").or_insert(0) += 1;
                None
            }
        },
        Err(server) => {
            drop(server);
            *failures.entry("server-owner-leaked").or_insert(0) += 1;
            None
        }
    };
    let server_shutdown_elapsed = stage_started.elapsed();
    print_server_lifecycle(phase, round, "after_terminal", &server_observer.snapshot());
    terminal_stage(
        phase,
        round,
        "server_total",
        if server_report.is_some() {
            "ok"
        } else {
            "failed"
        },
        Some(server_shutdown_elapsed),
    );
    terminal_stage(phase, round, "target_rebind", "start", None);
    let stage_started = Instant::now();
    let target_rebind = rebinds_tcp(target_address);
    // A successful endpoint report already required its one UDP rebind after
    // the owned runtime/socket were released. Do not bind the same port again
    // merely to repeat that observation outside the endpoint owner.
    let server_rebind = server_report.is_some();
    terminal_stage(
        phase,
        round,
        "target_rebind",
        if target_rebind && server_rebind {
            "ok"
        } else {
            "failed"
        },
        Some(stage_started.elapsed()),
    );
    let shutdown = shutdown_started.elapsed();
    terminal_stage(phase, round, "total", "complete", Some(shutdown));

    RoundResult {
        elapsed,
        shutdown,
        successes,
        failures,
        client_failures,
        target,
        applications,
        client: client_report,
        server: server_report,
        dial_calls: dial_calls.load(Ordering::SeqCst),
        target_rebind,
        server_rebind,
    }
}

fn terminal_stage(phase: &str, round: usize, stage: &str, status: &str, elapsed: Option<Duration>) {
    let elapsed_us = elapsed.map_or_else(
        || "unavailable".to_owned(),
        |value| value.as_micros().to_string(),
    );
    println!(
        "H3_CONCURRENCY_TERMINAL_STAGE|phase={phase}|round={round}|stage={stage}|status={status}|elapsed_us={elapsed_us}"
    );
    let _ = io::stdout().flush();
}

fn print_server_lifecycle(
    phase: &str,
    round: usize,
    point: &str,
    snapshot: &weneed_runtime::H3ServerLifecycleSnapshot,
) {
    let live_sessions = snapshot
        .live_sessions
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let shutdown_us = snapshot.shutdown_elapsed.map_or_else(
        || "unavailable".to_owned(),
        |value| value.as_micros().to_string(),
    );
    let quic_before_idle = snapshot
        .quic_connections_before_idle
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let quic_after_idle = snapshot
        .quic_connections_after_idle
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let max_connection_rtt_us = snapshot.max_connection_rtt.map_or_else(
        || "unavailable".to_owned(),
        |value| value.as_micros().to_string(),
    );
    let idle_wait_budget_us = snapshot.idle_wait_budget.map_or_else(
        || "unavailable".to_owned(),
        |value| value.as_micros().to_string(),
    );
    let live = snapshot.transport;
    let peak = snapshot.peak_transport;
    println!(
        "H3_CONCURRENCY_SERVER_LIFECYCLE|phase={phase}|round={round}|point={point}|live_sessions={live_sessions}|accepted_connections={}|accepted_requests={}|completed_connections={}|completed_requests={}|transport_endpoints={}|transport_connections={}|transport_requests={}|transport_tasks={}|transport_listeners={}|peak_endpoints={}|peak_connections={}|peak_requests={}|peak_tasks={}|peak_listeners={}|observations_dropped={}|shutdown_us={shutdown_us}|peak_sampling=admission-completion|stages_dropped={}|quic_connections_before_idle={quic_before_idle}|quic_connections_after_idle={quic_after_idle}|max_connection_rtt_us={max_connection_rtt_us}|peer_close_frames_observed={}|observed_closed_connections={}|close_deadline_coverage_complete={}|idle_wait_budget_us={idle_wait_budget_us}",
        snapshot.accepted_connections,
        snapshot.accepted_requests,
        snapshot.completed_connections,
        snapshot.completed_requests,
        live.endpoints,
        live.connections,
        live.requests,
        live.tasks,
        live.listeners,
        peak.endpoints,
        peak.connections,
        peak.requests,
        peak.tasks,
        peak.listeners,
        snapshot.observations_dropped,
        snapshot.stages_dropped,
        snapshot.peer_close_frames_observed,
        snapshot.observed_closed_connections,
        snapshot.close_deadline_coverage_complete,
    );
    for stage in &snapshot.stages {
        let connection_id = stage
            .connection_id
            .map_or_else(|| "none".to_owned(), |value| value.to_string());
        let elapsed_us = stage.elapsed.map_or_else(
            || "unavailable".to_owned(),
            |value| value.as_micros().to_string(),
        );
        let succeeded = stage
            .succeeded
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
        println!(
            "H3_CONCURRENCY_SERVER_STAGE|phase={phase}|round={round}|point={point}|connection_id={connection_id}|stage={}|elapsed_us={elapsed_us}|succeeded={succeeded}",
            stage.name
        );
    }
    println!(
        "H3_CONCURRENCY_SERVER_WORK|phase={phase}|round={round}|point={point}|failed_requests={}|failed_connections={}|request_failure_records={}|request_failures_dropped={}",
        snapshot.failed_requests,
        snapshot.failed_connections,
        snapshot.request_failures.len(),
        snapshot.request_failures_dropped,
    );
    for failure in &snapshot.request_failures {
        let request = &failure.request;
        println!(
            "H3_CONCURRENCY_REQUEST_FAILURE|phase={phase}|round={round}|point={point}|request_index={}|connection_id={}|remote={}|stream_id={}|session={:?}|sequence={:?}|role={}|operation={:?}|finish_phase={:?}|scope={:?}|elapsed_us={}|error={:?}",
            request.request_index(),
            request.connection_id(),
            request.remote_address(),
            request.stream_id(),
            request.session_id(),
            request.sequence(),
            request.role(),
            failure.operation,
            failure.finish_phase,
            failure.scope,
            failure.elapsed.as_micros(),
            failure.error,
        );
    }
    print_admission_lifecycle(phase, round, point, snapshot);
    let _ = io::stdout().flush();
}

fn print_admission_lifecycle(
    phase: &str,
    round: usize,
    point: &str,
    snapshot: &weneed_runtime::H3ServerLifecycleSnapshot,
) {
    let handshakes = snapshot
        .endpoint_accepted_handshakes
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    println!(
        "H3_CONCURRENCY_ADMISSION_SUMMARY|phase={phase}|round={round}|point={point}|endpoint_accepted_handshakes={handshakes}|pending_admissions={}|peak_pending_admissions={}|admission_records={}|admission_dropped={}|connection_close_records={}|connection_closes_dropped={}",
        snapshot.pending_admissions,
        snapshot.peak_pending_admissions,
        snapshot.admission_stages.len(),
        snapshot.admission_stages_dropped,
        snapshot.connection_closes.len(),
        snapshot.connection_closes_dropped,
    );
    println!(
        "H3_CONCURRENCY_UDP_RECEIVE_BUFFER|phase={phase}|round={round}|point={point}|before={:?}|requested_minimum={:?}|actual={:?}|available={}|error={:?}",
        snapshot.udp_receive_buffer_before,
        snapshot.udp_receive_buffer_requested,
        snapshot.udp_receive_buffer_actual,
        snapshot.udp_receive_buffer_actual.is_some(),
        snapshot.udp_receive_buffer_error,
    );
    for stage in &snapshot.admission_stages {
        let elapsed_us = stage.elapsed.map_or_else(
            || "unavailable".to_owned(),
            |value| value.as_micros().to_string(),
        );
        println!(
            "H3_CONCURRENCY_ADMISSION_STAGE|phase={phase}|round={round}|point={point}|admission_id={}|stage={}|remote={:?}|connection_id={:?}|elapsed_us={elapsed_us}|succeeded={:?}|cancelled={}|error={:?}",
            stage.admission_id,
            stage.name,
            stage.remote_address,
            stage.connection_id,
            stage.succeeded,
            stage.cancelled,
            stage.error,
        );
    }
    for closed in &snapshot.connection_closes {
        let remaining_us = closed.close_deadline_remaining.map_or_else(
            || "unavailable".to_owned(),
            |value| value.as_micros().to_string(),
        );
        println!(
            "H3_CONCURRENCY_CONNECTION_CLOSE|phase={phase}|round={round}|point={point}|connection_id={}|rtt_us={}|close_deadline_remaining_us={remaining_us}|close_reason={:?}|h3_shutdown_error={:?}",
            closed.connection_id,
            closed.rtt.as_micros(),
            closed.close_reason,
            closed.h3_shutdown_error,
        );
    }
}

fn print_client_failure(phase: &str, round: usize, args: Args, failure: &ClientFailure) {
    println!(
        "H3_CONCURRENCY_CLIENT_FAILURE|phase={phase}|round={round}|profile={}|concurrency={}|waves={}|sequence={}|shape={}|category={}|stage={}|io_kind={:?}|raw_os_error={:?}|bytes_completed={:?}|bytes_expected={}|elapsed_us={}",
        args.profile.name(),
        args.concurrency,
        args.waves,
        failure.sequence,
        failure.shape.name(),
        failure.category,
        failure.stage,
        failure.io_kind,
        failure.raw_os_error,
        failure.bytes_completed,
        failure.bytes_expected,
        failure.elapsed.as_micros(),
    );
}

#[allow(clippy::too_many_lines, reason = "benchmark round formatter emits all H3 latency, throughput, and cleanup diagnostic fields in one block")] // 与 H1 bench 同口径的报告/断言面。
fn print_round(phase: &str, round: usize, args: Args, result: &RoundResult) -> bool {
    for failure in &result.client_failures {
        print_client_failure(phase, round, args, failure);
    }
    let mut establishment = result
        .successes
        .iter()
        .map(|success| success.establishment.as_micros())
        .collect::<Vec<_>>();
    let mut total = result
        .successes
        .iter()
        .map(|success| success.total.as_micros())
        .collect::<Vec<_>>();
    establishment.sort_unstable();
    total.sort_unstable();
    let successful_bytes = result
        .successes
        .iter()
        .map(|success| success.bytes)
        .sum::<usize>();
    let elapsed_micros = result.elapsed.as_micros().max(1);
    let successful_sessions = result.successes.len() as u128;
    let sessions_per_second_milli =
        successful_sessions.saturating_mul(1_000_000_000) / elapsed_micros;
    let application_bytes = (successful_bytes as u128).saturating_mul(2);
    let application_mib_per_second_milli =
        application_bytes.saturating_mul(1_000_000_000) / elapsed_micros / (1024 * 1024);
    let mut client_shapes = ShapeCounts::default();
    for success in &result.successes {
        client_shapes.record(success.shape);
    }
    let expected_shapes = ShapeCounts::expected(args);

    let (
        server_transport,
        server_live_sessions,
        server_accepted_connections,
        server_accepted_requests,
        server_present,
    ) = result.server.map_or_else(
        || {
            (
                weneed_h3_transport::task_runtime::Snapshot::ZERO,
                0,
                0,
                0,
                false,
            )
        },
        |report| {
            (
                report.transport(),
                report.live_sessions(),
                report.accepted_connections(),
                report.accepted_requests(),
                true,
            )
        },
    );
    let logical_sessions = args.logical_sessions();
    let expected_bytes = (logical_sessions as u64).saturating_mul(args.payload_bytes as u64);
    let expected_target_bytes_written = expected_bytes
        .saturating_add((logical_sessions as u64).saturating_mul(TARGET_READY.len() as u64));
    let parent_count_clean = if args.profile == Profile::Churn {
        result.client.parent_pools_observed() == logical_sessions
    } else {
        result.client.parent_pools_observed() > 0
            && result.client.parent_pools_observed() <= args.xmux_connection_cap()
    };
    let application_clean = result.applications.claimed == logical_sessions
        && result.applications.end_of_stream == logical_sessions
        && result.dial_calls == logical_sessions
        && result.applications.cancelled == 0
        && result.applications.blocked == 0
        && result.applications.errors == 0
        && result.applications.task_timeouts == 0
        && result.applications.task_panics == 0
        && result.applications.claim_errors == 0
        && result.applications.owner_errors == 0;
    let server_clean = server_present
        && server_live_sessions == 0
        && server_transport == weneed_h3_transport::task_runtime::Snapshot::ZERO
        && server_accepted_connections > 0
        && (server_accepted_requests as u64) >= (logical_sessions as u64).saturating_mul(2)
        && result.server_rebind;
    let clean = result.successes.len() == logical_sessions
        && result.failures.is_empty()
        && client_shapes == expected_shapes
        && result.target.accepted == logical_sessions
        && result.target.completed == logical_sessions
        && result.target.bytes_read == expected_bytes
        && result.target.bytes_written == expected_target_bytes_written
        && result.target.shapes == expected_shapes
        && result.target.io_errors == 0
        && result.target.task_timeouts == 0
        && result.target.task_panics == 0
        && result.target.owner_errors == 0
        && application_clean
        && result.client.sessions_aborted() == 0
        && parent_count_clean
        && result.client.parent_pools_closed() == result.client.parent_pools_observed()
        && result.client.parent_pools_failed() == 0
        && result.client.packet_ack_capability() == VlessXhttpPacketAckCapability::Supported
        && server_clean
        && result.target_rebind;

    println!(
        "H3_CONCURRENCY_ROUND|phase={phase}|round={round}|profile={}|concurrency={}|waves={}|logical_sessions={logical_sessions}|payload_bytes={}|success={}|failure={}|shape_short={}|shape_slow_upload={}|shape_slow_download={}|shape_long={}|shape_slow_both={}|elapsed_us={}|shutdown_us={}|sessions_per_second_milli={sessions_per_second_milli}|application_mib_per_second_milli={application_mib_per_second_milli}|establish_p50_us={}|establish_p95_us={}|establish_p99_us={}|total_p50_us={}|total_p95_us={}|total_p99_us={}|dial_calls={}|target_accepted={}|target_completed={}|target_bytes_read={}|target_bytes_written={}|target_io_errors={}|target_timeouts={}|target_panics={}|application_claimed={}|application_end_of_stream={}|application_cancelled={}|application_blocked={}|application_errors={}|application_timeouts={}|application_panics={}|application_claim_errors={}|client_sessions_aborted={}|client_parent_pools_observed={}|client_parent_pools_closed={}|client_parent_pools_failed={}|packet_ack={:?}|server_present={server_present}|server_live_sessions={server_live_sessions}|server_transport_endpoints={}|server_transport_connections={}|server_transport_requests={}|server_transport_tasks={}|server_transport_listeners={}|server_accepted_connections={}|server_accepted_requests={}|target_rebind={}|server_rebind={}|clean={clean}|failures={}",
        args.profile.name(),
        args.concurrency,
        args.waves,
        args.payload_bytes,
        result.successes.len(),
        logical_sessions.saturating_sub(result.successes.len()),
        result.target.shapes.short,
        result.target.shapes.slow_upload,
        result.target.shapes.slow_download,
        result.target.shapes.long,
        result.target.shapes.slow_both,
        result.elapsed.as_micros(),
        result.shutdown.as_micros(),
        percentile(&establishment, 50),
        percentile(&establishment, 95),
        percentile(&establishment, 99),
        percentile(&total, 50),
        percentile(&total, 95),
        percentile(&total, 99),
        result.dial_calls,
        result.target.accepted,
        result.target.completed,
        result.target.bytes_read,
        result.target.bytes_written,
        result.target.io_errors,
        result.target.task_timeouts,
        result.target.task_panics,
        result.applications.claimed,
        result.applications.end_of_stream,
        result.applications.cancelled,
        result.applications.blocked,
        result.applications.errors,
        result.applications.task_timeouts,
        result.applications.task_panics,
        result.applications.claim_errors,
        result.client.sessions_aborted(),
        result.client.parent_pools_observed(),
        result.client.parent_pools_closed(),
        result.client.parent_pools_failed(),
        result.client.packet_ack_capability(),
        server_transport.endpoints,
        server_transport.connections,
        server_transport.requests,
        server_transport.tasks,
        server_transport.listeners,
        server_accepted_connections,
        server_accepted_requests,
        result.target_rebind,
        result.server_rebind,
        format_failures(&result.failures),
    );
    clean
}

fn percentile(sorted: &[u128], percentage: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = percentage
        .saturating_mul(sorted.len().saturating_sub(1))
        .div_ceil(100);
    sorted[rank.min(sorted.len() - 1)]
}

fn format_failures(failures: &BTreeMap<&'static str, usize>) -> String {
    let formatted = failures
        .iter()
        .map(|(category, count)| format!("{category}x{count}"))
        .collect::<Vec<_>>()
        .join(",");
    if formatted.is_empty() {
        "none".to_owned()
    } else {
        formatted
    }
}

fn main() {
    let raw_arguments: Vec<String> = std::env::args().skip(1).collect();
    let (standard, bench_arguments) =
        runner_compat::extract(&raw_arguments, BENCH_VALUE_OPTIONS, false).unwrap_or_else(
            |error| {
                eprintln!("h3-concurrency argument error: {error}");
                std::process::exit(2);
            },
        );
    if standard.list {
        runner_compat::print_listing(&["h3_concurrency"], &standard);
        return;
    }
    let args = Args::parse(&bench_arguments).unwrap_or_else(|error| {
        eprintln!("h3-concurrency argument error: {error}");
        std::process::exit(2);
    });

    let (server_config, roots) = h3_tls();
    println!(
        "H3_CONCURRENCY_START|profile={}|concurrency={}|waves={}|logical_sessions={}|warmup={}|rounds={}|payload_bytes={}|target_ready_bytes_per_session={}|parent_logical_limit={}|parent_cap={}|xmux_connection_cap={}|c_max_reuse_times={}|h_max_request_times={H3_MAX_REQUEST_TIMES}|client_thread_stack_bytes={CLIENT_THREAD_STACK_BYTES}|server_registry_cap={REGISTRY_DEFAULT_CAP}|transport=loopback-udp-quic|route=vless-xhttp-h3-packet-up|tls_server_name={H3_SERVER_NAME}|resident_rounds={}",
        args.profile.name(),
        args.concurrency,
        args.waves,
        args.logical_sessions(),
        args.warmup,
        args.rounds,
        args.payload_bytes,
        TARGET_READY.len(),
        args.profile.logical_sessions_per_parent(),
        args.parent_cap(),
        args.xmux_connection_cap(),
        args.profile.c_max_reuse_times(),
        args.resident_rounds,
    );
    let mut clean = true;
    for index in 0..args.warmup {
        let result = run_round(args, &server_config, &roots, "warmup", index + 1);
        clean &= print_round("warmup", index + 1, args, &result);
    }
    for index in 0..args.rounds {
        let result = run_round(args, &server_config, &roots, "measure", index + 1);
        clean &= print_round("measure", index + 1, args, &result);
    }

    println!(
        "H3_CONCURRENCY_FINAL|profile={}|concurrency={}|waves={}|expected_sessions={}|parent_cap={}|xmux_connection_cap={}|clean={clean}|residual_owners=0",
        args.profile.name(),
        args.concurrency,
        args.waves,
        args.logical_sessions(),
        args.parent_cap(),
        args.xmux_connection_cap(),
    );
    if !clean {
        std::process::exit(4);
    }
}
