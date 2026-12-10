// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
#[cfg(windows)]
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::num::NonZeroUsize;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;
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
    DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError, ResolveQuery,
    Resolver,
};
use weneed_runtime::{
    AllowAllSocketPolicy, CancellationToken, H1CodecLimits, H1PacketPoolPolicy,
    H1ServerEndpointReport, H1ServerLifecycle, H1ServerPolicy, H1ServerTimeouts, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, PlatformNetworkReport,
    ReliableDownlinkRegistryPolicy, VlessBodyMode, VlessTcpService, VlessXhttpClientSessionError,
    VlessXhttpH1ClientEndpoint, VlessXhttpH1ClientEndpointPlan, VlessXhttpH1ClientEndpointPolicy,
    VlessXhttpH1ClientEndpointReport, VlessXhttpPacketAckCapability,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointReport, XhttpH1PacketServerEndpoint,
    XhttpVlessApplicationTermination,
};

mod runner_compat;

const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const FORCE_ABORT_TIMEOUT: Duration = Duration::from_secs(2);
const REPORT_THRESHOLD: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const MAX_CONCURRENCY: usize = 4_096;
const MAX_LOGICAL_SESSIONS: usize = 100_000;
const MAX_INTER_ROUND_QUIESCENCE_TIMEOUT_MS: usize = 900_000;
const LISTENER_BACKLOG: i32 = 4_096;
#[cfg(windows)]
const TARGET_LISTENER_BACKLOG_ARGUMENT: i32 = -LISTENER_BACKLOG;
#[cfg(not(windows))]
const TARGET_LISTENER_BACKLOG_ARGUMENT: i32 = LISTENER_BACKLOG;
#[cfg(windows)]
const TARGET_LISTENER_BACKLOG_SEMANTICS: &str = "windows-somaxconn-hint";
#[cfg(not(windows))]
const TARGET_LISTENER_BACKLOG_SEMANTICS: &str = "posix-positive-backlog";
const SHARED_LOGICAL_SESSIONS_PER_PARENT: usize = 3;
const REGISTRY_HEADROOM: usize = 64;
const REGISTRY_SESSION_ID_BYTES: usize = 256;
const SERVER_CONNECTION_HEADROOM: usize = 64;
const CLIENT_THREAD_STACK_BYTES: usize = 512 * 1_024;
const SLOW_IO_CHUNK_BYTES: usize = 256;
const SLOW_IO_DELAY: Duration = Duration::from_millis(2);
const LONG_SESSION_DELAY: Duration = Duration::from_millis(250);

/// Bench-specific options taking a value, mirrored from `Args::parse` so the
/// standard libtest argument extractor can forward them untouched.
const BENCH_VALUE_OPTIONS: &[&str] = &[
    "--concurrency",
    "--rounds",
    "--warmup",
    "--payload-bytes",
    "--waves",
    "--profile",
    "--external-official-server",
    "--inter-round-time-wait-ceiling",
    "--inter-round-quiescence-timeout-ms",
    "--inter-round-quiescence-poll-ms",
    "--inter-round-dynamic-port-start",
    "--inter-round-dynamic-port-count",
    "--inter-round-dynamic-port-ceiling",
];
const H1_INTEROP_HOST: &str = "www.microsoft.com";
const H1_MIN_XMUX_CONNECTIONS: usize = 2;
const H1_MAX_REQUEST_TIMES: usize = 100_000;
const TARGET_READY: &[u8; 8] = b"H1READY!";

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
            Self::Short | Self::Mixed => SHARED_LOGICAL_SESSIONS_PER_PARENT,
            Self::Churn => 1,
        }
    }

    const fn c_max_reuse_times(self) -> usize {
        match self {
            Self::Short | Self::Mixed => 0,
            Self::Churn => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerBackend {
    OwnedRust,
    ExternalOfficial(SocketAddr),
}

impl ServerBackend {
    const fn name(self) -> &'static str {
        match self {
            Self::OwnedRust => "rust",
            Self::ExternalOfficial(_) => "official",
        }
    }

    const fn expected_downlink(self) -> &'static str {
        match self {
            Self::OwnedRust => "reliable-packet-ack",
            Self::ExternalOfficial(_) => "ordinary-legacy",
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
    server_backend: ServerBackend,
    inter_round_time_wait_ceiling: Option<usize>,
    inter_round_dynamic_port_start: usize,
    inter_round_dynamic_port_count: usize,
    inter_round_dynamic_port_ceiling: usize,
    inter_round_quiescence_timeout_ms: usize,
    inter_round_quiescence_poll_ms: usize,
}

impl Args {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut parsed = Self {
            concurrency: 1,
            rounds: 1,
            warmup: 1,
            payload_bytes: 1_024,
            waves: 1,
            profile: Profile::Short,
            server_backend: ServerBackend::OwnedRust,
            inter_round_time_wait_ceiling: None,
            inter_round_dynamic_port_start: 49_152,
            inter_round_dynamic_port_count: 16_384,
            inter_round_dynamic_port_ceiling: 1_024,
            inter_round_quiescence_timeout_ms: 300_000,
            inter_round_quiescence_poll_ms: 1_000,
        };
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            if argument == "--bench" {
                continue;
            }
            let value = arguments
                .next()
                .ok_or_else(|| format!("missing value after {argument}"))?;
            if argument == "--profile" {
                parsed.profile = Profile::parse(value)?;
                continue;
            }
            if argument == "--external-official-server" {
                let address = value
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("invalid socket address for {argument}: {value}"))?;
                if !address.ip().is_loopback() || address.port() == 0 {
                    return Err(format!(
                        "external official server must be a non-zero loopback address; got {value}"
                    ));
                }
                parsed.server_backend = ServerBackend::ExternalOfficial(address);
                continue;
            }
            if argument == "--inter-round-time-wait-ceiling" {
                parsed.inter_round_time_wait_ceiling = Some(parse_usize_argument(argument, value)?);
                continue;
            }
            let target = match argument.as_str() {
                "--concurrency" => &mut parsed.concurrency,
                "--rounds" => &mut parsed.rounds,
                "--warmup" => &mut parsed.warmup,
                "--payload-bytes" => &mut parsed.payload_bytes,
                "--waves" => &mut parsed.waves,
                "--inter-round-quiescence-timeout-ms" => {
                    &mut parsed.inter_round_quiescence_timeout_ms
                }
                "--inter-round-quiescence-poll-ms" => &mut parsed.inter_round_quiescence_poll_ms,
                "--inter-round-dynamic-port-start" => &mut parsed.inter_round_dynamic_port_start,
                "--inter-round-dynamic-port-count" => &mut parsed.inter_round_dynamic_port_count,
                "--inter-round-dynamic-port-ceiling" => {
                    &mut parsed.inter_round_dynamic_port_ceiling
                }
                _ => return Err(format!("unknown argument: {argument}")),
            };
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
        let logical_sessions = self
            .concurrency
            .checked_mul(self.waves)
            .ok_or_else(|| "concurrency times waves overflows usize".to_owned())?;
        if logical_sessions > MAX_LOGICAL_SESSIONS {
            return Err(format!(
                "logical sessions must be at most {MAX_LOGICAL_SESSIONS}, got {logical_sessions}"
            ));
        }
        if self.payload_bytes == 0 || self.payload_bytes > 1024 * 1024 {
            return Err(format!(
                "payload bytes must be in 1..=1048576, got {}",
                self.payload_bytes
            ));
        }
        if self
            .inter_round_time_wait_ceiling
            .is_some_and(|ceiling| ceiling > usize::from(u16::MAX))
        {
            return Err("inter-round TIME_WAIT ceiling must fit in u16".to_owned());
        }
        let dynamic_port_end = self
            .inter_round_dynamic_port_start
            .checked_add(self.inter_round_dynamic_port_count)
            .ok_or_else(|| "inter-round dynamic port range overflows usize".to_owned())?;
        if self.inter_round_dynamic_port_start == 0
            || self.inter_round_dynamic_port_count == 0
            || dynamic_port_end > usize::from(u16::MAX) + 1
        {
            return Err(format!(
                "inter-round dynamic port range must fit in 1..=65535, got start={} count={}",
                self.inter_round_dynamic_port_start, self.inter_round_dynamic_port_count
            ));
        }
        if self.inter_round_dynamic_port_ceiling >= self.inter_round_dynamic_port_count {
            return Err(format!(
                "inter-round dynamic port ceiling must be below the range count, got ceiling={} count={}",
                self.inter_round_dynamic_port_ceiling, self.inter_round_dynamic_port_count
            ));
        }
        if self.inter_round_quiescence_timeout_ms == 0
            || self.inter_round_quiescence_timeout_ms > MAX_INTER_ROUND_QUIESCENCE_TIMEOUT_MS
        {
            return Err(format!(
                "inter-round quiescence timeout must be in 1..={MAX_INTER_ROUND_QUIESCENCE_TIMEOUT_MS}, got {}",
                self.inter_round_quiescence_timeout_ms
            ));
        }
        if !(100..=10_000).contains(&self.inter_round_quiescence_poll_ms) {
            return Err(format!(
                "inter-round quiescence poll must be in 100..=10000, got {}",
                self.inter_round_quiescence_poll_ms
            ));
        }
        Ok(self)
    }

    const fn parent_cap(self) -> usize {
        self.concurrency
            .div_ceil(self.profile.logical_sessions_per_parent())
    }

    const fn xmux_connection_cap(self) -> usize {
        if self.parent_cap() < H1_MIN_XMUX_CONNECTIONS {
            H1_MIN_XMUX_CONNECTIONS
        } else {
            self.parent_cap()
        }
    }

    const fn logical_sessions(self) -> usize {
        self.concurrency.saturating_mul(self.waves)
    }

    const fn server_connection_limit(self) -> usize {
        self.concurrency
            .saturating_mul(3)
            .saturating_add(SERVER_CONNECTION_HEADROOM)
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
    server_backend: ServerBackend,
    elapsed: Duration,
    shutdown: Duration,
    successes: Vec<ClientSuccess>,
    failures: BTreeMap<&'static str, usize>,
    client_failures: Vec<ClientFailure>,
    target: TargetReport,
    applications: ApplicationReport,
    client: VlessXhttpH1ClientEndpointReport,
    server: Option<XhttpH1PacketEndpointReport>,
    platform: PlatformNetworkReport,
    dial_calls: usize,
    target_rebind: bool,
    server_rebind: bool,
}

#[derive(Default)]
struct StartGate {
    open: Mutex<bool>,
    changed: Condvar,
}

impl StartGate {
    fn wait(&self) {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*open {
            open = self
                .changed
                .wait(open)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn open(&self) {
        *self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.changed.notify_all();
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
    type Connection = TcpStream;

    fn dial(
        &self,
        _target: &weneed_routing_core::Destination,
    ) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let stream =
            TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))?;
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

#[derive(Clone, Copy, Debug)]
struct InterRoundQuiescence {
    status: InterRoundQuiescenceStatus,
    initial: Option<TcpPortState>,
    final_state: Option<TcpPortState>,
    time_wait_ceiling: Option<usize>,
    dynamic_port_ceiling: Option<usize>,
    wait_ms: u128,
}

#[derive(Clone, Copy, Debug, Default)]
struct TcpPortState {
    time_wait_rows: usize,
    dynamic_ports_in_use: usize,
    established_rows: usize,
    close_wait_rows: usize,
    fin_wait_1_rows: usize,
    fin_wait_2_rows: usize,
    last_ack_rows: usize,
    closing_rows: usize,
    syn_sent_rows: usize,
    syn_received_rows: usize,
    listening_rows: usize,
    other_rows: usize,
}

#[cfg(windows)]
impl TcpPortState {
    fn record_state(&mut self, state: &str) {
        match state {
            "TIME_WAIT" => self.time_wait_rows = self.time_wait_rows.saturating_add(1),
            "ESTABLISHED" => {
                self.established_rows = self.established_rows.saturating_add(1);
            }
            "CLOSE_WAIT" => self.close_wait_rows = self.close_wait_rows.saturating_add(1),
            "FIN_WAIT_1" => self.fin_wait_1_rows = self.fin_wait_1_rows.saturating_add(1),
            "FIN_WAIT_2" => self.fin_wait_2_rows = self.fin_wait_2_rows.saturating_add(1),
            "LAST_ACK" => self.last_ack_rows = self.last_ack_rows.saturating_add(1),
            "CLOSING" => self.closing_rows = self.closing_rows.saturating_add(1),
            "SYN_SENT" => self.syn_sent_rows = self.syn_sent_rows.saturating_add(1),
            "SYN_RECEIVED" => {
                self.syn_received_rows = self.syn_received_rows.saturating_add(1);
            }
            "LISTENING" => self.listening_rows = self.listening_rows.saturating_add(1),
            _ => self.other_rows = self.other_rows.saturating_add(1),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InterRoundQuiescenceStatus {
    Disabled,
    TelemetryUnavailable,
    TimedOut,
    Clean,
}

impl InterRoundQuiescenceStatus {
    const fn enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    const fn telemetry_available(self) -> bool {
        !matches!(self, Self::TelemetryUnavailable)
    }

    const fn timed_out(self) -> bool {
        matches!(self, Self::TimedOut)
    }

    const fn clean(self) -> bool {
        matches!(self, Self::Disabled | Self::Clean)
    }
}

#[cfg(windows)]
fn system_tcp_port_state(
    dynamic_port_start: usize,
    dynamic_port_count: usize,
) -> Result<TcpPortState, String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("netstat.exe")
        .args(["-ano", "-p", "tcp"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("start netstat: {error}"))?;
    if !output.status.success() {
        return Err(format!("netstat exited {}", output.status));
    }
    let dynamic_port_end = dynamic_port_start.saturating_add(dynamic_port_count);
    let mut dynamic_ports = BTreeSet::new();
    let mut result = TcpPortState::default();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let columns = line.split_whitespace().collect::<Vec<_>>();
        if columns.len() < 4 || columns[0] != "TCP" {
            continue;
        }
        result.record_state(columns[3]);
        let Some(port) = columns[1]
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<usize>().ok())
        else {
            continue;
        };
        if (dynamic_port_start..dynamic_port_end).contains(&port) {
            dynamic_ports.insert(port);
        }
    }
    result.dynamic_ports_in_use = dynamic_ports.len();
    Ok(result)
}

#[cfg(not(windows))]
fn system_tcp_port_state(
    _dynamic_port_start: usize,
    _dynamic_port_count: usize,
) -> Result<TcpPortState, String> {
    Err("inter-round TCP port-state telemetry is only available on Windows".to_owned())
}

fn wait_for_inter_round_quiescence(args: Args) -> InterRoundQuiescence {
    let Some(ceiling) = args.inter_round_time_wait_ceiling else {
        return InterRoundQuiescence {
            status: InterRoundQuiescenceStatus::Disabled,
            initial: None,
            final_state: None,
            time_wait_ceiling: None,
            dynamic_port_ceiling: None,
            wait_ms: 0,
        };
    };
    let started = Instant::now();
    let Ok(initial) = system_tcp_port_state(
        args.inter_round_dynamic_port_start,
        args.inter_round_dynamic_port_count,
    ) else {
        return InterRoundQuiescence {
            status: InterRoundQuiescenceStatus::TelemetryUnavailable,
            initial: None,
            final_state: None,
            time_wait_ceiling: Some(ceiling),
            dynamic_port_ceiling: Some(args.inter_round_dynamic_port_ceiling),
            wait_ms: started.elapsed().as_millis(),
        };
    };
    let mut current = initial;
    loop {
        if current.time_wait_rows <= ceiling
            && current.dynamic_ports_in_use <= args.inter_round_dynamic_port_ceiling
        {
            return InterRoundQuiescence {
                status: InterRoundQuiescenceStatus::Clean,
                initial: Some(initial),
                final_state: Some(current),
                time_wait_ceiling: Some(ceiling),
                dynamic_port_ceiling: Some(args.inter_round_dynamic_port_ceiling),
                wait_ms: started.elapsed().as_millis(),
            };
        }
        if started.elapsed().as_millis() >= args.inter_round_quiescence_timeout_ms as u128 {
            return InterRoundQuiescence {
                status: InterRoundQuiescenceStatus::TimedOut,
                initial: Some(initial),
                final_state: Some(current),
                time_wait_ceiling: Some(ceiling),
                dynamic_port_ceiling: Some(args.inter_round_dynamic_port_ceiling),
                wait_ms: started.elapsed().as_millis(),
            };
        }
        thread::sleep(Duration::from_millis(
            args.inter_round_quiescence_poll_ms as u64,
        ));
        let Ok(next) = system_tcp_port_state(
            args.inter_round_dynamic_port_start,
            args.inter_round_dynamic_port_count,
        ) else {
            return InterRoundQuiescence {
                status: InterRoundQuiescenceStatus::TelemetryUnavailable,
                initial: Some(initial),
                final_state: None,
                time_wait_ceiling: Some(ceiling),
                dynamic_port_ceiling: Some(args.inter_round_dynamic_port_ceiling),
                wait_ms: started.elapsed().as_millis(),
            };
        };
        current = next;
    }
}

fn format_count(value: Option<usize>) -> String {
    value.map_or_else(|| "-1".to_owned(), |count| count.to_string())
}

fn format_state_value(state: Option<TcpPortState>, field: fn(TcpPortState) -> usize) -> String {
    format_count(state.map(field))
}

fn print_inter_round_quiescence(args: Args, inter_round: &InterRoundQuiescence) {
    let initial = inter_round.initial;
    let final_state = inter_round.final_state;
    println!(
        "H1_CONCURRENCY_INTER_ROUND|enabled={}|time_wait_initial={}|time_wait_final={}|time_wait_ceiling={}|dynamic_ports_initial={}|dynamic_ports_final={}|dynamic_port_ceiling={}|dynamic_port_start={}|dynamic_port_count={}|initial_established={}|initial_close_wait={}|initial_fin_wait_1={}|initial_fin_wait_2={}|initial_last_ack={}|initial_closing={}|initial_syn_sent={}|initial_syn_received={}|initial_listening={}|initial_other={}|final_established={}|final_close_wait={}|final_fin_wait_1={}|final_fin_wait_2={}|final_last_ack={}|final_closing={}|final_syn_sent={}|final_syn_received={}|final_listening={}|final_other={}|timeout_ms={}|poll_ms={}|wait_ms={}|telemetry_available={}|timed_out={}|clean={}",
        inter_round.status.enabled(),
        format_state_value(initial, |state| state.time_wait_rows),
        format_state_value(final_state, |state| state.time_wait_rows),
        format_count(inter_round.time_wait_ceiling),
        format_state_value(initial, |state| state.dynamic_ports_in_use),
        format_state_value(final_state, |state| state.dynamic_ports_in_use),
        format_count(inter_round.dynamic_port_ceiling),
        args.inter_round_dynamic_port_start,
        args.inter_round_dynamic_port_count,
        format_state_value(initial, |state| state.established_rows),
        format_state_value(initial, |state| state.close_wait_rows),
        format_state_value(initial, |state| state.fin_wait_1_rows),
        format_state_value(initial, |state| state.fin_wait_2_rows),
        format_state_value(initial, |state| state.last_ack_rows),
        format_state_value(initial, |state| state.closing_rows),
        format_state_value(initial, |state| state.syn_sent_rows),
        format_state_value(initial, |state| state.syn_received_rows),
        format_state_value(initial, |state| state.listening_rows),
        format_state_value(initial, |state| state.other_rows),
        format_state_value(final_state, |state| state.established_rows),
        format_state_value(final_state, |state| state.close_wait_rows),
        format_state_value(final_state, |state| state.fin_wait_1_rows),
        format_state_value(final_state, |state| state.fin_wait_2_rows),
        format_state_value(final_state, |state| state.last_ack_rows),
        format_state_value(final_state, |state| state.closing_rows),
        format_state_value(final_state, |state| state.syn_sent_rows),
        format_state_value(final_state, |state| state.syn_received_rows),
        format_state_value(final_state, |state| state.listening_rows),
        format_state_value(final_state, |state| state.other_rows),
        args.inter_round_quiescence_timeout_ms,
        args.inter_round_quiescence_poll_ms,
        inter_round.wait_ms,
        inter_round.status.telemetry_available(),
        inter_round.status.timed_out(),
        inter_round.status.clean(),
    );
}

fn main() {
    let raw_arguments: Vec<String> = std::env::args().skip(1).collect();
    let (standard, bench_arguments) =
        runner_compat::extract(&raw_arguments, BENCH_VALUE_OPTIONS, false).unwrap_or_else(
            |error| {
                eprintln!("h1-concurrency argument error: {error}");
                std::process::exit(2);
            },
        );
    if standard.list {
        runner_compat::print_listing(&["h1_concurrency"], &standard);
        return;
    }
    let args = Args::parse(&bench_arguments).unwrap_or_else(|error| {
        eprintln!("h1-concurrency argument error: {error}");
        std::process::exit(2);
    });

    let inter_round_ceiling = args
        .inter_round_time_wait_ceiling
        .map_or_else(|| "disabled".to_owned(), |ceiling| ceiling.to_string());
    println!(
        "H1_CONCURRENCY_START|server_backend={}|profile={}|concurrency={}|waves={}|logical_sessions={}|warmup={}|rounds={}|payload_bytes={}|target_ready_bytes_per_session={}|parent_logical_limit={}|parent_cap={}|xmux_connection_cap={}|c_max_reuse_times={}|h_max_request_times={H1_MAX_REQUEST_TIMES}|pool_connection_limit=6|server_connection_limit={}|target_listener_backlog={LISTENER_BACKLOG}|target_listener_backlog_argument={TARGET_LISTENER_BACKLOG_ARGUMENT}|target_listener_backlog_semantics={TARGET_LISTENER_BACKLOG_SEMANTICS}|client_thread_stack_bytes={CLIENT_THREAD_STACK_BYTES}|inter_round_time_wait_ceiling={}|inter_round_dynamic_port_start={}|inter_round_dynamic_port_count={}|inter_round_dynamic_port_ceiling={}|inter_round_quiescence_timeout_ms={}|inter_round_quiescence_poll_ms={}|transport=loopback-tcp|route=vless-xhttp-h1-packet-up|downlink_expected={}",
        args.server_backend.name(),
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
        args.server_connection_limit(),
        inter_round_ceiling,
        args.inter_round_dynamic_port_start,
        args.inter_round_dynamic_port_count,
        args.inter_round_dynamic_port_ceiling,
        args.inter_round_quiescence_timeout_ms,
        args.inter_round_quiescence_poll_ms,
        args.server_backend.expected_downlink(),
    );
    let mut clean = true;
    for index in 0..args.warmup {
        let result = run_round(args);
        clean &= print_round("warmup", index + 1, args, &result);
    }
    let inter_round_clean = if args.warmup == 0 {
        true
    } else {
        let inter_round = wait_for_inter_round_quiescence(args);
        print_inter_round_quiescence(args, &inter_round);
        inter_round.status.clean()
    };
    clean &= inter_round_clean;
    if inter_round_clean {
        for index in 0..args.rounds {
            let result = run_round(args);
            clean &= print_round("measure", index + 1, args, &result);
        }
    }

    println!(
        "H1_CONCURRENCY_FINAL|server_backend={}|profile={}|concurrency={}|waves={}|expected_sessions={}|parent_cap={}|xmux_connection_cap={}|clean={clean}|residual_owners=0|listener_rebind_required={}",
        args.server_backend.name(),
        args.profile.name(),
        args.concurrency,
        args.waves,
        args.logical_sessions(),
        args.parent_cap(),
        args.xmux_connection_cap(),
        matches!(args.server_backend, ServerBackend::OwnedRust),
    );
    if !clean {
        std::process::exit(4);
    }
}

#[allow(clippy::too_many_lines, reason = "H1 concurrency benchmark round executes target setup, client load wave, shutdown, and metric collection sequentially")]
fn run_round(args: Args) -> RoundResult {
    let target_listener = bind_benchmark_listener().expect("bind H1 benchmark target listener");
    let target_address = target_listener
        .local_addr()
        .expect("read H1 benchmark target address");
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let (server_address, owned_server) = match args.server_backend {
        ServerBackend::OwnedRust => {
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
                .expect("build H1 benchmark VLESS service"),
            );
            let placeholder =
                benchmark_outbound("127.0.0.1:1".parse().expect("literal address"), args);
            let xhttp = placeholder
                .stream()
                .expect("benchmark outbound stream")
                .xhttp()
                .expect("benchmark XHTTP plan")
                .clone();
            let registry_policy = ReliableDownlinkRegistryPolicy::new(
                NonZeroUsize::new(args.concurrency.saturating_add(REGISTRY_HEADROOM))
                    .expect("registry cap is non-zero"),
                NonZeroUsize::new(REGISTRY_SESSION_ID_BYTES).expect("session ID cap is non-zero"),
            );
            let server = Arc::new(
                XhttpH1PacketApplicationRouter::spawn_endpoint_with_registry_policy(
                    "127.0.0.1:0".parse().expect("literal address"),
                    &xhttp,
                    server_policy(args),
                    registry_policy,
                )
                .expect("spawn H1 benchmark server"),
            );
            (server.local_address(), Some((server, service)))
        }
        ServerBackend::ExternalOfficial(address) => (address, None),
    };

    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let outbound = benchmark_outbound(server_address, args);
    let client = Arc::new(
        VlessXhttpH1ClientEndpointPlan::from_outbound(&outbound, platform.clone(), client_policy())
            .expect("compile H1 benchmark client")
            .spawn(server_address)
            .expect("spawn H1 benchmark client"),
    );

    let target_cancellation = CancellationToken::new();
    let target_owner = spawn_target_owner(
        target_listener,
        args.logical_sessions(),
        args.payload_bytes,
        target_cancellation.clone(),
    );
    let application_cancellation = CancellationToken::new();
    let application_owner = owned_server.as_ref().map(|(server, service)| {
        spawn_application_owner(
            Arc::clone(server),
            Arc::clone(service),
            args.logical_sessions(),
            application_cancellation.clone(),
        )
    });

    let request_cancellation = CancellationToken::new();
    let mut failures = BTreeMap::new();
    let mut successes = Vec::with_capacity(args.logical_sessions());
    let mut client_failures = Vec::new();
    let mut started = None;
    for wave in 0..args.waves {
        if args.profile == Profile::Churn {
            print_wave_checkpoint("start", wave + 1, &client, &successes, &failures);
        }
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
                .name(format!("h1-bench-client-{wave}-{sequence_in_wave}"))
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
        if args.profile == Profile::Churn {
            print_wave_checkpoint("complete", wave + 1, &client, &successes, &failures);
        }
    }
    let elapsed = started.expect("at least one wave is configured").elapsed();

    let shutdown_started = Instant::now();
    if successes.len() != args.logical_sessions() {
        request_cancellation.cancel();
    }
    target_cancellation.cancel();
    application_cancellation.cancel();
    let target = if let Ok(report) = target_owner.join() {
        report
    } else {
        *failures.entry("target-owner-panic").or_insert(0) += 1;
        TargetReport {
            owner_errors: 1,
            ..TargetReport::default()
        }
    };
    let applications = if let Some(application_owner) = application_owner {
        if let Ok(report) = application_owner.join() {
            report
        } else {
            *failures.entry("application-owner-panic").or_insert(0) += 1;
            ApplicationReport {
                owner_errors: 1,
                ..ApplicationReport::default()
            }
        }
    } else {
        ApplicationReport::default()
    };

    let client_report = *client.shutdown();
    drop(client);
    let server_report = if let Some((server, service)) = owned_server {
        drop(service);
        match Arc::try_unwrap(server) {
            Ok(server) => {
                if let Ok(report) = server.shutdown() {
                    Some(report)
                } else {
                    *failures.entry("server-owner-panic").or_insert(0) += 1;
                    None
                }
            }
            Err(server) => {
                server.force_shutdown();
                *failures.entry("server-owner-leaked").or_insert(0) += 1;
                None
            }
        }
    } else {
        None
    };
    let platform_report = platform.report();
    let target_rebind = rebinds(target_address);
    let server_rebind =
        matches!(args.server_backend, ServerBackend::OwnedRust) && rebinds(server_address);
    let shutdown = shutdown_started.elapsed();

    RoundResult {
        server_backend: args.server_backend,
        elapsed,
        shutdown,
        successes,
        failures,
        client_failures,
        target,
        applications,
        client: client_report,
        server: server_report,
        platform: platform_report,
        dial_calls: dial_calls.load(Ordering::SeqCst),
        target_rebind,
        server_rebind,
    }
}

fn print_wave_checkpoint(
    stage: &str,
    wave: usize,
    client: &VlessXhttpH1ClientEndpoint,
    successes: &[ClientSuccess],
    failures: &BTreeMap<&'static str, usize>,
) {
    match client.xmux_status() {
        Ok(status) => println!(
            "H1_CONCURRENCY_WAVE|stage={stage}|wave={wave}|success={}|failure={}|active_parents={}|physical_parents={}|running={}|inflight_requests={}|reserved_continuations={}|status=ok",
            successes.len(),
            failures.values().sum::<usize>(),
            status.clients().len(),
            status.physical_clients(),
            status
                .clients()
                .iter()
                .map(|entry| entry.running())
                .sum::<usize>(),
            status
                .clients()
                .iter()
                .map(|entry| entry.inflight_requests())
                .sum::<usize>(),
            status
                .clients()
                .iter()
                .map(|entry| entry.reserved_continuations())
                .sum::<u64>(),
        ),
        Err(error) => println!(
            "H1_CONCURRENCY_WAVE|stage={stage}|wave={wave}|success={}|failure={}|status=error-{error:?}",
            successes.len(),
            failures.values().sum::<usize>(),
        ),
    }
    let _ = std::io::stdout().flush();
}

fn benchmark_core() -> weneed_config_adapter::CoreConfigPlan {
    parse_core_config_json(&format!(
        r#"{{
            "inbounds":[{{
                "protocol":"vless","port":443,
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","email":"h1-bench@example.com"}}],
                    "decryption":"none"
                }}
            }}],
            "outbounds":[{{"protocol":"direct","tag":"selected"}}]
        }}"#
    ))
    .expect("valid H1 benchmark core")
}

fn benchmark_outbound(server: SocketAddr, args: Args) -> weneed_config_adapter::OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"h1-concurrency-benchmark",
            "settings":{{
                "address":"{}","port":{},"id":"{VLESS_UUID}","encryption":"none"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"none",
                "xhttpSettings":{{
                    "host":"{H1_INTEROP_HOST}","path":"/xhttp/","mode":"packet-up",
                    "headers":{{"User-Agent":"curl"}},
                    "xPaddingBytes":100,
                    "uplinkDataPlacement":"body","scMaxEachPostBytes":4096,
                    "scMaxBufferedPosts":8,"scStreamUpServerSecs":20,
                    "xmux":{{
                        "maxConcurrency":{},
                        "maxConnections":{},
                        "cMaxReuseTimes":{},
                        "hMaxRequestTimes":{H1_MAX_REQUEST_TIMES},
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
    .expect("valid H1 benchmark outbound")
}

fn client_policy() -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::new(
            None,
            IO_TIMEOUT,
            IO_TIMEOUT,
            Duration::from_mins(1),
            DRAIN_TIMEOUT,
            REPORT_THRESHOLD,
            H1CodecLimits::default(),
        )
        .expect("valid H1 benchmark pool policy"),
        IO_TIMEOUT,
        POLL_INTERVAL,
    )
    .expect("valid H1 benchmark endpoint policy")
}

fn server_policy(args: Args) -> H1ServerPolicy {
    H1ServerPolicy::new(
        args.server_connection_limit(),
        256,
        H1ServerTimeouts::new(
            IO_TIMEOUT,
            IO_TIMEOUT,
            Duration::from_mins(1),
            DRAIN_TIMEOUT,
            FORCE_ABORT_TIMEOUT,
            REPORT_THRESHOLD,
        )
        .expect("valid H1 benchmark server timeouts"),
        H1CodecLimits::default(),
    )
    .expect("valid H1 benchmark server policy")
}

fn bind_benchmark_listener() -> std::io::Result<StdTcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    socket.listen(TARGET_LISTENER_BACKLOG_ARGUMENT)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

fn rebinds(address: SocketAddr) -> bool {
    StdTcpListener::bind(address).is_ok()
}

fn spawn_target_owner(
    listener: StdTcpListener,
    expected: usize,
    payload_bytes: usize,
    cancellation: CancellationToken,
) -> thread::JoinHandle<TargetReport> {
    thread::Builder::new()
        .name("h1-bench-target-owner".to_owned())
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
        .expect("spawn H1 benchmark target owner")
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
    server: Arc<XhttpH1PacketServerEndpoint>,
    service: Arc<BenchmarkService>,
    expected: usize,
    cancellation: CancellationToken,
) -> thread::JoinHandle<ApplicationReport> {
    thread::Builder::new()
        .name("h1-bench-application-owner".to_owned())
        .spawn(move || {
            let live = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let starts = Arc::new(AtomicUsize::new(0));
            let on_start = (Arc::clone(&live), Arc::clone(&peak), Arc::clone(&starts));
            let on_stop = Arc::clone(&live);
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .thread_name("h1-application-blocking")
                .on_thread_start(move || {
                    let current = on_start.0.fetch_add(1, Ordering::SeqCst) + 1;
                    on_start.1.fetch_max(current, Ordering::SeqCst);
                    on_start.2.fetch_add(1, Ordering::SeqCst);
                })
                .on_thread_stop(move || { on_stop.fetch_sub(1, Ordering::SeqCst); })
                .build()
            else {
                return ApplicationReport {
                    owner_errors: 1,
                    ..ApplicationReport::default()
                };
            };
            let report = runtime.block_on(run_applications(server, service, expected, cancellation));
            drop(runtime);
            println!(
                "H1_CONCURRENCY_OWNER_THREADS|owner=server_application_runtime|kind=blocking_pool|starts={}|peak_live={}|terminal_live={}|expected_sessions={expected}|http_owner_included=false|client_and_ack_workers_included=false|target_owner_included=false",
                starts.load(Ordering::SeqCst), peak.load(Ordering::SeqCst), live.load(Ordering::SeqCst)
            );
            report
        })
        .expect("spawn H1 benchmark application owner")
}

async fn run_applications(
    server: Arc<XhttpH1PacketServerEndpoint>,
    service: Arc<BenchmarkService>,
    expected: usize,
    cancellation: CancellationToken,
) -> ApplicationReport {
    let mut result = ApplicationReport::default();
    let mut applications = JoinSet::new();
    while result.claimed < expected {
        tokio::select! {
            () = cancellation.cancelled() => break,
            () = sleep(POLL_INTERVAL) => match server.take_ready_vless_application() {
                Ok(Some(application)) => {
                    result.claimed = result.claimed.saturating_add(1);
                    let service = Arc::clone(&service);
                    applications.spawn(async move {
                        match timeout(IO_TIMEOUT, service.handle_xhttp_h1_application(application)).await {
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

struct CountingReader<'a, R: ?Sized> {
    inner: &'a mut R,
    bytes_read: usize,
}

impl<R> Read for CountingReader<'_, R>
where
    R: Read + ?Sized,
{
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.bytes_read = self.bytes_read.saturating_add(read);
        Ok(read)
    }
}

fn read_exact_counted<R>(reader: &mut R, buffer: &mut [u8]) -> Result<usize, (io::Error, usize)>
where
    R: Read + ?Sized,
{
    let mut reader = CountingReader {
        inner: reader,
        bytes_read: 0,
    };
    let result = reader.read_exact(buffer);
    let bytes_read = reader.bytes_read;
    result
        .map(|()| bytes_read)
        .map_err(|error| (error, bytes_read))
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
    client: &VlessXhttpH1ClientEndpoint,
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
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        target_port,
    );
    let session = client
        .establish(&destination, started + IO_TIMEOUT, request_cancellation)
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
        .collect::<Vec<_>>();
    payload[0] = shape.marker();
    payload
}

fn print_client_failure(phase: &str, round: usize, args: Args, failure: &ClientFailure) {
    let io_kind = failure
        .io_kind
        .as_ref()
        .map_or_else(|| "none".to_owned(), |kind| format!("{kind:?}"));
    let raw_os_error = failure
        .raw_os_error
        .map_or_else(|| "none".to_owned(), |code| code.to_string());
    let bytes_completed = failure
        .bytes_completed
        .map_or_else(|| "unavailable".to_owned(), |bytes| bytes.to_string());
    println!(
        "H1_CONCURRENCY_FAILURE|phase={phase}|round={round}|server_backend={}|profile={}|concurrency={}|waves={}|logical_sessions={}|sequence={}|shape={}|category={}|stage={}|io_kind={io_kind}|raw_os_error={raw_os_error}|bytes_completed={bytes_completed}|bytes_expected={}|elapsed_us={}",
        args.server_backend.name(),
        args.profile.name(),
        args.concurrency,
        args.waves,
        args.logical_sessions(),
        failure.sequence,
        failure.shape.name(),
        failure.category,
        failure.stage,
        failure.bytes_expected,
        failure.elapsed.as_micros(),
    );
}

#[allow(clippy::too_many_lines, reason = "benchmark round formatter emits all latency, throughput, and cleanup diagnostic fields in one block")]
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

    let (server_transport, server_live_sessions, server_present) = result.server.map_or_else(
        || (H1ServerEndpointReport::default(), 0, false),
        |report| (report.transport(), report.live_sessions(), true),
    );
    let server = server_transport.snapshot();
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
    let application_clean = match result.server_backend {
        ServerBackend::OwnedRust => {
            result.applications.claimed == logical_sessions
                && result.applications.end_of_stream == logical_sessions
                && result.dial_calls == logical_sessions
        }
        ServerBackend::ExternalOfficial(_) => {
            result.applications.claimed == 0
                && result.applications.end_of_stream == 0
                && result.dial_calls == 0
        }
    } && result.applications.cancelled == 0
        && result.applications.blocked == 0
        && result.applications.errors == 0
        && result.applications.task_timeouts == 0
        && result.applications.task_panics == 0
        && result.applications.claim_errors == 0
        && result.applications.owner_errors == 0;
    let packet_ack_clean = match result.server_backend {
        ServerBackend::OwnedRust => {
            result.client.packet_ack_capability() == VlessXhttpPacketAckCapability::Supported
        }
        ServerBackend::ExternalOfficial(_) => {
            result.client.packet_ack_capability() == VlessXhttpPacketAckCapability::LegacyOrMixed
        }
    };
    let server_clean = match result.server_backend {
        ServerBackend::OwnedRust => {
            server_present
                && server_live_sessions == 0
                && server.lifecycle() == H1ServerLifecycle::Closed
                && server.live_workers() == 0
                && server.live_connections() == 0
                && server.live_requests() == 0
                && server.accepted_connections() > 0
                && server.accepted_connections() == server.completed_connections()
                && server.completed_requests() >= (logical_sessions as u64).saturating_mul(2)
                && server.accept_failures() == 0
                && server.connection_panics() == 0
                && server.forced_aborts() == 0
                && !server_transport.drain_timed_out()
                && !server_transport.report_threshold_exceeded()
                && result.server_rebind
        }
        ServerBackend::ExternalOfficial(_) => !server_present && !result.server_rebind,
    };
    let clean = result.successes.len() == logical_sessions
        && result.server_backend == args.server_backend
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
        && result.client.live_connections() == 0
        && result.client.live_requests() == 0
        && result.client.pool_shutdown_overruns() == 0
        && packet_ack_clean
        && server_clean
        && result.platform.sockets_created() > 0
        && result.platform.sockets_created() == result.platform.policy_calls()
        && result.platform.sockets_created() == result.platform.connects_started()
        && result.platform.connects_started() == result.platform.connects_completed()
        && result.platform.failures() == 0
        && result.target_rebind;

    println!(
        "H1_CONCURRENCY_ROUND|phase={phase}|round={round}|server_backend={}|profile={}|concurrency={}|waves={}|logical_sessions={logical_sessions}|payload_bytes={}|success={}|failure={}|shape_short={}|shape_slow_upload={}|shape_slow_download={}|shape_long={}|shape_slow_both={}|elapsed_us={}|shutdown_us={}|sessions_per_second_milli={sessions_per_second_milli}|application_mib_per_second_milli={application_mib_per_second_milli}|establish_p50_us={}|establish_p95_us={}|establish_p99_us={}|total_p50_us={}|total_p95_us={}|total_p99_us={}|dial_calls={}|target_accepted={}|target_completed={}|target_bytes_read={}|target_bytes_written={}|target_io_errors={}|target_timeouts={}|target_panics={}|application_claimed={}|application_end_of_stream={}|application_cancelled={}|application_blocked={}|application_errors={}|application_timeouts={}|application_panics={}|application_claim_errors={}|client_sessions_aborted={}|client_parent_pools_observed={}|client_parent_pools_closed={}|client_live_connections={}|client_live_requests={}|client_pool_shutdown_overruns={}|packet_ack={:?}|server_present={server_present}|server_live_sessions={server_live_sessions}|server_lifecycle={:?}|server_connection_limit={}|server_live_workers={}|server_live_connections={}|server_live_requests={}|server_accepted_connections={}|server_completed_connections={}|server_completed_requests={}|server_peak_connections={}|server_accept_failures={}|server_connection_panics={}|server_forced_aborts={}|server_bytes_read={}|server_bytes_written={}|server_drain_timed_out={}|server_report_threshold_exceeded={}|platform_sockets_created={}|platform_policy_calls={}|platform_connects_started={}|platform_connects_completed={}|platform_failures={}|target_rebind={}|server_rebind={}|clean={clean}|failures={}",
        result.server_backend.name(),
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
        result.client.live_connections(),
        result.client.live_requests(),
        result.client.pool_shutdown_overruns(),
        result.client.packet_ack_capability(),
        server.lifecycle(),
        server.connection_limit(),
        server.live_workers(),
        server.live_connections(),
        server.live_requests(),
        server.accepted_connections(),
        server.completed_connections(),
        server.completed_requests(),
        server.peak_connections(),
        server.accept_failures(),
        server.connection_panics(),
        server.forced_aborts(),
        server.bytes_read(),
        server.bytes_written(),
        server_transport.drain_timed_out(),
        server_transport.report_threshold_exceeded(),
        result.platform.sockets_created(),
        result.platform.policy_calls(),
        result.platform.connects_started(),
        result.platform.connects_completed(),
        result.platform.failures(),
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
    let rank = sorted.len().saturating_mul(percentage).saturating_add(99) / 100;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn format_failures(failures: &BTreeMap<&'static str, usize>) -> String {
    if failures.is_empty() {
        return "none".to_owned();
    }
    failures
        .iter()
        .map(|(category, count)| format!("{category}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}
