// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use socket2::{Domain, Protocol, Socket, Type};
use weneed_config_adapter::{OutboundHandlerPlan, parse_outbound_handler_json};
use weneed_runtime::{
    AllowAllSocketPolicy, CancellationToken, H1CodecLimits, H1PacketPoolPolicy, H1ServerPolicy,
    H1ServerTimeouts, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    PlatformNetworkReport, ReliableDownlinkRegistryPolicy, VlessXhttpH1ClientEndpointPolicy,
};

pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const POLL_INTERVAL: Duration = Duration::from_millis(1);
pub const TARGET_READY: &[u8; 8] = b"H1READY!";
pub const SLOW_CHUNK: usize = 256;
pub const SLOW_DELAY: Duration = Duration::from_millis(2);
pub const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
pub const NATIVE_CLIENT_SESSION_CAPACITY: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Generator,
    Client,
    Server,
    Target,
}
impl Role {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Generator => "generator",
            Self::Client => "client",
            Self::Server => "server",
            Self::Target => "target",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    Baseline,
    Async,
}
impl Variant {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Async => "async",
        }
    }

    pub const fn server_mode(self) -> &'static str {
        match self {
            Self::Baseline => "default_sync",
            Self::Async => "candidate_async",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientMode {
    Sync,
    NativeAsync,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckQualificationMode {
    None,
    Normal,
    Cancel,
    Shared,
}

impl AckQualificationMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Normal => "normal",
            Self::Cancel => "cancel",
            Self::Shared => "shared",
        }
    }
}

impl ClientMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::NativeAsync => "native_async",
        }
    }
}

fn execution_modes(values: &BTreeMap<String, String>) -> io::Result<(Variant, ClientMode)> {
    let mut variant = match values.get("--variant").map_or("baseline", String::as_str) {
        "baseline" => Variant::Baseline,
        "async" => Variant::Async,
        _ => return Err(failure("variant must be baseline or async")),
    };
    if let Some(mode) = values.get("--server-mode") {
        let explicit = match mode.as_str() {
            "default_sync" => Variant::Baseline,
            "candidate_async" => Variant::Async,
            _ => {
                return Err(failure(
                    "server mode must be default_sync or candidate_async",
                ));
            }
        };
        if values.contains_key("--variant") && variant != explicit {
            return Err(failure(
                "--variant and --server-mode identify different server modes",
            ));
        }
        variant = explicit;
    }
    let client_mode = match values.get("--client-mode").map_or("sync", String::as_str) {
        "sync" => ClientMode::Sync,
        "native_async" => ClientMode::NativeAsync,
        _ => return Err(failure("client mode must be sync or native_async")),
    };
    if client_mode == ClientMode::NativeAsync && !cfg!(feature = "experimental-h1-async-client") {
        return Err(failure(
            "native_async client requires experimental-h1-async-client; fallback is forbidden",
        ));
    }
    if variant == Variant::Async && !cfg!(feature = "experimental-h1-async") {
        return Err(failure(
            "async variant requires experimental-h1-async; fallback is forbidden",
        ));
    }
    Ok((variant, client_mode))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Short,
    Mixed,
    Churn,
}
impl Profile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Mixed => "mixed",
            Self::Churn => "churn",
        }
    }
    pub const fn parent_logical_limit(self) -> usize {
        if matches!(self, Self::Churn) { 1 } else { 3 }
    }
    pub const fn reuse(self) -> usize {
        if matches!(self, Self::Churn) { 1 } else { 0 }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub role: Role,
    pub variant: Variant,
    pub client_mode: ClientMode,
    pub ack_qualification: AckQualificationMode,
    pub ack_qualification_dir: Option<PathBuf>,
    pub profile: Profile,
    pub concurrency: usize,
    pub waves: usize,
    pub payload_bytes: usize,
    pub download_bytes: usize,
    pub memory_experiment: memory_experiment::Mode,
    pub memory_control_dir: Option<PathBuf>,
    pub run_id: String,
    pub epoch: Instant,
}

impl Config {
    // Parse the complete role contract before validating cross-option combinations.
    #[allow(clippy::too_many_lines, reason = "CLI argument parser validates all benchmark flags in one linear table")]
    pub fn parse(arguments: &[String]) -> io::Result<Self> {
        let mut values = BTreeMap::new();
        let mut arguments = arguments.iter();
        while let Some(key) = arguments.next() {
            if key == "--bench" {
                continue;
            }
            if !matches!(
                key.as_str(),
                "--role"
                    | "--variant"
                    | "--client-mode"
                    | "--server-mode"
                    | "--ack-qualification"
                    | "--ack-qualification-dir"
                    | "--profile"
                    | "--concurrency"
                    | "--waves"
                    | "--payload-bytes"
                    | "--download-bytes"
                    | "--memory-experiment"
                    | "--memory-control-dir"
                    | "--run-id"
            ) {
                return Err(failure(format!("unknown argument {key}")));
            }
            let value = arguments
                .next()
                .ok_or_else(|| failure(format!("missing value for {key}")))?;
            if values.insert(key.clone(), value.clone()).is_some() {
                return Err(failure("duplicate argument"));
            }
        }
        let get = |key: &str, fallback: &str| {
            values
                .get(key)
                .cloned()
                .unwrap_or_else(|| fallback.to_owned())
        };
        let role = match get("--role", "").as_str() {
            "generator" => Role::Generator,
            "client" => Role::Client,
            "server" => Role::Server,
            "target" => Role::Target,
            _ => return Err(failure("--role is required")),
        };
        let (variant, client_mode) = execution_modes(&values)?;
        let ack_qualification = match get("--ack-qualification", "none").as_str() {
            "none" => AckQualificationMode::None,
            "normal" => AckQualificationMode::Normal,
            "cancel" => AckQualificationMode::Cancel,
            "shared" => AckQualificationMode::Shared,
            _ => return Err(failure("invalid ACK qualification mode")),
        };
        let profile = match get("--profile", "short").as_str() {
            "short" => Profile::Short,
            "mixed" => Profile::Mixed,
            "churn" => Profile::Churn,
            _ => return Err(failure("invalid profile")),
        };
        let integer = |key, default| {
            get(key, default)
                .parse::<usize>()
                .map_err(|_| failure(format!("invalid integer for {key}")))
        };
        let config = Self {
            role,
            variant,
            client_mode,
            ack_qualification,
            ack_qualification_dir: values.get("--ack-qualification-dir").map(PathBuf::from),
            profile,
            concurrency: integer("--concurrency", "1")?,
            waves: integer("--waves", "5")?,
            payload_bytes: integer("--payload-bytes", "4096")?,
            download_bytes: integer("--download-bytes", &get("--payload-bytes", "4096"))?,
            memory_experiment: memory_experiment::Mode::parse(&get("--memory-experiment", "none"))?,
            memory_control_dir: values.get("--memory-control-dir").map(PathBuf::from),
            run_id: get("--run-id", ""),
            epoch: Instant::now(),
        };
        if config.run_id.is_empty()
            || !config
                .run_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(failure(
                "run-id must contain only ASCII letters, digits, dot, dash or underscore",
            ));
        }
        if !(1..=4096).contains(&config.concurrency)
            || config.waves == 0
            || config
                .concurrency
                .checked_mul(config.waves)
                .is_none_or(|count| count > 100_000)
        {
            return Err(failure(
                "invalid concurrency/waves or more than 100000 sessions",
            ));
        }
        if !(16..=1_048_576).contains(&config.payload_bytes)
            || !(16..=1_048_576).contains(&config.download_bytes)
        {
            return Err(failure(
                "payload bytes must be in 16..=1048576 to retain sequence identity",
            ));
        }
        if config.client_mode == ClientMode::NativeAsync
            && config.concurrency > NATIVE_CLIENT_SESSION_CAPACITY
        {
            return Err(failure(
                "native client concurrency exceeds its fixed 2048-session capacity",
            ));
        }
        config.validate_ack_qualification()?;
        memory_experiment::validate(&config)?;
        Ok(config)
    }

    fn validate_ack_qualification(&self) -> io::Result<()> {
        if self.ack_qualification == AckQualificationMode::None {
            return Ok(());
        }
        if !cfg!(feature = "experimental-h1-async-client")
            || self.variant != Variant::Baseline
            || self.payload_bytes != 4096
            || self.download_bytes != 4096
            || self.memory_experiment != memory_experiment::Mode::None
            || self
                .ack_qualification_dir
                .as_ref()
                .is_none_or(|path| !path.is_dir())
        {
            return Err(failure(
                "ACK qualification requires the client feature, default server, 4096B and an existing fresh output directory",
            ));
        }
        let valid = match self.ack_qualification {
            AckQualificationMode::Normal => {
                self.waves == 1 && [1, 100, 1000].contains(&self.concurrency)
            }
            AckQualificationMode::Cancel => self.waves == 4 && self.concurrency == 1,
            AckQualificationMode::Shared => {
                self.waves == 1 && [100, 1000].contains(&self.concurrency)
            }
            AckQualificationMode::None => true,
        };
        if !valid {
            return Err(failure(
                "ACK qualification cohort differs from the registered finite design",
            ));
        }
        Ok(())
    }
    pub const fn sessions(&self) -> usize {
        match self.memory_experiment {
            memory_experiment::Mode::Cold => 6,
            memory_experiment::Mode::Retention => 3006,
            memory_experiment::Mode::None => self.concurrency * self.waves,
        }
    }
    pub const fn wave_concurrency(&self, wave: usize) -> usize {
        match self.memory_experiment {
            memory_experiment::Mode::Cold => 1,
            memory_experiment::Mode::Retention => {
                if wave % 3 == 1 {
                    1000
                } else {
                    1
                }
            }
            memory_experiment::Mode::None => self.concurrency,
        }
    }
    pub fn wave_start(&self, wave: usize) -> usize {
        (0..wave).map(|index| self.wave_concurrency(index)).sum()
    }
    pub fn sequence_wave(&self, sequence: usize) -> usize {
        if self.memory_experiment == memory_experiment::Mode::None {
            return sequence / self.concurrency + 1;
        }
        (0..self.waves)
            .find(|&wave| sequence < self.wave_start(wave) + self.wave_concurrency(wave))
            .map_or(self.waves + 1, |wave| wave + 1)
    }
    pub fn parent_cap(&self) -> usize {
        self.concurrency
            .div_ceil(self.profile.parent_logical_limit())
            .max(2)
    }
    pub const fn server_connection_limit(&self) -> usize {
        self.concurrency * 3 + 64
    }
}

#[path = "../h1_socks_comparison/memory_experiment.rs"]
#[allow(
    dead_code,
    reason = "The direct API fixture shares remote progress helpers but does not use SOCKS client observation gates"
)]
pub mod memory_experiment;

#[derive(Clone)]
pub struct Context {
    pub config: Config,
    pub phase: String,
    pub server: Option<SocketAddr>,
    pub target: Option<SocketAddr>,
    pub client: Option<SocketAddr>,
}
impl Context {
    pub fn new(
        config: Config,
        phase: String,
        server: Option<SocketAddr>,
        target: Option<SocketAddr>,
        client: Option<SocketAddr>,
    ) -> Self {
        Self {
            config,
            phase,
            server,
            target,
            client,
        }
    }
    #[must_use]
    pub fn extended_ack_normal_window(&self) -> bool {
        self.phase == "measure"
            && self.config.ack_qualification == AckQualificationMode::Normal
            && self.config.concurrency == 1000
    }

    /// Fixture waiting only; product connection and protocol budgets use `IO_TIMEOUT`.
    #[must_use]
    pub fn fixture_io_timeout(&self) -> Duration {
        if self.extended_ack_normal_window() {
            Duration::from_mins(1)
        } else {
            IO_TIMEOUT
        }
    }

    pub fn require_address(&self, role: &str) -> io::Result<SocketAddr> {
        match role {
            "server" => self.server,
            "target" => self.target,
            "client" => self.client,
            _ => None,
        }
        .ok_or_else(|| failure(format!("PREPARE requires {role}=127.0.0.1:port")))
    }
}

#[derive(Clone, Default)]
pub struct Control {
    pub drain: CancellationToken,
    pub abort: CancellationToken,
}

pub struct Command {
    pub name: String,
    fields: BTreeMap<String, String>,
}
impl Command {
    pub fn parse(line: &str) -> io::Result<Self> {
        let mut parts = line.trim().split('|');
        let name = parts
            .next()
            .ok_or_else(|| failure("empty command"))?
            .to_owned();
        let mut fields = BTreeMap::new();
        for part in parts {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| failure("malformed control field"))?;
            if fields.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(failure("duplicate control field"));
            }
        }
        Ok(Self { name, fields })
    }
    pub fn required(&self, key: &str) -> io::Result<&str> {
        self.fields
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| failure(format!("missing control field {key}")))
    }
    pub fn check_phase(&self, phase: &str) -> io::Result<()> {
        if self.required("phase")? == phase {
            Ok(())
        } else {
            Err(failure("control phase mismatch"))
        }
    }
    pub fn address(&self, key: &str) -> io::Result<Option<SocketAddr>> {
        self.fields
            .get(key)
            .map(|value| {
                let address = value
                    .parse::<SocketAddr>()
                    .map_err(|_| failure("invalid control address"))?;
                if !address.ip().is_loopback() || !address.is_ipv4() || address.port() == 0 {
                    return Err(failure("control address must be nonzero IPv4 loopback"));
                }
                Ok(address)
            })
            .transpose()
    }
}

pub fn field(value: &str) -> String {
    value
        .chars()
        .take(512)
        .map(|character| {
            if character.is_ascii_alphanumeric()
                || matches!(character, '-' | '_' | '.' | ':' | '/' | '+')
            {
                character
            } else {
                '_'
            }
        })
        .collect()
}
pub fn failure(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}
pub fn emit(context: &Context, event: &str, fields: &str) {
    let config = &context.config;
    let memory_fields = if config.download_bytes != config.payload_bytes
        || config.memory_experiment != memory_experiment::Mode::None
    {
        format!(
            "|download_bytes={}|memory_experiment={}",
            config.download_bytes,
            config.memory_experiment.name()
        )
    } else {
        String::new()
    };
    let qualification_fields =
        if context.phase == "measure" && config.ack_qualification != AckQualificationMode::None {
            format!(
                "|qualification_fixture_timeout_ms={}",
                context.fixture_io_timeout().as_millis()
            )
        } else {
            String::new()
        };
    println!(
        "H1_ROLE_{event}|run={}|role={}|variant={}|client_mode={}|server_mode={}|ack_qualification={}|phase={}|profile={}|concurrency={}|waves={}|logical_sessions={}|payload_bytes={}|mono_us={}{qualification_fields}{memory_fields}|{fields}",
        config.run_id,
        config.role.name(),
        config.variant.name(),
        config.client_mode.name(),
        config.variant.server_mode(),
        config.ack_qualification.name(),
        context.phase,
        config.profile.name(),
        config.concurrency,
        config.waves,
        config.sessions(),
        config.payload_bytes,
        config.epoch.elapsed().as_micros()
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    Short,
    SlowUpload,
    SlowDownload,
    Long,
    SlowBoth,
}
impl Shape {
    pub fn for_sequence(profile: Profile, sequence: usize) -> Self {
        if profile != Profile::Mixed {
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
    pub const fn marker(self) -> u8 {
        match self {
            Self::Short => 0x11,
            Self::SlowUpload => 0x22,
            Self::SlowDownload => 0x33,
            Self::Long => 0x44,
            Self::SlowBoth => 0x55,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::SlowUpload => "slow-upload",
            Self::SlowDownload => "slow-download",
            Self::Long => "long",
            Self::SlowBoth => "slow-both",
        }
    }
    pub const fn slow_upload(self) -> bool {
        matches!(self, Self::SlowUpload | Self::SlowBoth)
    }
    pub const fn slow_download(self) -> bool {
        matches!(self, Self::SlowDownload | Self::SlowBoth)
    }
}

pub fn payload(sequence: usize, bytes: usize, shape: Shape) -> Vec<u8> {
    let sequence = sequence as u64;
    let mut payload: Vec<u8> = (0..bytes)
        .map(|offset| {
            let offset = offset as u64;
            sequence
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left((offset & 63) as u32)
                .wrapping_add(offset.wrapping_mul(0xd6e8_feb8_6659_fd93))
                .to_le_bytes()[0]
        })
        .collect();
    payload[0] = shape.marker();
    payload
}
pub fn hash(payload: &[u8]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest(&SHA256, payload).as_ref() {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

pub fn listener() -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    #[cfg(windows)]
    socket.listen(-4096)?;
    #[cfg(not(windows))]
    socket.listen(4096)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}
pub fn rebinds(address: SocketAddr) -> bool {
    TcpListener::bind(address).is_ok()
}
pub fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    )
}
pub fn platform_fields(platform: &PlatformNetwork) -> String {
    let report = platform.report();
    let failures = platform.experimental_failure_snapshot();
    let categories = if failures.is_empty() {
        "none".to_owned()
    } else {
        failures
            .iter()
            .map(|(stage, category, count)| format!("{stage}:{category}:{count}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "platform_sockets_created={}|platform_policy_calls={}|platform_connects_started={}|platform_connects_completed={}|platform_failures={}|platform_failure_categories={categories}|platform_ack_begin_cancellations={}|platform_ack_connect_cancellations={}",
        report.sockets_created(),
        report.policy_calls(),
        report.connects_started(),
        report.connects_completed(),
        report.failures(),
        platform.experimental_ack_begin_cancellations(),
        platform.experimental_ack_connect_cancellations()
    )
}
pub fn platform_clean(
    report: PlatformNetworkReport,
    joined_ack_begin_cancellations: usize,
    joined_ack_connect_cancellations: usize,
) -> bool {
    report.sockets_created() > 0
        && report.sockets_created() == report.policy_calls()
        && report.sockets_created() == report.connects_started() + joined_ack_begin_cancellations
        && report.connects_started()
            == report.connects_completed() + joined_ack_connect_cancellations
        && report.failures() == joined_ack_begin_cancellations + joined_ack_connect_cancellations
}

pub fn outbound(server: SocketAddr, config: &Config) -> OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(r#"{{"protocol":"vless","tag":"h1-async-comparison","settings":{{"address":"{}","port":{},"id":"{VLESS_UUID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"host":"www.microsoft.com","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}},"xPaddingBytes":100,"uplinkDataPlacement":"body","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20,"xmux":{{"maxConcurrency":{},"maxConnections":{},"cMaxReuseTimes":{},"hMaxRequestTimes":100000,"hMaxReusableSecs":600}}}}}}}}"#, server.ip(), server.port(), config.profile.parent_logical_limit(), config.parent_cap(), config.profile.reuse())).expect("fixed valid H1 comparison outbound")
}
pub fn client_policy() -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::new(
            None,
            IO_TIMEOUT,
            IO_TIMEOUT,
            Duration::from_mins(1),
            DRAIN_TIMEOUT,
            DRAIN_TIMEOUT,
            H1CodecLimits::default(),
        )
        .expect("valid pool policy"),
        IO_TIMEOUT,
        POLL_INTERVAL,
    )
    .expect("valid endpoint policy")
}
pub fn server_policy(config: &Config) -> H1ServerPolicy {
    H1ServerPolicy::new(
        config.server_connection_limit(),
        256,
        H1ServerTimeouts::new(
            IO_TIMEOUT,
            IO_TIMEOUT,
            Duration::from_mins(1),
            DRAIN_TIMEOUT,
            Duration::from_secs(2),
            DRAIN_TIMEOUT,
        )
        .expect("valid server timeouts"),
        H1CodecLimits::default(),
    )
    .expect("valid server policy")
}
pub fn registry_policy(config: &Config) -> ReliableDownlinkRegistryPolicy {
    ReliableDownlinkRegistryPolicy::new(
        NonZeroUsize::new(config.concurrency + 64).expect("nonzero registry cap"),
        NonZeroUsize::new(256).expect("nonzero session id bytes"),
    )
}

#[derive(Default)]
pub struct Gauge {
    pub live: AtomicUsize,
    pub peak: AtomicUsize,
    pub started: AtomicUsize,
    pub joined: AtomicUsize,
}
impl Gauge {
    pub fn start(&self) {
        let live = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(live, Ordering::SeqCst);
        self.started.fetch_add(1, Ordering::SeqCst);
    }
    pub fn stop(&self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
    pub fn joined(&self) {
        self.joined.fetch_add(1, Ordering::SeqCst);
    }
    pub fn fields(&self, prefix: &str) -> String {
        format!(
            "{prefix}_live={}|{prefix}_peak={}|{prefix}_started={}|{prefix}_joined={}",
            self.live.load(Ordering::SeqCst),
            self.peak.load(Ordering::SeqCst),
            self.started.load(Ordering::SeqCst),
            self.joined.load(Ordering::SeqCst)
        )
    }
    pub fn clean(&self) -> bool {
        self.live.load(Ordering::SeqCst) == 0
            && self.started.load(Ordering::SeqCst) == self.joined.load(Ordering::SeqCst)
    }
}
pub struct LiveGuard(pub Arc<Gauge>);
impl LiveGuard {
    pub fn new(gauge: Arc<Gauge>) -> Self {
        gauge.start();
        Self(gauge)
    }
}
impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

#[derive(Default)]
pub struct RoundSummary {
    pub clean: bool,
    pub success: usize,
    pub failure: usize,
    pub extra: String,
}
impl RoundSummary {
    pub fn failed() -> Self {
        Self {
            failure: 1,
            ..Self::default()
        }
    }
    pub fn fields(&self) -> String {
        let base = format!(
            "success={}|failure={}|clean={}",
            self.success, self.failure, self.clean
        );
        if self.extra.is_empty() {
            base
        } else {
            format!("{base}|{}", self.extra)
        }
    }
}

pub fn percentile(values: &[u128], percentage: usize) -> u128 {
    if values.is_empty() {
        return 0;
    }
    let mut values = values.to_vec();
    values.sort_unstable();
    let rank = values.len().saturating_mul(percentage).saturating_add(99) / 100;
    values[rank.saturating_sub(1).min(values.len() - 1)]
}
pub fn latency_fields(prefix: &str, values: &[u128]) -> String {
    format!(
        "{prefix}_n={}|{prefix}_p50_us={}|{prefix}_p95_us={}|{prefix}_p99_us={}",
        values.len(),
        percentile(values, 50),
        percentile(values, 95),
        percentile(values, 99)
    )
}
