// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(any(windows, target_os = "linux"))]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{RealityTargetPlan, parse_core_config_json};
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfigDrivenDnsNetworkFactory, ConfigDrivenNetworkBuildFailure,
    ConfigDrivenNetworkDependencies, ConfigDrivenRealityH2Policy, ConfigDrivenRealityH2RunReport,
    ConfigDrivenRealityH2Runtime, ConfigDrivenResolver, ConfigDrivenTcpDialer, CoreHostPolicy,
    CoreInstanceBuilder, CoreRunReport, CoreVlessClientConfig, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, RealityClientDeadlinePolicy,
    RealityServerExecutionLimits, RealityXhttpH2EndpointPolicy, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy, VlessXhttpClientEndpointPolicy,
    VlessXhttpPacketAckCapability,
};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};

// Only the new retaining case selects this existing held-process recorder.
// The shared fixture contains no tests; its launcher/time helper stays canonical.
#[cfg(windows)]
use weneed_runtime as runtime_api;
#[path = "v9d_config_driven_interop/retaining_identity69.rs"]
mod retaining_identity69;
#[cfg(windows)]
#[allow(
    dead_code,
    reason = "Reuse only the qualified process owner from the shared Go fixture"
)]
#[path = "h2_native_go_interop/fixture.rs"]
mod retaining_identity_fixture;

const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_PRIVATE_KEY_BASE64URL: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_SHORT_ID: &str = "1020304050607080";
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const SERVER_NAME: &str = "www.microsoft.com";
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_TIMEOUT: Duration = Duration::from_secs(15);
const PROCESS_START_TIMEOUT: Duration = Duration::from_secs(20);
const PROCESS_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_EXIT_TIMEOUT: Duration = Duration::from_secs(22);
const WORKER_SIGNAL_TIMEOUT: Duration = Duration::from_secs(20);
const WORKER_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_POLL_TIMEOUT: Duration = Duration::from_millis(50);
const ENHANCED_REQUEST_BYTES: usize = 32 * 1024;
const ENHANCED_RESPONSE_BYTES: usize = 256 * 1024;
const ENHANCED_PREFIX_BYTES: usize = 4 * 1024;
#[cfg(windows)]
const FINAL_V27_SHA256: &str = "84911e052a71bbfd5722f717741978133f4c1582827704a23072ffea15b76b16";
#[cfg(target_os = "linux")]
const FINAL_V27_SHA256: &str = "a5d1bdca264b5612c58b0a16891154b0db6d6b7332b5ded351406c6dc532818e";
#[cfg(windows)]
const V9D_BINARY_NAME: &str = "xray-v9d.exe";
#[cfg(target_os = "linux")]
const V9D_BINARY_NAME: &str = "xray-v9d";
#[cfg(windows)]
const FINAL_V27_BINARY_NAME: &str = "xray-final-v27.exe";
#[cfg(target_os = "linux")]
const FINAL_V27_BINARY_NAME: &str = "xray-final-v27";
#[cfg(windows)]
const V9D_PEER_BINARY_NAME: &str = "v9d-r7l-peer.test.exe";
#[cfg(target_os = "linux")]
const V9D_PEER_BINARY_NAME: &str = "v9d-r7l-peer.test";
const VLESS_ENCRYPTION_SECRET_BYTES: [u8; X25519_KEY_LEN] = [0x41; X25519_KEY_LEN];
const MLDSA65_SEED_BYTES: [u8; 32] = [0x4d; 32];

#[derive(Clone, Copy)]
struct LegacyCase {
    name: &'static str,
    mode: &'static str,
    flow: &'static str,
}

const LEGACY_CASES: [LegacyCase; 3] = [
    LegacyCase {
        name: "plain-stream-one",
        mode: "stream-one",
        flow: "",
    },
    LegacyCase {
        name: "plain-stream-up",
        mode: "stream-up",
        flow: "",
    },
    LegacyCase {
        name: "vision-stream-one",
        mode: "stream-one",
        flow: "xtls-rprx-vision",
    },
];

const ENHANCED_CASE: LegacyCase = LegacyCase {
    name: "plain-packet-up-parent-loss",
    mode: "packet-up",
    flow: "",
};

const FINAL_V27_CLIENT_CASE: LegacyCase = LegacyCase {
    name: "final-v27-client-packet-up",
    mode: "packet-up",
    flow: "",
};

const FINAL_V27_RETAINING_CLIENT_CASE: LegacyCase = LegacyCase {
    name: "final-v27-client-original-h2-inbox-retaining",
    mode: "packet-up",
    flow: "",
};

const FINAL_V27_ENCRYPTED_MLDSA65_CLIENT_CASE: LegacyCase = LegacyCase {
    name: "final-v27-client-encrypted-mldsa65-packet-up",
    mode: "packet-up",
    flow: "",
};

const RUST_RUST_ENCRYPTED_MLDSA65_PROCESS_CASE: LegacyCase = LegacyCase {
    name: "rust-client-rust-server-encrypted-mldsa65-packet-up",
    mode: "packet-up",
    flow: "",
};

const RUST_CORE_CLIENT_HELPER_ENV: &str = "WENEED_RUST_CORE_CLIENT_HELPER";
const RUST_CORE_CLIENT_CONFIG_ENV: &str = "WENEED_RUST_CORE_CLIENT_CONFIG";
const RUST_CORE_CLIENT_LISTENER_ENV: &str = "WENEED_RUST_CORE_CLIENT_LISTENER";
const RUST_CORE_CLIENT_TARGET_ENV: &str = "WENEED_RUST_CORE_CLIENT_TARGET";
const RUST_CORE_CLIENT_REPORT_ENV: &str = "WENEED_RUST_CORE_CLIENT_REPORT";

const R7M_DNS_CASE: LegacyCase = LegacyCase {
    name: "configured-dns-domain-target",
    mode: "stream-one",
    flow: "",
};
const R7M_TARGET_DOMAIN: &str = "r7m-target.test";
const R7O_DNS_CASE: LegacyCase = LegacyCase {
    name: "configured-dns-domain-nameserver-bootstrap",
    mode: "stream-one",
    flow: "",
};
const R7O_TARGET_DOMAIN: &str = "r7o-target.test";
const R7O_NAMESERVER_DOMAIN: &str = "r7o-nameserver.test";
const R7P_DNS_CASE: LegacyCase = LegacyCase {
    name: "configured-tcp-dns-domain-nameserver-bootstrap",
    mode: "stream-one",
    flow: "",
};
const R7P_TARGET_DOMAIN: &str = "r7p-target.test";
const R7P_NAMESERVER_DOMAIN: &str = "r7p-nameserver.test";
const PINNED_V9D_SHA256: [&str; 2] = [
    "bc0c2479d6e6727ed5b4497690e6df3d73aa574923d932b9ed050800e1dcfe9b",
    "484a544349fc1dcd7b35cc3b17981eb0a19029450966c168a0d36dd3ff08f105",
];
const DNS_PEER_CASE_TIMEOUT: Duration = Duration::from_secs(40);
const R7N_DNS_BARRIER_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R7nDnsScenario {
    DomainsSelect,
    ExpectedUnexpectedFallback,
    ParallelPolicyGroup,
}

#[derive(Clone, Copy, Debug)]
struct R7nDnsCase {
    name: &'static str,
    target_domain: &'static str,
    scenario: R7nDnsScenario,
}

impl R7nDnsCase {
    const fn legacy(self) -> LegacyCase {
        LegacyCase {
            name: self.name,
            mode: "stream-one",
            flow: "",
        }
    }

    const fn fixture_servers(self) -> [R7nDnsServerSpec; 2] {
        match self.scenario {
            R7nDnsScenario::DomainsSelect => [
                R7nDnsServerSpec::answer([192, 0, 2, 10]),
                R7nDnsServerSpec::answer([127, 0, 0, 1]),
            ],
            R7nDnsScenario::ExpectedUnexpectedFallback => [
                R7nDnsServerSpec::two_answers([127, 0, 0, 2], [192, 0, 2, 10]),
                R7nDnsServerSpec::answer([127, 0, 0, 1]),
            ],
            R7nDnsScenario::ParallelPolicyGroup => [
                R7nDnsServerSpec::barrier_answer([127, 0, 0, 1]),
                R7nDnsServerSpec::barrier_answer([127, 0, 0, 1]),
            ],
        }
    }

    const fn expected_requests(self) -> &'static [usize] {
        match self.scenario {
            R7nDnsScenario::DomainsSelect => &[1],
            R7nDnsScenario::ExpectedUnexpectedFallback | R7nDnsScenario::ParallelPolicyGroup => {
                &[0, 1]
            }
        }
    }

    const fn expected_policy_counters(self) -> R7nDnsPolicyCounters {
        match self.scenario {
            R7nDnsScenario::DomainsSelect => R7nDnsPolicyCounters {
                server_attempts: 1,
                policy_fallbacks: 0,
                parallel_lookups: 0,
                filtered_answers: 0,
            },
            R7nDnsScenario::ExpectedUnexpectedFallback => R7nDnsPolicyCounters {
                server_attempts: 2,
                policy_fallbacks: 1,
                parallel_lookups: 0,
                filtered_answers: 1,
            },
            R7nDnsScenario::ParallelPolicyGroup => R7nDnsPolicyCounters {
                server_attempts: 2,
                policy_fallbacks: 0,
                parallel_lookups: 1,
                filtered_answers: 0,
            },
        }
    }
}

const R7N_DNS_CASES: [R7nDnsCase; 3] = [
    R7nDnsCase {
        name: "r7n-domains-select",
        target_domain: "r7n-domains-select.test",
        scenario: R7nDnsScenario::DomainsSelect,
    },
    R7nDnsCase {
        name: "r7n-expected-unexpected-fallback",
        target_domain: "r7n-expected-unexpected-fallback.test",
        scenario: R7nDnsScenario::ExpectedUnexpectedFallback,
    },
    R7nDnsCase {
        name: "r7n-parallel-policy-group",
        target_domain: "r7n-parallel-policy-group.test",
        scenario: R7nDnsScenario::ParallelPolicyGroup,
    },
];

#[derive(Clone, Copy, Debug)]
struct R7nDnsPolicyCounters {
    server_attempts: usize,
    policy_fallbacks: usize,
    parallel_lookups: usize,
    filtered_answers: usize,
}

#[derive(Clone, Copy, Debug)]
struct R7nDnsServerSpec {
    answers: [[u8; 4]; 2],
    answer_count: usize,
    wait_for_parallel_peer: bool,
}

impl R7nDnsServerSpec {
    const fn answer(answer: [u8; 4]) -> Self {
        Self {
            answers: [answer, [0, 0, 0, 0]],
            answer_count: 1,
            wait_for_parallel_peer: false,
        }
    }

    const fn two_answers(first: [u8; 4], second: [u8; 4]) -> Self {
        Self {
            answers: [first, second],
            answer_count: 2,
            wait_for_parallel_peer: false,
        }
    }

    const fn barrier_answer(answer: [u8; 4]) -> Self {
        Self {
            answers: [answer, [0, 0, 0, 0]],
            answer_count: 1,
            wait_for_parallel_peer: true,
        }
    }
}

#[derive(Clone, Default)]
struct NetworkEvidence {
    resolver_cancelled: Arc<AtomicBool>,
    dialer_cancelled: Arc<AtomicBool>,
    dial_calls: Arc<AtomicUsize>,
}

#[derive(Default)]
struct ParentRelayControl {
    drop_generation: AtomicUsize,
    dropped_parents: AtomicUsize,
    stop: AtomicBool,
}

#[derive(Debug)]
struct ParentRelayEvidence {
    accepted_parents: usize,
    dropped_parents: usize,
}

struct EnhancedWorkerCleanup {
    relay: Arc<ParentRelayControl>,
    observation_stop: Arc<AtomicBool>,
}

impl Drop for EnhancedWorkerCleanup {
    fn drop(&mut self) {
        self.relay.stop.store(true, Ordering::Release);
        self.observation_stop.store(true, Ordering::Release);
    }
}

struct NoDnsResolver {
    cancelled: Arc<AtomicBool>,
}

impl Resolver for NoDnsResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "V9D interop uses an IP target and must not invoke DNS",
        ))
    }
}

impl ConfigDrivenResolver for NoDnsResolver {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

struct ExactTargetDialer {
    expected: SocketAddr,
    calls: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
}

impl Dialer for ExactTargetDialer {
    type Connection = TcpStream;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(DialError::new("interop dialer was cancelled"));
        }
        if target.network() != Network::Tcp
            || target.host() != &Host::Ip(self.expected.ip())
            || target.port() != self.expected.port()
        {
            return Err(DialError::new(format!(
                "unexpected interop target {target:?}"
            )));
        }
        self.calls.fetch_add(1, Ordering::AcqRel);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self.cancelled.load(Ordering::Acquire) {
                return Err(DialError::new("interop dialer was cancelled"));
            }
            match TcpStream::connect_timeout(&self.expected, Duration::from_millis(50)) {
                Ok(socket) => return Ok(socket),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::AddrNotAvailable
                    ) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(DialError::new(error.to_string())),
            }
        }
    }
}

impl ConfigDrivenTcpDialer for ExactTargetDialer {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct RetainingDialHold {
    entered: AtomicBool,
    released: AtomicBool,
}
struct RetainingDialRelease(Option<Arc<RetainingDialHold>>);
impl Drop for RetainingDialRelease {
    fn drop(&mut self) {
        if let Some(hold) = &self.0 {
            hold.released.store(true, Ordering::Release);
        }
    }
}
struct RetainingExactTargetDialer {
    inner: ExactTargetDialer,
    hold: Option<Arc<RetainingDialHold>>,
}
impl Dialer for RetainingExactTargetDialer {
    type Connection = TcpStream;
    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        if let Some(hold) = &self.hold {
            hold.entered.store(true, Ordering::Release);
            while !hold.released.load(Ordering::Acquire) {
                if self.inner.cancelled.load(Ordering::Acquire) {
                    return Err(DialError::new(
                        "original configured dialer cancellation ended fixture hold",
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
        self.inner.dial(target)
    }
}
impl ConfigDrivenTcpDialer for RetainingExactTargetDialer {
    fn cancellation_bound(&self) -> Duration {
        self.inner.cancellation_bound()
    }
    fn cancel(&self) {
        self.inner.cancel();
    }
}

#[derive(Debug)]
struct TargetEvidence {
    accepted_connections: usize,
    request_bytes: usize,
    response_bytes: usize,
}

struct CaseArtifacts {
    directory: PathBuf,
    evidence_root: PathBuf,
    preserve: bool,
    config: PathBuf,
    preflight_log: PathBuf,
    process_log: PathBuf,
}

impl CaseArtifacts {
    fn create(case: LegacyCase) -> Result<Self, String> {
        let root = audit_root();
        let temporary_root = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        fs::create_dir_all(&logs).map_err(display_error)?;
        let directory = temporary_root.join(format!("{}-{}", case.name, std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        Ok(Self {
            evidence_root: root,
            preserve: false,
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", case.name)),
            process_log: logs.join(format!("{}.client.log", case.name)),
            directory,
        })
    }

    // Other historical tests retain their original paths and cleanup behavior.
    fn create_final_v27(case: LegacyCase) -> Result<Self, String> {
        let Some(configured) = std::env::var_os("WENEED_R21_FINAL_V27_INTEROP_DIR") else {
            return Self::create(case);
        };
        let configured = PathBuf::from(configured);
        let allowed = workspace_root().join(".audit/r2-1-astra-20260905");
        if !configured.is_absolute()
            || !configured.starts_with(&allowed)
            || configured == allowed
            || configured.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err("WENEED_R21_FINAL_V27_INTEROP_DIR must be an absolute child of the R2.1 audit root without parent components".to_owned());
        }
        let allowed_canonical = allowed.canonicalize().map_err(display_error)?;
        let existing_ancestor = configured
            .ancestors()
            .find(|ancestor| ancestor.exists())
            .ok_or_else(|| "R2.1 evidence path has no existing ancestor".to_owned())?;
        if !existing_ancestor
            .canonicalize()
            .map_err(display_error)?
            .starts_with(&allowed_canonical)
        {
            return Err("R2.1 evidence path resolves outside the audit root".to_owned());
        }
        fs::create_dir_all(&configured).map_err(display_error)?;
        let root = configured.join(case.name);
        // create_dir is deliberate: an existing case, even empty, is immutable.
        fs::create_dir(&root).map_err(|error| {
            format!("refusing to replace R2.1 case {}: {error}", root.display())
        })?;
        let directory = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir(&directory).map_err(display_error)?;
        fs::create_dir(&logs).map_err(display_error)?;
        eprintln!(
            "R21_FINAL_V27_EVIDENCE|case={}|root={}",
            case.name,
            root.display()
        );
        Ok(Self {
            evidence_root: root,
            preserve: true,
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", case.name)),
            process_log: logs.join(format!("{}.client.log", case.name)),
            directory,
        })
    }
}

impl Drop for CaseArtifacts {
    fn drop(&mut self) {
        if self.preserve {
            return;
        }
        let temporary_root = audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

struct R7mDnsArtifacts {
    directory: PathBuf,
    config: PathBuf,
    preflight_log: PathBuf,
    process_log: PathBuf,
}

impl R7mDnsArtifacts {
    fn create() -> Result<Self, String> {
        let root = r7m_audit_root();
        let temporary_root = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        fs::create_dir_all(&logs).map_err(display_error)?;
        let directory =
            temporary_root.join(format!("{}-{}", R7M_DNS_CASE.name, std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        Ok(Self {
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", R7M_DNS_CASE.name)),
            process_log: logs.join(format!("{}.client.log", R7M_DNS_CASE.name)),
            directory,
        })
    }
}

impl Drop for R7mDnsArtifacts {
    fn drop(&mut self) {
        let temporary_root = r7m_audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

struct R7oDnsArtifacts {
    directory: PathBuf,
    config: PathBuf,
    preflight_log: PathBuf,
    process_log: PathBuf,
}

impl R7oDnsArtifacts {
    fn create() -> Result<Self, String> {
        let root = r7o_audit_root();
        let temporary_root = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        fs::create_dir_all(&logs).map_err(display_error)?;
        let directory =
            temporary_root.join(format!("{}-{}", R7O_DNS_CASE.name, std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        Ok(Self {
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", R7O_DNS_CASE.name)),
            process_log: logs.join(format!("{}.client.log", R7O_DNS_CASE.name)),
            directory,
        })
    }
}

impl Drop for R7oDnsArtifacts {
    fn drop(&mut self) {
        let temporary_root = r7o_audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

struct R7pDnsArtifacts {
    directory: PathBuf,
    config: PathBuf,
    preflight_log: PathBuf,
    process_log: PathBuf,
}

impl R7pDnsArtifacts {
    fn create() -> Result<Self, String> {
        let root = r7p_audit_root();
        let temporary_root = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        fs::create_dir_all(&logs).map_err(display_error)?;
        let directory =
            temporary_root.join(format!("{}-{}", R7P_DNS_CASE.name, std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        Ok(Self {
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", R7P_DNS_CASE.name)),
            process_log: logs.join(format!("{}.client.log", R7P_DNS_CASE.name)),
            directory,
        })
    }
}

impl Drop for R7pDnsArtifacts {
    fn drop(&mut self) {
        let temporary_root = r7p_audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

struct R7nDnsArtifacts {
    directory: PathBuf,
    config: PathBuf,
    preflight_log: PathBuf,
    process_log: PathBuf,
}

impl R7nDnsArtifacts {
    fn create(case: R7nDnsCase) -> Result<Self, String> {
        let root = r7n_audit_root();
        let temporary_root = root.join("tmp");
        let logs = root.join("logs");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        fs::create_dir_all(&logs).map_err(display_error)?;
        let directory = temporary_root.join(format!("{}-{}", case.name, std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        Ok(Self {
            config: directory.join("client.json"),
            preflight_log: logs.join(format!("{}.preflight.log", case.name)),
            process_log: logs.join(format!("{}.client.log", case.name)),
            directory,
        })
    }
}

impl Drop for R7nDnsArtifacts {
    fn drop(&mut self) {
        let temporary_root = r7n_audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

#[derive(Default)]
struct DnsReplyBarrierState {
    arrivals: usize,
    released: bool,
    failed: bool,
}

struct BoundedDnsReplyBarrier {
    expected: usize,
    state: Mutex<DnsReplyBarrierState>,
    wake: Condvar,
}

impl BoundedDnsReplyBarrier {
    fn new(expected: usize) -> Self {
        Self {
            expected,
            state: Mutex::new(DnsReplyBarrierState::default()),
            wake: Condvar::new(),
        }
    }

    fn arrive_and_wait(&self) -> Result<(), String> {
        let deadline = Instant::now() + R7N_DNS_BARRIER_TIMEOUT;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "R7N DNS reply barrier mutex was poisoned".to_owned())?;
        if state.failed {
            return Err("R7N DNS reply barrier was already failed".to_owned());
        }
        if state.released {
            return Ok(());
        }
        state.arrivals = state.arrivals.saturating_add(1);
        if state.arrivals == self.expected {
            state.released = true;
            self.wake.notify_all();
            return Ok(());
        }
        if state.arrivals > self.expected {
            state.failed = true;
            self.wake.notify_all();
            return Err(format!(
                "R7N DNS reply barrier observed {} arrivals, expected {}",
                state.arrivals, self.expected
            ));
        }

        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                state.failed = true;
                self.wake.notify_all();
                return Err(format!(
                    "R7N DNS reply barrier did not receive {} arrivals within {:?}",
                    self.expected, R7N_DNS_BARRIER_TIMEOUT
                ));
            };
            let (next, wait) = self
                .wake
                .wait_timeout(state, remaining)
                .map_err(|_| "R7N DNS reply barrier mutex was poisoned".to_owned())?;
            state = next;
            if state.released {
                return Ok(());
            }
            if state.failed {
                return Err("R7N DNS reply barrier peer failed".to_owned());
            }
            if wait.timed_out() {
                state.failed = true;
                self.wake.notify_all();
                return Err(format!(
                    "R7N DNS reply barrier did not receive {} arrivals within {:?}",
                    self.expected, R7N_DNS_BARRIER_TIMEOUT
                ));
            }
        }
    }
}

struct R7nDnsFixture {
    addresses: Vec<SocketAddr>,
    requests: Arc<Mutex<Vec<usize>>>,
    stop: Arc<AtomicBool>,
    joins: Vec<thread::JoinHandle<Result<(), String>>>,
}

impl R7nDnsFixture {
    fn spawn(case: R7nDnsCase) -> Result<Self, String> {
        let specs = case.fixture_servers();
        let mut sockets = Vec::with_capacity(specs.len());
        let mut addresses = Vec::with_capacity(specs.len());
        for _ in &specs {
            let socket = UdpSocket::bind("127.0.0.1:0").map_err(display_error)?;
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .map_err(display_error)?;
            addresses.push(socket.local_addr().map_err(display_error)?);
            sockets.push(socket);
        }

        let parallel_participants = specs
            .iter()
            .filter(|spec| spec.wait_for_parallel_peer)
            .count();
        let barrier = (parallel_participants > 0)
            .then(|| Arc::new(BoundedDnsReplyBarrier::new(parallel_participants)));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut joins = Vec::with_capacity(specs.len());
        for (server_index, (socket, spec)) in sockets.into_iter().zip(specs).enumerate() {
            let worker_requests = Arc::clone(&requests);
            let worker_stop = Arc::clone(&stop);
            let worker_barrier = barrier.clone();
            joins.push(thread::spawn(move || {
                let mut buffer = [0_u8; 512];
                let mut local_requests = 0_usize;
                loop {
                    if worker_stop.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    let (length, peer) = match socket.recv_from(&mut buffer) {
                        Ok(received) => received,
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(error) => return Err(display_error(error)),
                    };
                    if worker_stop.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    validate_configured_dns_query(&buffer[..length], case.target_domain)?;
                    local_requests = local_requests.saturating_add(1);
                    worker_requests
                        .lock()
                        .map_err(|_| "R7N DNS request multiset mutex was poisoned".to_owned())?
                        .push(server_index);
                    if spec.wait_for_parallel_peer && local_requests == 1 {
                        worker_barrier
                            .as_ref()
                            .ok_or_else(|| "R7N DNS reply barrier was not created".to_owned())?
                            .arrive_and_wait()?;
                    }
                    let response = configured_dns_answers(
                        &buffer[..length],
                        &spec.answers[..spec.answer_count],
                    );
                    let sent = socket.send_to(&response, peer).map_err(display_error)?;
                    if sent != response.len() {
                        return Err(format!(
                            "R7N DNS server {server_index} sent {sent} byte(s), expected {}",
                            response.len()
                        ));
                    }
                }
            }));
        }
        Ok(Self {
            addresses,
            requests,
            stop,
            joins,
        })
    }

    fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    fn stop_and_join(&mut self) -> Result<Vec<usize>, String> {
        self.stop.store(true, Ordering::Release);
        for address in &self.addresses {
            if let Ok(waker) = UdpSocket::bind("127.0.0.1:0") {
                let _ = waker.send_to(&[0], address);
            }
        }

        let mut first_error = None;
        for join in std::mem::take(&mut self.joins) {
            match join.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error.get_or_insert_with(|| {
                        "R7N DNS fixture worker panicked before join".to_owned()
                    });
                }
            }
        }
        for address in &self.addresses {
            if let Err(error) = UdpSocket::bind(address) {
                first_error.get_or_insert_with(|| {
                    format!("R7N DNS fixture port {address} was not released after join: {error}")
                });
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        let mut requests = self
            .requests
            .lock()
            .map_err(|_| "R7N DNS request multiset mutex was poisoned".to_owned())?
            .clone();
        requests.sort_unstable();
        Ok(requests)
    }

    fn finish(mut self) -> Result<Vec<usize>, String> {
        self.stop_and_join()
    }
}

impl Drop for R7nDnsFixture {
    fn drop(&mut self) {
        if !self.joins.is_empty() {
            let _ = self.stop_and_join();
        }
    }
}

struct DeterministicUdpDnsFixture {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<Result<usize, String>>>,
}

impl DeterministicUdpDnsFixture {
    fn spawn(expected_domain: &'static str, answer: [u8; 4]) -> Result<Self, String> {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(display_error)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(display_error)?;
        let address = socket.local_addr().map_err(display_error)?;
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_requests = Arc::clone(&requests);
        let worker_stop = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            loop {
                if worker_stop.load(Ordering::Acquire) {
                    return Ok(worker_requests.load(Ordering::Acquire));
                }
                let (length, peer) = match socket.recv_from(&mut buffer) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(display_error(error)),
                };
                if worker_stop.load(Ordering::Acquire) {
                    return Ok(worker_requests.load(Ordering::Acquire));
                }
                validate_configured_dns_query(&buffer[..length], expected_domain)?;
                worker_requests.fetch_add(1, Ordering::AcqRel);
                let response = configured_dns_answer(&buffer[..length], answer);
                let sent = socket.send_to(&response, peer).map_err(display_error)?;
                if sent != response.len() {
                    return Err(format!(
                        "DNS fixture sent {sent} byte(s), expected {}",
                        response.len()
                    ));
                }
            }
        });
        Ok(Self {
            address,
            requests,
            stop,
            join: Some(join),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }

    fn stop_and_join(&mut self) -> Result<usize, String> {
        self.stop.store(true, Ordering::Release);
        if let Ok(waker) = UdpSocket::bind("127.0.0.1:0") {
            let _ = waker.send_to(&[0], self.address);
        }
        let Some(join) = self.join.take() else {
            return Ok(self.requests());
        };
        join.join()
            .map_err(|_| "DNS fixture worker panicked".to_owned())?
    }

    fn finish(mut self) -> Result<usize, String> {
        let requests = self.stop_and_join()?;
        let rebound = UdpSocket::bind(self.address).map_err(|error| {
            format!(
                "DNS fixture port {} was not released after join: {error}",
                self.address
            )
        })?;
        drop(rebound);
        Ok(requests)
    }
}

impl Drop for DeterministicUdpDnsFixture {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[derive(Debug)]
struct DeterministicTcpDnsEvidence {
    accepted_connections: usize,
    framed_queries: usize,
    responses: usize,
    udp_datagrams: usize,
}

struct DeterministicTcpDnsFixture {
    address: SocketAddr,
    accepted_connections: Arc<AtomicUsize>,
    framed_queries: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    udp_probe: Option<UdpSocket>,
    join: Option<thread::JoinHandle<Result<(), String>>>,
}

impl DeterministicTcpDnsFixture {
    fn spawn(expected_domain: &'static str, answer: [u8; 4]) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(display_error)?;
        listener.set_nonblocking(true).map_err(display_error)?;
        let address = listener.local_addr().map_err(display_error)?;
        let udp_probe = UdpSocket::bind(address).map_err(display_error)?;
        udp_probe.set_nonblocking(true).map_err(display_error)?;
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let framed_queries = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_accepted = Arc::clone(&accepted_connections);
        let worker_queries = Arc::clone(&framed_queries);
        let worker_responses = Arc::clone(&responses);
        let worker_stop = Arc::clone(&stop);
        let join = thread::spawn(move || {
            loop {
                if worker_stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => return Err(display_error(error)),
                };
                if worker_stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                worker_accepted.fetch_add(1, Ordering::AcqRel);
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .map_err(display_error)?;
                stream
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .map_err(display_error)?;
                let mut framed_length = [0_u8; 2];
                stream
                    .read_exact(&mut framed_length)
                    .map_err(display_error)?;
                let query_length = usize::from(u16::from_be_bytes(framed_length));
                if !(12..=512).contains(&query_length) {
                    return Err(format!(
                        "configured TCP DNS fixture rejected frame length {query_length}"
                    ));
                }
                let mut query = vec![0_u8; query_length];
                stream.read_exact(&mut query).map_err(display_error)?;
                validate_configured_dns_query(&query, expected_domain)?;
                worker_queries.fetch_add(1, Ordering::AcqRel);
                let response = configured_dns_answer(&query, answer);
                let response_length = u16::try_from(response.len())
                    .map_err(|_| "configured TCP DNS response exceeded u16 framing".to_owned())?;
                stream
                    .write_all(&response_length.to_be_bytes())
                    .map_err(display_error)?;
                stream.write_all(&response).map_err(display_error)?;
                worker_responses.fetch_add(1, Ordering::AcqRel);
            }
        });
        Ok(Self {
            address,
            accepted_connections,
            framed_queries,
            responses,
            stop,
            udp_probe: Some(udp_probe),
            join: Some(join),
        })
    }

    const fn address(&self) -> SocketAddr {
        self.address
    }

    fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::Acquire)
    }

    fn framed_queries(&self) -> usize {
        self.framed_queries.load(Ordering::Acquire)
    }

    fn responses(&self) -> usize {
        self.responses.load(Ordering::Acquire)
    }

    fn udp_datagrams(&self) -> Result<usize, String> {
        let probe = self
            .udp_probe
            .as_ref()
            .ok_or_else(|| "configured TCP DNS UDP probe was already released".to_owned())?;
        let mut datagrams = 0_usize;
        let mut buffer = [0_u8; 512];
        loop {
            match probe.recv_from(&mut buffer) {
                Ok(_) => datagrams = datagrams.saturating_add(1),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(datagrams),
                Err(error) => return Err(display_error(error)),
            }
        }
    }

    fn stop_and_join(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        join.join()
            .map_err(|_| "configured TCP DNS fixture worker panicked".to_owned())?
    }

    fn finish(mut self) -> Result<DeterministicTcpDnsEvidence, String> {
        self.stop_and_join()?;
        let udp_datagrams = self.udp_datagrams()?;
        let evidence = DeterministicTcpDnsEvidence {
            accepted_connections: self.accepted_connections(),
            framed_queries: self.framed_queries(),
            responses: self.responses(),
            udp_datagrams,
        };
        let udp_probe = self
            .udp_probe
            .take()
            .ok_or_else(|| "configured TCP DNS UDP probe was already released".to_owned())?;
        drop(udp_probe);
        let rebound_tcp = TcpListener::bind(self.address).map_err(|error| {
            format!(
                "configured TCP DNS listener {} was not released after join: {error}",
                self.address
            )
        })?;
        let rebound_udp = UdpSocket::bind(self.address).map_err(|error| {
            format!(
                "configured TCP DNS UDP sentinel {} was not released after join: {error}",
                self.address
            )
        })?;
        drop((rebound_tcp, rebound_udp));
        Ok(evidence)
    }
}

impl Drop for DeterministicTcpDnsFixture {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

struct OverlayPayloadArtifacts {
    directory: PathBuf,
    request: PathBuf,
    response: PathBuf,
}

impl OverlayPayloadArtifacts {
    fn create(case: LegacyCase, request: &[u8], response: &[u8]) -> Result<Self, String> {
        let temporary_root = audit_root().join("tmp");
        fs::create_dir_all(&temporary_root).map_err(display_error)?;
        let directory = temporary_root.join(format!(
            "{}-{}-overlay-payload",
            case.name,
            std::process::id()
        ));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(display_error)?;
        }
        fs::create_dir(&directory).map_err(display_error)?;
        let request_path = directory.join("request.bin");
        let response_path = directory.join("response.bin");
        fs::write(&request_path, request).map_err(display_error)?;
        fs::write(&response_path, response).map_err(display_error)?;
        Ok(Self {
            directory,
            request: request_path,
            response: response_path,
        })
    }
}

impl Drop for OverlayPayloadArtifacts {
    fn drop(&mut self) {
        let temporary_root = audit_root().join("tmp");
        if self.directory.starts_with(&temporary_root) && self.directory != temporary_root {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

struct ManagedChild {
    child: Child,
    log: PathBuf,
    reaped: bool,
}

#[derive(Clone, Copy)]
struct OverlayPeerInput<'a> {
    case: LegacyCase,
    endpoint: SocketAddr,
    target: SocketAddr,
    control: SocketAddr,
    public_key: [u8; 32],
    request: &'a [u8],
    response: &'a [u8],
    request_file: Option<&'a Path>,
    response_file: Option<&'a Path>,
    prefix_length: usize,
    parent_loss: bool,
}

impl ManagedChild {
    fn spawn(
        binary: &Path,
        config: &Path,
        log: PathBuf,
        config_test: bool,
    ) -> Result<Self, String> {
        let stdout = create_log(&log)?;
        let stderr = stdout.try_clone().map_err(display_error)?;
        let mut command = Command::new(binary);
        command
            .arg("run")
            .arg("-format")
            .arg("json")
            .arg("-c")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        if config_test {
            command.arg("-test");
        }
        configure_child_process(&mut command);
        let child = command
            .spawn()
            .map_err(|error| format!("spawning frozen V9D binary {}: {error}", binary.display()))?;
        Ok(Self {
            child,
            log,
            reaped: false,
        })
    }

    fn spawn_rust_core_client_helper(
        config: &Path,
        listener: SocketAddr,
        target: SocketAddr,
        report: &Path,
        log: PathBuf,
    ) -> Result<(Self, String), String> {
        let binary = std::env::current_exe().map_err(display_error)?;
        let binary_bytes = fs::read(&binary).map_err(display_error)?;
        let binary_sha256 = hex_encode(digest(&SHA256, &binary_bytes).as_ref());
        let stdout = create_log(&log)?;
        let stderr = stdout.try_clone().map_err(display_error)?;
        let mut command = Command::new(&binary);
        command
            .arg("rust_rust_encrypted_mldsa65_client_process_helper")
            .arg("--ignored")
            .arg("--exact")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(RUST_CORE_CLIENT_HELPER_ENV, "1")
            .env(RUST_CORE_CLIENT_CONFIG_ENV, config)
            .env(RUST_CORE_CLIENT_LISTENER_ENV, listener.to_string())
            .env(RUST_CORE_CLIENT_TARGET_ENV, target.to_string())
            .env(RUST_CORE_CLIENT_REPORT_ENV, report)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        configure_child_process(&mut command);
        let child = command.spawn().map_err(|error| {
            format!(
                "spawning Rust Core client helper {}: {error}",
                binary.display()
            )
        })?;
        Ok((
            Self {
                child,
                log,
                reaped: false,
            },
            binary_sha256,
        ))
    }

    fn spawn_overlay_peer(
        binary: &Path,
        log: PathBuf,
        input: OverlayPeerInput<'_>,
    ) -> Result<Self, String> {
        let stdout = create_log(&log)?;
        let stderr = stdout.try_clone().map_err(display_error)?;
        let mut command = Command::new(binary);
        command
            .arg("-test.run")
            .arg("^TestR7LInteropPeer$")
            .arg("-test.timeout")
            .arg("20s")
            .arg("-test.v")
            .env("R7L_INTEROP_HELPER", "1")
            .env("R7L_MODE", input.case.mode)
            .env("R7L_FLOW", input.case.flow)
            .env("R7L_ENDPOINT", input.endpoint.to_string())
            .env("R7L_TARGET", input.target.to_string())
            .env("R7L_CONTROL", input.control.to_string())
            .env("R7L_PUBLIC_KEY", base64url_no_pad(&input.public_key))
            .env("R7L_SHORT_ID", REALITY_SHORT_ID)
            .env("R7L_SERVER_NAME", SERVER_NAME)
            .env("R7L_UUID", VLESS_UUID)
            .env("R7L_PREFIX_LENGTH", input.prefix_length.to_string())
            .env("R7L_PARENT_LOSS", if input.parent_loss { "1" } else { "0" })
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        if let (Some(request_file), Some(response_file)) = (input.request_file, input.response_file)
        {
            command
                .env("R7L_REQUEST_FILE", request_file)
                .env("R7L_RESPONSE_FILE", response_file);
        } else {
            command
                .env("R7L_REQUEST_HEX", hex_encode(input.request))
                .env("R7L_RESPONSE_HEX", hex_encode(input.response));
        }
        configure_child_process(&mut command);
        let child = command.spawn().map_err(|error| {
            format!(
                "spawning frozen V9D overlay peer {}: {error}",
                binary.display()
            )
        })?;
        Ok(Self {
            child,
            log,
            reaped: false,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = self.child.try_wait().map_err(display_error)?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_status()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "V9D process {} did not exit within {timeout:?}",
                    self.pid()
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn terminate(&mut self) -> Result<ExitStatus, String> {
        if let Some(status) = self.try_status()? {
            return Ok(status);
        }
        self.child.kill().map_err(display_error)?;
        self.wait_for_exit(PROCESS_EXIT_TIMEOUT)
    }

    fn log_tail(&self) -> String {
        redacted_log_tail(&self.log)
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.child.kill();
        let deadline = Instant::now() + PROCESS_EXIT_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    return;
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(_) => return,
            }
        }
    }
}

#[test]
#[ignore = "requires the frozen V9D process; run the recorded R7L interop command"]
fn frozen_v9d_legacy_matrix_reaches_config_driven_public_endpoint() {
    for case in LEGACY_CASES {
        if let Err(error) = run_overlay_legacy_case(case) {
            panic!("{} failed: {error}", case.name);
        }
    }
}

#[test]
#[ignore = "requires the frozen V9D overlay peer and a forced parent loss"]
fn frozen_v9d_packet_up_reliable_downlink_resumes_after_parent_loss() {
    if let Err(error) = run_overlay_enhanced_case() {
        panic!("{} failed: {error}", ENHANCED_CASE.name);
    }
}

#[test]
#[ignore = "records the stock V9D process half-close boundary"]
fn stock_v9d_process_cannot_express_independent_xhttp_uplink_half_close() {
    let case = LEGACY_CASES[0];
    let expected_response = format!("target-to-client|{}", case.name);
    let expected_prefix = expected_response.len() / 2;
    let error = run_stock_boundary_case(case)
        .expect_err("stock V9D process unexpectedly retained the late downlink");
    // The observable boundary is the exact prefix-only response. Depending on
    // whether local process teardown or the failed legacy writer is observed
    // first, endpoint accounting truthfully records cancellation or failure.
    assert!(
        error.contains("downlink mismatch after target observed the uplink EOF")
            && error.contains(&format!(
                "got {expected_prefix} byte(s), expected {}",
                expected_response.len()
            ))
            && (error.contains("applications_cancelled: 1")
                || error.contains("application_failures: 1")),
        "unexpected stock V9D boundary: {error}"
    );
}

#[test]
#[ignore = "requires the frozen Final-v27 client process"]
fn final_v27_client_packet_up_reaches_rust_reliable_endpoint() {
    if let Err(error) = run_final_v27_client_packet_up_case(FINAL_V27_CLIENT_CASE, false) {
        panic!("{} failed: {error}", FINAL_V27_CLIENT_CASE.name);
    }
}

#[test]
#[ignore = "requires the frozen Final-v27 client process"]
fn final_v27_client_encrypted_mldsa65_reaches_rust_reliable_endpoint() {
    if let Err(error) =
        run_final_v27_client_packet_up_case(FINAL_V27_ENCRYPTED_MLDSA65_CLIENT_CASE, true)
    {
        panic!(
            "{} failed: {error}",
            FINAL_V27_ENCRYPTED_MLDSA65_CLIENT_CASE.name
        );
    }
}

#[test]
#[ignore = "spawned only by the Rust/Rust process evidence parent"]
fn rust_rust_encrypted_mldsa65_client_process_helper() {
    if let Err(error) = run_rust_core_client_process_helper() {
        panic!("Rust Core client helper failed: {error}");
    }
}

#[test]
#[ignore = "runs separate Rust Core client and Rust Reality/H2 server processes"]
fn rust_client_encrypted_mldsa65_reaches_rust_server_process() {
    if let Err(error) = run_rust_rust_encrypted_mldsa65_process_case() {
        panic!(
            "{} failed: {error}",
            RUST_RUST_ENCRYPTED_MLDSA65_PROCESS_CASE.name
        );
    }
}

#[test]
#[ignore = "requires the frozen V9D process; run the recorded R7M DNS interop command"]
fn frozen_v9d_client_reaches_domain_target_through_configured_dns() {
    if let Err(error) = run_configured_dns_peer_case() {
        panic!("{} failed: {error}", R7M_DNS_CASE.name);
    }
}

#[test]
#[ignore = "requires the stock frozen V9D process; run the recorded R7O DNS bootstrap interop command"]
fn frozen_v9d_client_reaches_domain_target_through_domain_nameserver_bootstrap() {
    if let Err(error) = run_r7o_dns_bootstrap_peer_case() {
        panic!("{} failed: {error}", R7O_DNS_CASE.name);
    }
}

#[test]
#[ignore = "requires the stock frozen V9D process; run the recorded R7P configured TCP DNS interop command"]
fn frozen_v9d_client_reaches_domain_target_through_configured_tcp_dns_bootstrap() {
    if let Err(error) = run_r7p_dns_tcp_bootstrap_peer_case() {
        panic!("{} failed: {error}", R7P_DNS_CASE.name);
    }
}

#[test]
#[ignore = "requires the stock frozen V9D process; run the recorded R7N DNS policy interop command"]
fn frozen_v9d_client_exercises_r7n_dns_policy_matrix() {
    for case in R7N_DNS_CASES {
        if let Err(error) = run_r7n_dns_policy_peer_case(case) {
            panic!("{} failed: {error}", case.name);
        }
    }
}

#[allow(clippy::too_many_lines, reason = "end-to-end config-driven overlay legacy interop test coordinates Go peer, Rust core, and artifact verification sequentially")] // Keep the end-to-end peer lifecycle linear and auditable.
fn run_overlay_legacy_case(case: LegacyCase) -> Result<(), String> {
    let binary = v9d_peer_binary()?;
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let (control_listener, control_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let request = format!("client-to-target|{}", case.name).into_bytes();
    let response = format!("target-to-client|{}", case.name).into_bytes();
    let evidence = NetworkEvidence::default();
    let factory_evidence = evidence.clone();
    let plan = parse_core_config_json(&server_json(case, listener_port, observation_address))
        .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            move |_target: &RealityTargetPlan| {
                Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                    observation_address,
                    NoDnsResolver {
                        cancelled: Arc::clone(&factory_evidence.resolver_cancelled),
                    },
                    ExactTargetDialer {
                        expected: target_address,
                        calls: Arc::clone(&factory_evidence.dial_calls),
                        cancelled: Arc::clone(&factory_evidence.dialer_cancelled),
                    },
                    FirstAddress,
                ))
            },
            interop_policy(),
        )
        .map_err(display_error)?;
        let peer_log = overlay_peer_log(case);
        let mut peer_process = ManagedChild::spawn_overlay_peer(
            &binary,
            peer_log,
            OverlayPeerInput {
                case,
                endpoint: runtime.local_addr(),
                target: target_address,
                control: control_address,
                public_key: runtime.public_key(),
                request: &request,
                response: &response,
                request_file: None,
                response_file: None,
                prefix_length: response.len() / 2,
                parent_loss: false,
            },
        )?;
        let mut peer_control = accept_peer_ready(&control_listener, &mut peer_process)?;
        set_socket_timeouts(&peer_control)?;
        let mut ready = [0_u8; 6];
        peer_control.read_exact(&mut ready).map_err(display_error)?;
        if ready != *b"READY\n" {
            return Err(format!(
                "overlay peer sent invalid readiness marker {ready:?}"
            ));
        }

        let target = receive_worker("application target", &target_receiver)?;
        join_signalled_worker("application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!("unexpected target evidence: {target:?}"));
        }
        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("runtime shutdown took {shutdown_elapsed:?}"));
        }
        let observation_connections =
            receive_worker("Reality observation target", &observation_receiver)?;
        join_signalled_worker("Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "Reality observation target accepted {observation_connections} connections"
            ));
        }
        peer_control.write_all(b"X").map_err(display_error)?;
        peer_control
            .shutdown(Shutdown::Both)
            .map_err(display_error)?;
        let peer_status = peer_process
            .wait_for_exit(PEER_EXIT_TIMEOUT)
            .inspect_err(|_| {
                let _ = peer_process.terminate();
            })?;
        if !peer_status.success() {
            return Err(format!(
                "V9D overlay peer exited {peer_status}: {}",
                peer_process.log_tail()
            ));
        }
        assert_clean_report(&report)?;
        if evidence.dial_calls.load(Ordering::Acquire) != 1 {
            return Err(format!(
                "target dial count was {}, expected 1",
                evidence.dial_calls.load(Ordering::Acquire)
            ));
        }
        if !evidence.resolver_cancelled.load(Ordering::Acquire)
            || !evidence.dialer_cancelled.load(Ordering::Acquire)
        {
            return Err("network dependencies were not cancelled during shutdown".to_owned());
        }
        eprintln!(
            "V9D_INTEROP|case={}|mode={}|flow={}|pid={}|target_connections=1|request_bytes={}|response_bytes={}|accepted_requests={}|legacy_requests={}|shutdown_ms={}|status=pass",
            case.name,
            case.mode,
            if case.flow.is_empty() {
                "plain"
            } else {
                "vision"
            },
            peer_process.pid(),
            request.len(),
            response.len(),
            report.h2().accepted_requests(),
            report.h2().legacy_requests(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end config-driven overlay enhanced interop test coordinates Go peer, Rust core, and artifact verification sequentially")] // Keep the end-to-end peer lifecycle linear and auditable.
fn run_overlay_enhanced_case() -> Result<(), String> {
    let case = ENHANCED_CASE;
    let binary = v9d_peer_binary()?;
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let (relay_listener, relay_address) = loopback_listener()?;
    let (control_listener, control_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let request = vec![0xa5; ENHANCED_REQUEST_BYTES];
    let response = vec![0x5a; ENHANCED_RESPONSE_BYTES];
    let payloads = OverlayPayloadArtifacts::create(case, &request, &response)?;
    let evidence = NetworkEvidence::default();
    let factory_evidence = evidence.clone();
    let relay_control = Arc::new(ParentRelayControl::default());
    let observation_stop = Arc::new(AtomicBool::new(false));
    let plan = parse_core_config_json(&server_json(case, listener_port, observation_address))
        .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let _cleanup = EnhancedWorkerCleanup {
            relay: Arc::clone(&relay_control),
            observation_stop: Arc::clone(&observation_stop),
        };

        let observation_worker_stop = Arc::clone(&observation_stop);
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result =
                run_observation_targets(&observation_listener, observation_worker_stop.as_ref());
            let _ = observation_sender.send(result);
        });

        let relay_worker_control = Arc::clone(&relay_control);
        let (relay_sender, relay_receiver) = mpsc::sync_channel(1);
        let relay_worker = scope.spawn(move || {
            let result = run_parent_relay(
                &relay_listener,
                SocketAddr::from(([127, 0, 0, 1], listener_port)),
                &relay_worker_control,
            );
            let _ = relay_sender.send(result);
        });

        let target_request = request.clone();
        let target_response = response.clone();
        let target_relay_control = Arc::clone(&relay_control);
        let (target_close_sender, target_close_receiver) = mpsc::sync_channel(1);
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_enhanced_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
                target_relay_control.as_ref(),
                &target_close_receiver,
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            move |_target: &RealityTargetPlan| {
                Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                    observation_address,
                    NoDnsResolver {
                        cancelled: Arc::clone(&factory_evidence.resolver_cancelled),
                    },
                    ExactTargetDialer {
                        expected: target_address,
                        calls: Arc::clone(&factory_evidence.dial_calls),
                        cancelled: Arc::clone(&factory_evidence.dialer_cancelled),
                    },
                    FirstAddress,
                ))
            },
            interop_policy(),
        )
        .map_err(display_error)?;

        let peer_log = overlay_peer_log(case);
        let mut peer_process = ManagedChild::spawn_overlay_peer(
            &binary,
            peer_log,
            OverlayPeerInput {
                case,
                endpoint: relay_address,
                target: target_address,
                control: control_address,
                public_key: runtime.public_key(),
                request: &request,
                response: &response,
                request_file: Some(&payloads.request),
                response_file: Some(&payloads.response),
                prefix_length: ENHANCED_PREFIX_BYTES,
                parent_loss: true,
            },
        )?;

        let mut peer_control = accept_peer_ready(&control_listener, &mut peer_process)?;
        set_socket_timeouts(&peer_control)?;
        let mut drop_request = [0_u8; 5];
        peer_control
            .read_exact(&mut drop_request)
            .map_err(display_error)?;
        if drop_request != *b"DROP\n" {
            return Err(format!(
                "overlay peer sent invalid parent-loss request {drop_request:?}"
            ));
        }
        if relay_control.drop_generation.fetch_add(1, Ordering::AcqRel) != 0 {
            return Err("parent relay received a duplicate drop request".to_owned());
        }
        wait_for_relay_drop(relay_control.as_ref())?;
        peer_control
            .write_all(b"DROPPED\n")
            .map_err(display_error)?;

        let mut delivered = [0_u8; 10];
        peer_control
            .read_exact(&mut delivered)
            .map_err(display_error)?;
        if delivered != *b"DELIVERED\n" {
            return Err(format!(
                "overlay peer sent invalid replay-delivery marker {delivered:?}"
            ));
        }
        let mut open = [0_u8; 5];
        peer_control.read_exact(&mut open).map_err(display_error)?;
        if open != *b"OPEN\n" {
            return Err(format!(
                "overlay peer sent invalid pre-EOF open marker {open:?}"
            ));
        }
        target_close_sender
            .send(())
            .map_err(|error| format!("release enhanced target EOF: {error}"))?;

        let mut ready = [0_u8; 6];
        peer_control.read_exact(&mut ready).map_err(display_error)?;
        if ready != *b"READY\n" {
            return Err(format!(
                "overlay peer sent invalid completion marker {ready:?}"
            ));
        }

        let target = receive_worker("enhanced application target", &target_receiver)?;
        join_signalled_worker("enhanced application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!("unexpected enhanced target evidence: {target:?}"));
        }

        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("runtime shutdown took {shutdown_elapsed:?}"));
        }
        relay_control.stop.store(true, Ordering::Release);
        observation_stop.store(true, Ordering::Release);

        let relay = receive_worker("physical parent relay", &relay_receiver)?;
        join_signalled_worker("physical parent relay", relay_worker)?;
        let observation_connections =
            receive_worker("Reality observation targets", &observation_receiver)?;
        join_signalled_worker("Reality observation targets", observation_worker)?;

        peer_control.write_all(b"X").map_err(display_error)?;
        peer_control
            .shutdown(Shutdown::Both)
            .map_err(display_error)?;
        let peer_status = peer_process
            .wait_for_exit(PEER_EXIT_TIMEOUT)
            .inspect_err(|_| {
                let _ = peer_process.terminate();
            })?;
        if !peer_status.success() {
            return Err(format!(
                "V9D overlay peer exited {peer_status}: {}",
                peer_process.log_tail()
            ));
        }

        assert_enhanced_report(&report, &relay)?;
        if observation_connections < 2 {
            return Err(format!(
                "Reality observation target accepted only {observation_connections} connection(s)"
            ));
        }
        if evidence.dial_calls.load(Ordering::Acquire) != 1 {
            return Err(format!(
                "enhanced target dial count was {}, expected 1",
                evidence.dial_calls.load(Ordering::Acquire)
            ));
        }
        if !evidence.resolver_cancelled.load(Ordering::Acquire)
            || !evidence.dialer_cancelled.load(Ordering::Acquire)
        {
            return Err("network dependencies were not cancelled during shutdown".to_owned());
        }
        eprintln!(
            "V9D_INTEROP|case={}|mode={}|flow=plain|pid={}|target_connections=1|request_bytes={}|response_bytes={}|parent_connections={}|parents_dropped={}|observation_connections={}|accepted_requests={}|handled_requests={}|applications_dispatched={}|parent_failures={}|shutdown_ms={}|status=pass",
            case.name,
            case.mode,
            peer_process.pid(),
            request.len(),
            response.len(),
            relay.accepted_parents,
            relay.dropped_parents,
            observation_connections,
            report.h2().accepted_requests(),
            report.h2().handled_requests(),
            report.h2().applications_dispatched(),
            report.h2().parents_failed(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end stock boundary interop test verifies process startup, traffic exchange, and teardown sequentially")] // Keep the end-to-end peer lifecycle linear and auditable.
fn run_stock_boundary_case(case: LegacyCase) -> Result<(), String> {
    let binary = v9d_binary()?;
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let request = format!("client-to-target|{}", case.name).into_bytes();
    let response = format!("target-to-client|{}", case.name).into_bytes();
    let evidence = NetworkEvidence::default();
    let factory_evidence = evidence.clone();
    let plan = parse_core_config_json(&server_json(case, listener_port, observation_address))
        .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            move |_target: &RealityTargetPlan| {
                Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                    observation_address,
                    NoDnsResolver {
                        cancelled: Arc::clone(&factory_evidence.resolver_cancelled),
                    },
                    ExactTargetDialer {
                        expected: target_address,
                        calls: Arc::clone(&factory_evidence.dial_calls),
                        cancelled: Arc::clone(&factory_evidence.dialer_cancelled),
                    },
                    FirstAddress,
                ))
            },
            interop_policy(),
        )
        .map_err(display_error)?;
        let artifacts = CaseArtifacts::create(case)?;
        fs::write(
            &artifacts.config,
            client_json(
                case,
                local_client_port,
                target_address,
                runtime.local_addr(),
                runtime.public_key(),
            ),
        )
        .map_err(display_error)?;

        let mut preflight = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.preflight_log.clone(),
            true,
        )?;
        let preflight_status =
            preflight
                .wait_for_exit(PROCESS_START_TIMEOUT)
                .inspect_err(|_| {
                    let _ = preflight.terminate();
                })?;
        if !preflight_status.success() {
            return Err(format!(
                "V9D config preflight exited {preflight_status}: {}",
                preflight.log_tail()
            ));
        }

        let mut client_process = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.process_log.clone(),
            false,
        )?;
        let mut client = connect_when_ready(
            SocketAddr::from(([127, 0, 0, 1], local_client_port)),
            &mut client_process,
        )?;
        set_socket_timeouts(&client)?;
        client.write_all(&request).map_err(display_error)?;
        client.flush().map_err(display_error)?;
        let response_prefix_length = response.len() / 2;
        let mut actual_response = vec![0_u8; response_prefix_length];
        client
            .read_exact(&mut actual_response)
            .map_err(display_error)?;
        if actual_response != response[..response_prefix_length] {
            return Err("downlink prefix mismatch before uplink half-close".to_owned());
        }
        client.shutdown(Shutdown::Write).map_err(display_error)?;
        let mut response_suffix = Vec::new();
        client
            .read_to_end(&mut response_suffix)
            .map_err(display_error)?;
        actual_response.extend_from_slice(&response_suffix);
        let target = receive_worker("application target", &target_receiver)?;
        join_signalled_worker("application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!("unexpected target evidence: {target:?}"));
        }
        let observation_connections =
            receive_worker("Reality observation target", &observation_receiver)?;
        join_signalled_worker("Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "Reality observation target accepted {observation_connections} connections"
            ));
        }
        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("runtime shutdown took {shutdown_elapsed:?}"));
        }
        let client_pid = client_process.pid();
        let _ = client_process.terminate()?;
        if actual_response != response {
            return Err(format!(
                "downlink mismatch after target observed the uplink EOF and wrote {} byte(s): got {} byte(s), expected {}; report={report:?}",
                target.response_bytes,
                actual_response.len(),
                response.len()
            ));
        }
        assert_clean_report(&report)?;
        if evidence.dial_calls.load(Ordering::Acquire) != 1 {
            return Err(format!(
                "target dial count was {}, expected 1",
                evidence.dial_calls.load(Ordering::Acquire)
            ));
        }
        if !evidence.resolver_cancelled.load(Ordering::Acquire)
            || !evidence.dialer_cancelled.load(Ordering::Acquire)
        {
            return Err("network dependencies were not cancelled during shutdown".to_owned());
        }
        eprintln!(
            "V9D_INTEROP|case={}|mode={}|flow={}|pid={}|target_connections=1|request_bytes={}|response_bytes={}|accepted_requests={}|legacy_requests={}|shutdown_ms={}|status=pass",
            case.name,
            case.mode,
            if case.flow.is_empty() {
                "plain"
            } else {
                "vision"
            },
            client_pid,
            request.len(),
            response.len(),
            report.h2().accepted_requests(),
            report.h2().legacy_requests(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end final-v27 packet-up interop test drives client process, server verification, and cleanup sequentially")] // Keep the cross-process lifecycle linear and auditable.
fn run_final_v27_client_packet_up_case(
    case: LegacyCase,
    encrypted_mldsa65: bool,
) -> Result<(), String> {
    run_final_v27_client_packet_up_case_scoped(case, encrypted_mldsa65, false)
}

struct FinalV27CaseContext<'a> {
    case: LegacyCase,
    encrypted_mldsa65: bool,
    retaining_control: bool,
    binary: &'a Path,
    artifacts: &'a CaseArtifacts,
    identity_records: Option<&'a Path>,
    hold: Option<&'a RetainingDialHold>,
    request: &'a Vec<u8>,
    response: &'a Vec<u8>,
    evidence: &'a NetworkEvidence,
    server_config_redacted_sha256: &'a str,
    observation_address: SocketAddr,
    target_address: SocketAddr,
    local_client_port: u16,
}

fn run_final_v27_client_packet_up_case_scoped(
    case: LegacyCase,
    encrypted_mldsa65: bool,
    retaining_control: bool,
) -> Result<(), String> {
    let binary = final_v27_binary()?;
    let artifacts = CaseArtifacts::create_final_v27(case)?;
    let identity_records = if retaining_control {
        Some(retaining_identity69::create_records(&artifacts, case)?)
    } else {
        None
    };
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    // 64 KiB + original VLESS prefix fits the original 20-request Go budget.
    let request = vec![
        0xa5;
        if retaining_control {
            64 * 1024
        } else {
            ENHANCED_REQUEST_BYTES
        }
    ];
    let hold = retaining_control.then(|| Arc::new(RetainingDialHold::default()));
    let _hold_release_on_error = RetainingDialRelease(hold.clone());
    let factory_hold = hold.clone();
    let response = vec![0x5a; ENHANCED_RESPONSE_BYTES];
    let evidence = NetworkEvidence::default();
    let factory_evidence = evidence.clone();
    let server_config = if encrypted_mldsa65 {
        encrypted_mldsa65_server_json(case, listener_port, observation_address)
    } else {
        server_json(case, listener_port, observation_address)
    };
    let server_config_redacted_sha256 = redacted_config_sha256(&server_config);
    let plan = parse_core_config_json(&server_config).map_err(display_error)?;

    let context = FinalV27CaseContext {
        case,
        encrypted_mldsa65,
        retaining_control,
        binary: &binary,
        artifacts: &artifacts,
        identity_records: identity_records.as_deref(),
        hold: hold.as_deref(),
        request: &request,
        response: &response,
        evidence: &evidence,
        server_config_redacted_sha256: &server_config_redacted_sha256,
        observation_address,
        target_address,
        local_client_port,
    };
    thread::scope(|scope| {
        run_final_v27_scope(
            scope,
            &context,
            plan,
            observation_listener,
            target_listener,
            factory_evidence,
            factory_hold,
        )
    })
}

fn run_final_v27_scope<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    context: &FinalV27CaseContext<'_>,
    plan: weneed_config_adapter::CoreConfigPlan,
    observation_listener: TcpListener,
    target_listener: TcpListener,
    factory_evidence: NetworkEvidence,
    factory_hold: Option<Arc<RetainingDialHold>>,
) -> Result<(), String> {
    let encrypted_mldsa65 = context.encrypted_mldsa65;
    let request = context.request;
    let response = context.response;
    let artifacts = context.artifacts;
    let local_client_port = context.local_client_port;
    let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
    let observation_worker = scope.spawn(move || {
        let result = if encrypted_mldsa65 {
            run_mldsa65_observation_target(&observation_listener)
        } else {
            run_observation_target(&observation_listener)
        };
        let _ = observation_sender.send(result);
    });
    let target_request = Vec::clone(request);
    let target_response = Vec::clone(response);
    let (target_sender, target_receiver) = mpsc::sync_channel(1);
    let target_worker = scope.spawn(move || {
        let result = run_immediate_application_target(
            &target_listener,
            target_request.as_slice(),
            target_response.as_slice(),
        );
        let _ = target_sender.send(result);
    });

    let runtime = spawn_final_v27_runtime(plan, context, factory_evidence, factory_hold)?;
    let runtime_address = runtime.local_addr();
    let client_config = final_v27_client_config(context, &runtime, runtime_address)?;
    let client_config_redacted_sha256 = redacted_config_sha256(&client_config);
    fs::write(&artifacts.config, client_config).map_err(display_error)?;

    let mut preflight = spawn_final_v27_preflight(context)?;
    check_final_v27_preflight(&mut preflight)?;

    let mut client_process = spawn_final_v27_client(context)?;
    let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
    let mut client = connect_when_ready(client_address, &mut client_process)?;
    write_final_v27_request(&mut client, context, &runtime)?;
    let mut actual_response = vec![0_u8; response.len()];
    read_final_v27_response(&mut client, &mut actual_response, response)?;
    client.shutdown(Shutdown::Both).map_err(display_error)?;
    drop(client);

    let target = receive_worker("Final-v27 application target", &target_receiver)?;
    join_signalled_worker("Final-v27 application target", target_worker)?;
    check_final_v27_target(&target, request, response)?;
    let observation_connections = receive_worker(
        "Final-v27 Reality observation target",
        &observation_receiver,
    )?;
    join_signalled_worker("Final-v27 Reality observation target", observation_worker)?;
    if observation_connections != 1 {
        return Err(format!(
            "Final-v27 Reality observation target accepted {observation_connections} connections"
        ));
    }

    let shutdown_started = Instant::now();
    let report = runtime.shutdown().map_err(display_error)?;
    let shutdown_elapsed = shutdown_started.elapsed();
    if shutdown_elapsed > Duration::from_secs(10) {
        return Err(format!("runtime shutdown took {shutdown_elapsed:?}"));
    }
    let (client_pid, client_status) = reap_final_v27_client(&mut client_process)?;

    check_final_v27_completion(context, &report, client_address, runtime_address)?;

    let result = FinalV27ResultEvidence {
        report: &report,
        client_pid,
        client_status,
        client_config_redacted_sha256: &client_config_redacted_sha256,
        shutdown_elapsed,
    };
    write_final_v27_evidence(context, &result)?;
    emit_final_v27_result(context, &result);
    Ok(())
}

fn spawn_final_v27_runtime(
    plan: weneed_config_adapter::CoreConfigPlan,
    context: &FinalV27CaseContext<'_>,
    factory_evidence: NetworkEvidence,
    factory_hold: Option<Arc<RetainingDialHold>>,
) -> Result<ConfigDrivenRealityH2Runtime, String> {
    let observation_address = context.observation_address;
    let target_address = context.target_address;
    ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                observation_address,
                NoDnsResolver {
                    cancelled: Arc::clone(&factory_evidence.resolver_cancelled),
                },
                RetainingExactTargetDialer {
                    inner: ExactTargetDialer {
                        expected: target_address,
                        calls: Arc::clone(&factory_evidence.dial_calls),
                        cancelled: Arc::clone(&factory_evidence.dialer_cancelled),
                    },
                    hold: factory_hold.clone(),
                },
                FirstAddress,
            ))
        },
        interop_policy(),
    )
    .map_err(display_error)
}

fn final_v27_client_config(
    context: &FinalV27CaseContext<'_>,
    runtime: &ConfigDrivenRealityH2Runtime,
    runtime_address: SocketAddr,
) -> Result<String, String> {
    let case = context.case;
    let local_client_port = context.local_client_port;
    let target_address = context.target_address;
    let encrypted_mldsa65 = context.encrypted_mldsa65;
    let client_config = if encrypted_mldsa65 {
        encrypted_mldsa65_client_json(
            case,
            local_client_port,
            target_address,
            runtime_address,
            runtime.public_key(),
            runtime.mldsa65_verify_key().ok_or_else(|| {
                "Rust server did not expose its ML-DSA-65 verifying key".to_owned()
            })?,
        )
    } else {
        client_json(
            case,
            local_client_port,
            target_address,
            runtime_address,
            runtime.public_key(),
        )
    };
    Ok(client_config)
}

fn spawn_final_v27_preflight(
    context: &FinalV27CaseContext<'_>,
) -> Result<retaining_identity69::CaseProcess, String> {
    retaining_identity69::CaseProcess::spawn(
        context.binary,
        &context.artifacts.config,
        context.artifacts.preflight_log.clone(),
        true,
        context
            .identity_records
            .map(|dir| dir.join("preflight-process.txt")),
    )
}

fn spawn_final_v27_client(
    context: &FinalV27CaseContext<'_>,
) -> Result<retaining_identity69::CaseProcess, String> {
    retaining_identity69::CaseProcess::spawn(
        context.binary,
        &context.artifacts.config,
        context.artifacts.process_log.clone(),
        false,
        context
            .identity_records
            .map(|dir| dir.join("client-process.txt")),
    )
}

fn check_final_v27_preflight(
    preflight: &mut retaining_identity69::CaseProcess,
) -> Result<(), String> {
    let preflight_status = preflight
        .wait_for_exit(PROCESS_START_TIMEOUT)
        .inspect_err(|_| {
            let _ = preflight.terminate();
        })?;
    if !preflight_status.success() || !preflight.reaped {
        return Err(format!(
            "Final-v27 config preflight exited {preflight_status}: {}",
            preflight.log_tail()
        ));
    }

    Ok(())
}

fn write_final_v27_request(
    client: &mut TcpStream,
    context: &FinalV27CaseContext<'_>,
    runtime: &ConfigDrivenRealityH2Runtime,
) -> Result<(), String> {
    let request = context.request;
    set_socket_timeouts(client)?;
    client.write_all(request).map_err(display_error)?;
    client.flush().map_err(display_error)?;
    if let Some(hold) = context.hold {
        let watchdog = Instant::now() + SOCKET_TIMEOUT;
        loop {
            let snapshot = runtime
                .h2_packet_backpressure_snapshot()
                .ok_or_else(|| "missing actual H2 packet observer".to_owned())?;
            if hold.entered.load(Ordering::Acquire) && snapshot.waiting.live_waiters > 0 {
                if snapshot.packet_budget_rejections == 0
                    || snapshot.waiting.live_payload_bytes == 0
                {
                    return Err(format!(
                        "wait lacked original typed capacity/payload fact: {snapshot:?}"
                    ));
                }
                eprintln!(
                    "C55_FIXED_GO_H2_CAPACITY_PENDING|actual={snapshot:?}|original_dial_held=true|hmax=20|max_connections=1"
                );
                hold.released.store(true, Ordering::Release);
                break;
            }
            if Instant::now() >= watchdog {
                return Err(format!(
                    "fixture did not observe original full inbox while target dial held: {snapshot:?}"
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

fn read_final_v27_response(
    client: &mut TcpStream,
    actual_response: &mut [u8],
    response: &[u8],
) -> Result<(), String> {
    client.read_exact(actual_response).map_err(display_error)?;
    if actual_response != response {
        return Err(format!(
            "Final-v27 packet-up downlink mismatch: got {} byte(s), expected {}",
            actual_response.len(),
            response.len()
        ));
    }
    Ok(())
}

fn check_final_v27_target(
    target: &TargetEvidence,
    request: &[u8],
    response: &[u8],
) -> Result<(), String> {
    if target.accepted_connections != 1
        || target.request_bytes != request.len()
        || target.response_bytes != response.len()
    {
        return Err(format!("unexpected Final-v27 target evidence: {target:?}"));
    }
    Ok(())
}

fn reap_final_v27_client(
    client_process: &mut retaining_identity69::CaseProcess,
) -> Result<(u32, ExitStatus), String> {
    let client_pid = client_process.pid();
    if let Some(status) = client_process.try_status()? {
        return Err(format!(
            "Final-v27 client process {client_pid} exited {status} before controlled cleanup: {}",
            client_process.log_tail()
        ));
    }
    let client_status = client_process.terminate()?;
    if !client_process.reaped {
        return Err(format!(
            "Final-v27 client process {client_pid} was not reaped after {client_status}"
        ));
    }

    Ok((client_pid, client_status))
}

fn check_final_v27_completion(
    context: &FinalV27CaseContext<'_>,
    report: &ConfigDrivenRealityH2RunReport,
    client_address: SocketAddr,
    runtime_address: SocketAddr,
) -> Result<(), String> {
    let retaining_control = context.retaining_control;
    let response = context.response;
    let evidence = context.evidence;
    let target_address = context.target_address;
    let observation_address = context.observation_address;
    assert_final_v27_packet_report(report)?;
    if retaining_control {
        let snapshot = report
            .endpoint()
            .and_then(weneed_runtime::RealityXhttpH2EndpointReport::h2_packet_backpressure)
            .ok_or_else(|| "missing final H2 packet backpressure report".to_owned())?;
        if !snapshot.is_drained()
            || snapshot.waiting.waits_started == 0
            || snapshot.waiting.waits_admitted != snapshot.waiting.waits_started
            || snapshot.waiting.waits_failed_or_dropped != 0
            || snapshot.packet_budget_rejections == 0
            || report.h2().packet_admission_rejections() != 0
        {
            return Err(format!(
                "fixed Go full-inbox recovery failed: {snapshot:?}; H2={:?}",
                report.h2()
            ));
        }
        eprintln!(
            "C55_FIXED_GO_H2_CAPACITY_RECOVERED|actual={snapshot:?}|up=65536|down={}|all_original_reports_pass=true",
            response.len()
        );
    }
    if evidence.dial_calls.load(Ordering::Acquire) != 1 {
        return Err(format!(
            "Final-v27 target dial count was {}, expected 1",
            evidence.dial_calls.load(Ordering::Acquire)
        ));
    }
    if !evidence.resolver_cancelled.load(Ordering::Acquire)
        || !evidence.dialer_cancelled.load(Ordering::Acquire)
    {
        return Err("Final-v27 network dependencies were not cancelled".to_owned());
    }
    assert_tcp_listener_released(client_address, "Final-v27 client inbound")?;
    assert_tcp_listener_released(runtime_address, "Rust Reality listener")?;
    assert_tcp_listener_released(target_address, "application target")?;
    assert_tcp_listener_released(observation_address, "Reality observation target")?;

    Ok(())
}

struct FinalV27ResultEvidence<'a> {
    report: &'a ConfigDrivenRealityH2RunReport,
    client_pid: u32,
    client_status: ExitStatus,
    client_config_redacted_sha256: &'a str,
    shutdown_elapsed: Duration,
}

fn write_final_v27_evidence(
    context: &FinalV27CaseContext<'_>,
    result: &FinalV27ResultEvidence<'_>,
) -> Result<(), String> {
    let case = context.case;
    let encrypted_mldsa65 = context.encrypted_mldsa65;
    let retaining_control = context.retaining_control;
    let artifacts = context.artifacts;
    let request = context.request;
    let response = context.response;
    let server_config_redacted_sha256 = context.server_config_redacted_sha256;
    let FinalV27ResultEvidence {
        report,
        client_pid,
        client_status,
        client_config_redacted_sha256,
        shutdown_elapsed,
    } = *result;
    let evidence_directory = artifacts.evidence_root.join("evidence");
    fs::create_dir_all(&evidence_directory).map_err(display_error)?;
    let process_evidence = format!(
        concat!(
            "test={}\n",
            "direction=final-v27-client-to-rust-server\n",
            "peer=final-v27-client\n",
            "peer_binary_sha256={}\n",
            "pid={}\n",
            "client_exit={:?}\n",
            "client_config_redacted_sha256={}\n",
            "server_config_redacted_sha256={}\n",
            "vless_encryption={}\n",
            "reality_mldsa65={}\n",
            "transport=H2 packet-up\n",
            "xmux_max_connections=1\n",
            "h_max_request_times=20\n",
            "uplink_bytes={}\n",
            "downlink_bytes={}\n",
            "bidirectional=true\n",
            "target_connections=1\n",
            "parent_connections=1\n",
            "ack_capability=supported\n",
            "retries={}\n",
            "accepted_requests={}\n",
            "handled_requests={}\n",
            "legacy_requests={}\n",
            "applications_dispatched={}\n",
            "shutdown_ms={}\n",
            "cleanup=rebind-pass\n",
            "result=pass\n"
        ),
        case.name,
        FINAL_V27_SHA256,
        client_pid,
        client_status.code(),
        client_config_redacted_sha256,
        server_config_redacted_sha256,
        if encrypted_mldsa65 { "on" } else { "none" },
        if encrypted_mldsa65 {
            "seed/verify"
        } else {
            "off"
        },
        request.len(),
        response.len(),
        if retaining_control {
            "not-instrumented-original-policy"
        } else {
            "0"
        },
        report.h2().accepted_requests(),
        report.h2().handled_requests(),
        report.h2().legacy_requests(),
        report.h2().applications_dispatched(),
        shutdown_elapsed.as_millis(),
    );
    fs::write(
        evidence_directory.join(format!("{}.txt", case.name)),
        process_evidence,
    )
    .map_err(display_error)?;

    Ok(())
}

fn emit_final_v27_result(context: &FinalV27CaseContext<'_>, result: &FinalV27ResultEvidence<'_>) {
    let case = context.case;
    let encrypted_mldsa65 = context.encrypted_mldsa65;
    let request = context.request;
    let response = context.response;
    let server_config_redacted_sha256 = context.server_config_redacted_sha256;
    let FinalV27ResultEvidence {
        report,
        client_pid,
        client_status,
        client_config_redacted_sha256,
        shutdown_elapsed,
    } = *result;
    eprintln!(
        "FINAL_V27_CLIENT_INTEROP|case={}|mode=packet-up|encryption={}|mldsa65={}|pid={}|client_exit={:?}|client_config_redacted_sha256={}|server_config_redacted_sha256={}|uplink_bytes={}|downlink_bytes={}|target_connections=1|parent_connections=1|accepted_requests={}|handled_requests={}|legacy_requests={}|applications_dispatched={}|shutdown_ms={}|status=pass",
        case.name,
        if encrypted_mldsa65 { "on" } else { "none" },
        if encrypted_mldsa65 {
            "seed/verify"
        } else {
            "off"
        },
        client_pid,
        client_status.code(),
        client_config_redacted_sha256,
        server_config_redacted_sha256,
        request.len(),
        response.len(),
        report.h2().accepted_requests(),
        report.h2().handled_requests(),
        report.h2().legacy_requests(),
        report.h2().applications_dispatched(),
        shutdown_elapsed.as_millis(),
    );
}

#[allow(clippy::too_many_lines, reason = "end-to-end Rust-to-Rust ML-DSA-65 encrypted process interop test executes full lifecycle and assertions sequentially")] // Keep the cross-process lifecycle linear and auditable.
fn run_rust_rust_encrypted_mldsa65_process_case() -> Result<(), String> {
    let case = RUST_RUST_ENCRYPTED_MLDSA65_PROCESS_CASE;
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let request = vec![0x3c; ENHANCED_REQUEST_BYTES];
    let response = vec![0xc3; ENHANCED_RESPONSE_BYTES];
    let evidence = NetworkEvidence::default();
    let factory_evidence = evidence.clone();
    let server_config = encrypted_mldsa65_server_json(case, listener_port, observation_address);
    let server_config_redacted_sha256 = redacted_config_sha256(&server_config);
    let plan = parse_core_config_json(&server_config).map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_mldsa65_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_immediate_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            move |_target: &RealityTargetPlan| {
                Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                    observation_address,
                    NoDnsResolver {
                        cancelled: Arc::clone(&factory_evidence.resolver_cancelled),
                    },
                    ExactTargetDialer {
                        expected: target_address,
                        calls: Arc::clone(&factory_evidence.dial_calls),
                        cancelled: Arc::clone(&factory_evidence.dialer_cancelled),
                    },
                    FirstAddress,
                ))
            },
            interop_policy(),
        )
        .map_err(display_error)?;
        let runtime_address = runtime.local_addr();
        let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
        let artifacts = CaseArtifacts::create(case)?;
        let client_config = rust_core_encrypted_mldsa65_client_json(
            case,
            client_address,
            runtime_address,
            runtime.public_key(),
            runtime
                .mldsa65_verify_key()
                .ok_or_else(|| "Rust server omitted its ML-DSA-65 verifying key".to_owned())?,
        );
        let client_config_redacted_sha256 = redacted_config_sha256(&client_config);
        fs::write(&artifacts.config, client_config).map_err(display_error)?;
        let client_report_path = artifacts.directory.join("rust-client-report.txt");
        let (mut client_process, client_binary_sha256) =
            ManagedChild::spawn_rust_core_client_helper(
                &artifacts.config,
                client_address,
                target_address,
                &client_report_path,
                artifacts.process_log.clone(),
            )?;
        let client_pid = client_process.pid();
        if client_pid == std::process::id() {
            return Err("Rust client helper did not cross a process boundary".to_owned());
        }
        let client_status = client_process
            .wait_for_exit(Duration::from_secs(30))
            .inspect_err(|_| {
                let _ = client_process.terminate();
            })?;
        if !client_status.success() || !client_process.reaped {
            return Err(format!(
                "Rust Core client process {client_pid} exited {client_status}: {}",
                client_process.log_tail()
            ));
        }
        let client_report = fs::read_to_string(&client_report_path).map_err(display_error)?;
        if !client_report.lines().any(|line| line == "result=pass") {
            return Err(format!(
                "Rust Core client process omitted its pass report: {client_report:?}"
            ));
        }

        let target = receive_worker("Rust/Rust application target", &target_receiver)?;
        join_signalled_worker("Rust/Rust application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!("unexpected Rust/Rust target evidence: {target:?}"));
        }
        let observation_connections = receive_worker(
            "Rust/Rust Reality observation target",
            &observation_receiver,
        )?;
        join_signalled_worker("Rust/Rust Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "Rust/Rust Reality observation target accepted {observation_connections} connections"
            ));
        }

        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!(
                "Rust server runtime shutdown took {shutdown_elapsed:?}"
            ));
        }
        assert_final_v27_packet_report(&report)?;
        if evidence.dial_calls.load(Ordering::Acquire) != 1 {
            return Err(format!(
                "Rust/Rust target dial count was {}, expected 1",
                evidence.dial_calls.load(Ordering::Acquire)
            ));
        }
        if !evidence.resolver_cancelled.load(Ordering::Acquire)
            || !evidence.dialer_cancelled.load(Ordering::Acquire)
        {
            return Err("Rust/Rust network dependencies were not cancelled".to_owned());
        }
        assert_tcp_listener_released(client_address, "Rust Core client inbound")?;
        assert_tcp_listener_released(runtime_address, "Rust Reality listener")?;
        assert_tcp_listener_released(target_address, "Rust/Rust application target")?;
        assert_tcp_listener_released(observation_address, "Rust/Rust Reality observation target")?;

        let evidence_directory = audit_root().join("evidence");
        fs::create_dir_all(&evidence_directory).map_err(display_error)?;
        let process_evidence = format!(
            concat!(
                "test={}\n",
                "direction=rust-client-process-to-rust-server-process\n",
                "peer=rust-client-process/rust-server-process\n",
                "client_binary_sha256={}\n",
                "client_pid={}\n",
                "server_pid={}\n",
                "client_exit={:?}\n",
                "client_config_redacted_sha256={}\n",
                "server_config_redacted_sha256={}\n",
                "vless_encryption=mlkem768x25519plus.random.0rtt\n",
                "reality_mldsa65=rust-seed/rust-verify\n",
                "transport=H2 packet-up\n",
                "xmux_max_connections=1\n",
                "h_max_request_times=20\n",
                "uplink_bytes={}\n",
                "downlink_bytes={}\n",
                "bidirectional=true\n",
                "target_connections=1\n",
                "parent_connections=1\n",
                "ack_capability=supported\n",
                "retries=0\n",
                "accepted_requests={}\n",
                "handled_requests={}\n",
                "legacy_requests={}\n",
                "applications_dispatched={}\n",
                "shutdown_ms={}\n",
                "cleanup=child-reaped/rebind-pass\n",
                "result=pass\n"
            ),
            case.name,
            client_binary_sha256,
            client_pid,
            std::process::id(),
            client_status.code(),
            client_config_redacted_sha256,
            server_config_redacted_sha256,
            request.len(),
            response.len(),
            report.h2().accepted_requests(),
            report.h2().handled_requests(),
            report.h2().legacy_requests(),
            report.h2().applications_dispatched(),
            shutdown_elapsed.as_millis(),
        );
        fs::write(
            evidence_directory.join(format!("{}.txt", case.name)),
            process_evidence,
        )
        .map_err(display_error)?;

        eprintln!(
            "RUST_RUST_PROCESS_INTEROP|case={}|client_sha256={}|client_pid={}|server_pid={}|client_exit={:?}|client_config_redacted_sha256={}|server_config_redacted_sha256={}|uplink_bytes={}|downlink_bytes={}|target_connections=1|parent_connections=1|ack=supported|retries=0|accepted_requests={}|handled_requests={}|legacy_requests={}|applications_dispatched={}|shutdown_ms={}|status=pass",
            case.name,
            client_binary_sha256,
            client_pid,
            std::process::id(),
            client_status.code(),
            client_config_redacted_sha256,
            server_config_redacted_sha256,
            request.len(),
            response.len(),
            report.h2().accepted_requests(),
            report.h2().handled_requests(),
            report.h2().legacy_requests(),
            report.h2().applications_dispatched(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

fn run_rust_core_client_process_helper() -> Result<(), String> {
    if std::env::var(RUST_CORE_CLIENT_HELPER_ENV).as_deref() != Ok("1") {
        return Err("Rust Core client helper lacks its parent-process marker".to_owned());
    }
    let config_path = required_env_path(RUST_CORE_CLIENT_CONFIG_ENV)?;
    let report_path = required_env_path(RUST_CORE_CLIENT_REPORT_ENV)?;
    let client_address = required_env_socket_addr(RUST_CORE_CLIENT_LISTENER_ENV)?;
    let target = required_env_socket_addr(RUST_CORE_CLIENT_TARGET_ENV)?;
    let config = fs::read_to_string(&config_path).map_err(display_error)?;
    let plan = parse_core_config_json(&config).map_err(display_error)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let core = CoreInstanceBuilder::new(
        plan,
        NoDnsResolver {
            cancelled: Arc::new(AtomicBool::new(false)),
        },
        FirstAddress,
        platform,
        rust_core_process_policy(),
    )
    .with_vless_client(rust_core_client_security())
    .prepare()
    .map_err(display_error)?
    .start()
    .map_err(display_error)?;
    rust_core_packet_exchange(client_address, target)?;
    let report = core.shutdown().map_err(display_error)?;
    validate_rust_core_process_report(&report)?;
    fs::write(
        report_path,
        format!(
            concat!(
                "result=pass\n",
                "client_pid={}\n",
                "uplink_bytes={}\n",
                "downlink_bytes={}\n",
                "platform_connects=1\n",
                "parent_workers_remaining=0\n",
                "ack_capability=supported\n"
            ),
            std::process::id(),
            ENHANCED_REQUEST_BYTES,
            ENHANCED_RESPONSE_BYTES,
        ),
    )
    .map_err(display_error)
}

#[allow(clippy::too_many_lines, reason = "end-to-end configured DNS peer interop test executes mock DNS, peer launch, traffic, and teardown sequentially")] // Keep the end-to-end peer lifecycle linear and auditable.
fn run_configured_dns_peer_case() -> Result<(), String> {
    let binary = v9d_binary()?;
    let dns_fixture = DeterministicUdpDnsFixture::spawn(R7M_TARGET_DOMAIN, [127, 0, 0, 1])?;
    let dns_address = dns_fixture.address();
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let request = format!("client-to-target|{}", R7M_DNS_CASE.name).into_bytes();
    let response = format!("target-to-client|{}", R7M_DNS_CASE.name).into_bytes();
    let plan = parse_core_config_json(&configured_dns_server_json(
        R7M_DNS_CASE,
        listener_port,
        observation_address,
        dns_address,
    ))
    .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_immediate_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            ConfigDrivenDnsNetworkFactory,
            interop_policy(),
        )
        .map_err(display_error)?;
        let runtime_address = runtime.local_addr();
        let artifacts = R7mDnsArtifacts::create()?;
        fs::write(
            &artifacts.config,
            configured_dns_client_json(
                R7M_DNS_CASE,
                local_client_port,
                R7M_TARGET_DOMAIN,
                target_address.port(),
                runtime_address,
                runtime.public_key(),
            ),
        )
        .map_err(display_error)?;

        let mut preflight = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.preflight_log.clone(),
            true,
        )?;
        let preflight_status =
            preflight
                .wait_for_exit(PROCESS_START_TIMEOUT)
                .inspect_err(|_| {
                    let _ = preflight.terminate();
                })?;
        if !preflight_status.success() || !preflight.reaped {
            return Err(format!(
                "V9D DNS config preflight exited {preflight_status}: {}",
                preflight.log_tail()
            ));
        }

        let mut client_process = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.process_log.clone(),
            false,
        )?;
        let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
        let mut client = connect_when_ready(client_address, &mut client_process)?;
        set_socket_timeouts(&client)?;
        client.write_all(&request).map_err(display_error)?;
        client.flush().map_err(display_error)?;
        let mut actual_response = vec![0_u8; response.len()];
        client
            .read_exact(&mut actual_response)
            .map_err(display_error)?;
        if actual_response != response {
            return Err(format!(
                "configured DNS downlink mismatch: got {} byte(s), expected {}",
                actual_response.len(),
                response.len()
            ));
        }
        client.shutdown(Shutdown::Both).map_err(display_error)?;
        drop(client);

        let target = receive_worker("configured DNS application target", &target_receiver)?;
        join_signalled_worker("configured DNS application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!(
                "unexpected configured DNS target evidence: {target:?}"
            ));
        }
        let observation_connections =
            receive_worker("Reality observation target", &observation_receiver)?;
        join_signalled_worker("Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "Reality observation target accepted {observation_connections} connections"
            ));
        }
        if dns_fixture.requests() != 1 {
            return Err(format!(
                "configured DNS fixture observed {} queries before shutdown, expected 1",
                dns_fixture.requests()
            ));
        }

        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("runtime shutdown took {shutdown_elapsed:?}"));
        }
        let client_pid = client_process.pid();
        if let Some(status) = client_process.try_status()? {
            return Err(format!(
                "V9D DNS client process {client_pid} exited {status} before controlled cleanup: {}",
                client_process.log_tail()
            ));
        }
        let client_status = client_process.terminate()?;
        if !client_process.reaped {
            return Err(format!(
                "V9D DNS client process {client_pid} was not reaped after {client_status}"
            ));
        }

        assert_clean_report(&report)?;
        assert_configured_dns_network_report(&report)?;
        let dns_requests = dns_fixture.finish()?;
        if dns_requests != 1 {
            return Err(format!(
                "configured DNS fixture joined with {dns_requests} queries, expected 1"
            ));
        }
        assert_tcp_listener_released(client_address, "V9D DNS client inbound")?;
        assert_tcp_listener_released(runtime_address, "Rust Reality listener")?;
        assert_tcp_listener_released(target_address, "application target")?;
        assert_tcp_listener_released(observation_address, "Reality observation target")?;

        let network = report
            .configured_network()
            .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
        eprintln!(
            "R7M_DNS_INTEROP|case={}|mode={}|pid={}|target_domain={}|dns_queries={}|target_connections=1|observation_connections=1|request_bytes={}|response_bytes={}|commands={}|lookups={}|dials={}|cache_inserts={}|cache_hits={}|udp_queries={}|shutdown_ms={}|status=pass",
            R7M_DNS_CASE.name,
            R7M_DNS_CASE.mode,
            client_pid,
            R7M_TARGET_DOMAIN,
            dns_requests,
            request.len(),
            response.len(),
            network.commands_admitted(),
            network.lookups_succeeded(),
            network.dials_succeeded(),
            network.cache_inserts(),
            network.cache_hits(),
            network.udp_queries(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end r7o DNS bootstrap interop test verifies bootstrap resolution, peer traffic, and cleanup sequentially")] // Keep the real peer and two-stage DNS lifecycle auditable.
fn run_r7o_dns_bootstrap_peer_case() -> Result<(), String> {
    let absolute_deadline = Instant::now() + DNS_PEER_CASE_TIMEOUT;
    let binary = v9d_binary()?;
    let bootstrap_fixture =
        DeterministicUdpDnsFixture::spawn(R7O_NAMESERVER_DOMAIN, [127, 0, 0, 1])?;
    let domain_nameserver_fixture =
        DeterministicUdpDnsFixture::spawn(R7O_TARGET_DOMAIN, [127, 0, 0, 1])?;
    let bootstrap_address = bootstrap_fixture.address();
    let domain_nameserver_address = domain_nameserver_fixture.address();
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let request = format!("client-to-target|{}", R7O_DNS_CASE.name).into_bytes();
    let response = format!("target-to-client|{}", R7O_DNS_CASE.name).into_bytes();
    let plan = parse_core_config_json(&r7o_dns_bootstrap_server_json(
        R7O_DNS_CASE,
        listener_port,
        observation_address,
        bootstrap_address,
        domain_nameserver_address,
    ))
    .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_immediate_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        dns_peer_remaining(absolute_deadline, "Rust runtime startup")?;
        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            ConfigDrivenDnsNetworkFactory,
            interop_policy(),
        )
        .map_err(display_error)?;
        let runtime_address = runtime.local_addr();
        let artifacts = R7oDnsArtifacts::create()?;
        fs::write(
            &artifacts.config,
            configured_dns_client_json(
                R7O_DNS_CASE,
                local_client_port,
                R7O_TARGET_DOMAIN,
                target_address.port(),
                runtime_address,
                runtime.public_key(),
            ),
        )
        .map_err(display_error)?;

        let mut preflight = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.preflight_log.clone(),
            true,
        )?;
        let preflight_status = preflight
            .wait_for_exit(
                dns_peer_remaining(absolute_deadline, "V9D config preflight")?
                    .min(PROCESS_START_TIMEOUT),
            )
            .inspect_err(|_| {
                let _ = preflight.terminate();
            })?;
        if !preflight_status.success() || !preflight.reaped {
            return Err(format!(
                "V9D R7O DNS config preflight exited {preflight_status}: {}",
                preflight.log_tail()
            ));
        }

        let mut client_process = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.process_log.clone(),
            false,
        )?;
        let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
        let mut client =
            connect_when_ready_until(client_address, &mut client_process, absolute_deadline)?;
        set_socket_deadline(&client, absolute_deadline, "stock V9D client socket")?;
        client.write_all(&request).map_err(display_error)?;
        client.flush().map_err(display_error)?;
        let mut actual_response = vec![0_u8; response.len()];
        client
            .read_exact(&mut actual_response)
            .map_err(display_error)?;
        if actual_response != response {
            return Err(format!(
                "R7O DNS bootstrap downlink mismatch: got {} byte(s), expected {}",
                actual_response.len(),
                response.len()
            ));
        }
        client.shutdown(Shutdown::Both).map_err(display_error)?;
        drop(client);

        let target = receive_worker_until(
            "R7O DNS bootstrap application target",
            &target_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7O DNS bootstrap application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!(
                "unexpected R7O DNS bootstrap target evidence: {target:?}"
            ));
        }
        let observation_connections = receive_worker_until(
            "R7O Reality observation target",
            &observation_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7O Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "R7O Reality observation target accepted {observation_connections} connections"
            ));
        }
        if bootstrap_fixture.requests() != 1 || domain_nameserver_fixture.requests() != 1 {
            return Err(format!(
                "R7O DNS fixtures observed bootstrap={} and nameserver={} queries before shutdown, expected 1 each",
                bootstrap_fixture.requests(),
                domain_nameserver_fixture.requests()
            ));
        }

        dns_peer_remaining(absolute_deadline, "Rust runtime shutdown")?;
        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("R7O runtime shutdown took {shutdown_elapsed:?}"));
        }
        let client_pid = client_process.pid();
        if let Some(status) = client_process.try_status()? {
            return Err(format!(
                "V9D R7O DNS client process {client_pid} exited {status} before controlled cleanup: {}",
                client_process.log_tail()
            ));
        }
        dns_peer_remaining(absolute_deadline, "stock V9D process termination")?;
        let client_status = client_process.terminate()?;
        if !client_process.reaped {
            return Err(format!(
                "V9D R7O DNS client process {client_pid} was not reaped after {client_status}"
            ));
        }

        let bootstrap_finish = bootstrap_fixture.finish();
        let nameserver_finish = domain_nameserver_fixture.finish();
        let bootstrap_requests = bootstrap_finish?;
        let nameserver_requests = nameserver_finish?;
        if bootstrap_requests != 1 || nameserver_requests != 1 {
            return Err(format!(
                "R7O DNS fixtures joined with bootstrap={bootstrap_requests} and nameserver={nameserver_requests} queries, expected 1 each"
            ));
        }
        assert_clean_report(&report)?;
        assert_r7o_dns_bootstrap_network_report(&report)?;
        assert_tcp_listener_released(client_address, "V9D R7O DNS client inbound")?;
        assert_tcp_listener_released(runtime_address, "Rust R7O Reality listener")?;
        assert_tcp_listener_released(target_address, "R7O application target")?;
        assert_tcp_listener_released(observation_address, "R7O Reality observation target")?;
        dns_peer_remaining(absolute_deadline, "R7O case cleanup")?;

        let network = report
            .configured_network()
            .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
        eprintln!(
            "R7O_DNS_BOOTSTRAP_INTEROP|case={}|mode={}|pid={}|target_domain={}|nameserver_domain={}|bootstrap_queries={}|nameserver_queries={}|target_connections=1|observation_connections=1|request_bytes={}|response_bytes={}|commands={}|lookups={}|dials={}|cache_inserts={}|cache_hits={}|udp_queries={}|server_attempts={}|bootstrap_lookups={}|bootstrap_root_attempts={}|bootstrap_cache_inserts={}|bootstrap_cache_hits={}|shutdown_ms={}|status=pass",
            R7O_DNS_CASE.name,
            R7O_DNS_CASE.mode,
            client_pid,
            R7O_TARGET_DOMAIN,
            R7O_NAMESERVER_DOMAIN,
            bootstrap_requests,
            nameserver_requests,
            request.len(),
            response.len(),
            network.commands_admitted(),
            network.lookups_succeeded(),
            network.dials_succeeded(),
            network.cache_inserts(),
            network.cache_hits(),
            network.udp_queries(),
            network.server_attempts(),
            network.bootstrap_lookups(),
            network.bootstrap_root_attempts(),
            network.bootstrap_cache_inserts(),
            network.bootstrap_cache_hits(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end r7p DNS TCP bootstrap interop test verifies TCP bootstrap resolution, traffic, and cleanup sequentially")] // Keep the real peer and transport-specific bootstrap lifecycle auditable.
fn run_r7p_dns_tcp_bootstrap_peer_case() -> Result<(), String> {
    let absolute_deadline = Instant::now() + DNS_PEER_CASE_TIMEOUT;
    let binary = v9d_binary()?;
    let binary_sha256 = verify_frozen_v9d_binary(&binary)?;
    let tcp_bootstrap_fixture =
        DeterministicTcpDnsFixture::spawn(R7P_NAMESERVER_DOMAIN, [127, 0, 0, 1])?;
    let domain_nameserver_fixture =
        DeterministicUdpDnsFixture::spawn(R7P_TARGET_DOMAIN, [127, 0, 0, 1])?;
    let tcp_bootstrap_address = tcp_bootstrap_fixture.address();
    let domain_nameserver_address = domain_nameserver_fixture.address();
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let request = format!("client-to-target|{}", R7P_DNS_CASE.name).into_bytes();
    let response = format!("target-to-client|{}", R7P_DNS_CASE.name).into_bytes();
    let plan = parse_core_config_json(&r7p_dns_tcp_bootstrap_server_json(
        R7P_DNS_CASE,
        listener_port,
        observation_address,
        tcp_bootstrap_address,
        domain_nameserver_address,
    ))
    .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_immediate_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        dns_peer_remaining(absolute_deadline, "R7P Rust runtime startup")?;
        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            ConfigDrivenDnsNetworkFactory,
            interop_policy(),
        )
        .map_err(display_error)?;
        let runtime_address = runtime.local_addr();
        let artifacts = R7pDnsArtifacts::create()?;
        fs::write(
            &artifacts.config,
            configured_dns_client_json(
                R7P_DNS_CASE,
                local_client_port,
                R7P_TARGET_DOMAIN,
                target_address.port(),
                runtime_address,
                runtime.public_key(),
            ),
        )
        .map_err(display_error)?;

        let mut preflight = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.preflight_log.clone(),
            true,
        )?;
        let preflight_status = preflight
            .wait_for_exit(
                dns_peer_remaining(absolute_deadline, "R7P V9D config preflight")?
                    .min(PROCESS_START_TIMEOUT),
            )
            .inspect_err(|_| {
                let _ = preflight.terminate();
            })?;
        if !preflight_status.success() || !preflight.reaped {
            return Err(format!(
                "V9D R7P DNS config preflight exited {preflight_status}: {}",
                preflight.log_tail()
            ));
        }

        let mut client_process = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.process_log.clone(),
            false,
        )?;
        let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
        let mut client =
            connect_when_ready_until(client_address, &mut client_process, absolute_deadline)?;
        set_socket_deadline(&client, absolute_deadline, "R7P stock V9D client socket")?;
        client.write_all(&request).map_err(display_error)?;
        client.flush().map_err(display_error)?;
        let mut actual_response = vec![0_u8; response.len()];
        client
            .read_exact(&mut actual_response)
            .map_err(display_error)?;
        if actual_response != response {
            return Err(format!(
                "R7P configured TCP DNS downlink mismatch: got {} byte(s), expected {}",
                actual_response.len(),
                response.len()
            ));
        }
        client.shutdown(Shutdown::Both).map_err(display_error)?;
        drop(client);

        let target = receive_worker_until(
            "R7P configured TCP DNS application target",
            &target_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7P configured TCP DNS application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!(
                "unexpected R7P configured TCP DNS target evidence: {target:?}"
            ));
        }
        let observation_connections = receive_worker_until(
            "R7P Reality observation target",
            &observation_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7P Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "R7P Reality observation target accepted {observation_connections} connections"
            ));
        }
        let bootstrap_udp_datagrams = tcp_bootstrap_fixture.udp_datagrams()?;
        if tcp_bootstrap_fixture.accepted_connections() != 1
            || tcp_bootstrap_fixture.framed_queries() != 1
            || tcp_bootstrap_fixture.responses() != 1
            || bootstrap_udp_datagrams != 0
            || domain_nameserver_fixture.requests() != 1
        {
            return Err(format!(
                "R7P DNS fixtures before shutdown: tcp_accepts={}, framed_queries={}, tcp_responses={}, bootstrap_udp={}, nameserver_udp={}; expected 1,1,1,0,1",
                tcp_bootstrap_fixture.accepted_connections(),
                tcp_bootstrap_fixture.framed_queries(),
                tcp_bootstrap_fixture.responses(),
                bootstrap_udp_datagrams,
                domain_nameserver_fixture.requests(),
            ));
        }

        dns_peer_remaining(absolute_deadline, "R7P Rust runtime shutdown")?;
        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("R7P runtime shutdown took {shutdown_elapsed:?}"));
        }
        let client_pid = client_process.pid();
        if let Some(status) = client_process.try_status()? {
            return Err(format!(
                "V9D R7P DNS client process {client_pid} exited {status} before controlled cleanup: {}",
                client_process.log_tail()
            ));
        }
        dns_peer_remaining(absolute_deadline, "R7P stock V9D process termination")?;
        let client_status = client_process.terminate()?;
        if !client_process.reaped {
            return Err(format!(
                "V9D R7P DNS client process {client_pid} was not reaped after {client_status}"
            ));
        }

        let bootstrap_finish = tcp_bootstrap_fixture.finish();
        let nameserver_finish = domain_nameserver_fixture.finish();
        let bootstrap = bootstrap_finish?;
        let nameserver_requests = nameserver_finish?;
        if bootstrap.accepted_connections != 1
            || bootstrap.framed_queries != 1
            || bootstrap.responses != 1
            || bootstrap.udp_datagrams != 0
            || nameserver_requests != 1
        {
            return Err(format!(
                "R7P DNS fixtures after join: tcp={bootstrap:?}, nameserver_udp={nameserver_requests}; expected tcp 1/1/1, bootstrap UDP 0, nameserver UDP 1"
            ));
        }
        assert_clean_report(&report)?;
        assert_r7p_dns_tcp_bootstrap_network_report(&report)?;
        assert_tcp_listener_released(client_address, "V9D R7P DNS client inbound")?;
        assert_tcp_listener_released(runtime_address, "Rust R7P Reality listener")?;
        assert_tcp_listener_released(target_address, "R7P application target")?;
        assert_tcp_listener_released(observation_address, "R7P Reality observation target")?;
        dns_peer_remaining(absolute_deadline, "R7P case cleanup")?;

        let network = report
            .configured_network()
            .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
        eprintln!(
            "R7P_DNS_TCP_INTEROP|case={}|mode={}|pid={}|v9d_sha256={}|target_domain={}|nameserver_domain={}|bootstrap_tcp_accepts={}|bootstrap_framed_queries={}|bootstrap_tcp_responses={}|bootstrap_udp_queries={}|nameserver_udp_queries={}|target_connections=1|observation_connections=1|request_bytes={}|response_bytes={}|commands={}|lookups={}|dials={}|cache_inserts={}|cache_hits={}|udp_queries={}|tcp_fallbacks={}|configured_tcp_queries={}|configured_tcp_connects={}|configured_tcp_failures={}|server_attempts={}|bootstrap_lookups={}|bootstrap_root_attempts={}|bootstrap_cache_inserts={}|bootstrap_cache_hits={}|shutdown_ms={}|status=pass",
            R7P_DNS_CASE.name,
            R7P_DNS_CASE.mode,
            client_pid,
            binary_sha256,
            R7P_TARGET_DOMAIN,
            R7P_NAMESERVER_DOMAIN,
            bootstrap.accepted_connections,
            bootstrap.framed_queries,
            bootstrap.responses,
            bootstrap.udp_datagrams,
            nameserver_requests,
            request.len(),
            response.len(),
            network.commands_admitted(),
            network.lookups_succeeded(),
            network.dials_succeeded(),
            network.cache_inserts(),
            network.cache_hits(),
            network.udp_queries(),
            network.tcp_fallbacks(),
            network.configured_tcp_queries(),
            network.configured_tcp_connects(),
            network.configured_tcp_failures(),
            network.server_attempts(),
            network.bootstrap_lookups(),
            network.bootstrap_root_attempts(),
            network.bootstrap_cache_inserts(),
            network.bootstrap_cache_hits(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end r7n DNS policy interop test verifies policy-routed resolution, peer traffic, and teardown sequentially")] // Keep each real peer lifecycle linear and auditable.
fn run_r7n_dns_policy_peer_case(case: R7nDnsCase) -> Result<(), String> {
    let absolute_deadline = Instant::now() + DNS_PEER_CASE_TIMEOUT;
    let binary = v9d_binary()?;
    let dns_fixture = R7nDnsFixture::spawn(case)?;
    let (observation_listener, observation_address) = loopback_listener()?;
    let (target_listener, target_address) = loopback_listener()?;
    let listener_port = unused_port()?;
    let local_client_port = unused_port()?;
    let transport_case = case.legacy();
    let request = format!("client-to-target|{}", case.name).into_bytes();
    let response = format!("target-to-client|{}", case.name).into_bytes();
    let plan = parse_core_config_json(&r7n_dns_policy_server_json(
        case,
        listener_port,
        observation_address,
        dns_fixture.addresses(),
    ))
    .map_err(display_error)?;

    thread::scope(|scope| -> Result<(), String> {
        let (observation_sender, observation_receiver) = mpsc::sync_channel(1);
        let observation_worker = scope.spawn(move || {
            let result = run_observation_target(&observation_listener);
            let _ = observation_sender.send(result);
        });
        let target_request = request.clone();
        let target_response = response.clone();
        let (target_sender, target_receiver) = mpsc::sync_channel(1);
        let target_worker = scope.spawn(move || {
            let result = run_immediate_application_target(
                &target_listener,
                target_request.as_slice(),
                target_response.as_slice(),
            );
            let _ = target_sender.send(result);
        });

        let runtime = ConfigDrivenRealityH2Runtime::spawn(
            plan,
            ConfigDrivenDnsNetworkFactory,
            interop_policy(),
        )
        .map_err(display_error)?;
        let runtime_address = runtime.local_addr();
        let artifacts = R7nDnsArtifacts::create(case)?;
        fs::write(
            &artifacts.config,
            configured_dns_client_json(
                transport_case,
                local_client_port,
                case.target_domain,
                target_address.port(),
                runtime_address,
                runtime.public_key(),
            ),
        )
        .map_err(display_error)?;

        let mut preflight = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.preflight_log.clone(),
            true,
        )?;
        let preflight_status = preflight
            .wait_for_exit(
                dns_peer_remaining(absolute_deadline, "V9D config preflight")?
                    .min(PROCESS_START_TIMEOUT),
            )
            .inspect_err(|_| {
                let _ = preflight.terminate();
            })?;
        if !preflight_status.success() || !preflight.reaped {
            return Err(format!(
                "V9D R7N DNS config preflight exited {preflight_status}: {}",
                preflight.log_tail()
            ));
        }

        let mut client_process = ManagedChild::spawn(
            &binary,
            &artifacts.config,
            artifacts.process_log.clone(),
            false,
        )?;
        let client_address = SocketAddr::from(([127, 0, 0, 1], local_client_port));
        let mut client =
            connect_when_ready_until(client_address, &mut client_process, absolute_deadline)?;
        set_socket_deadline(&client, absolute_deadline, "stock V9D client socket")?;
        client.write_all(&request).map_err(display_error)?;
        client.flush().map_err(display_error)?;
        let mut actual_response = vec![0_u8; response.len()];
        client
            .read_exact(&mut actual_response)
            .map_err(display_error)?;
        if actual_response != response {
            return Err(format!(
                "R7N DNS policy downlink mismatch: got {} byte(s), expected {}",
                actual_response.len(),
                response.len()
            ));
        }
        client.shutdown(Shutdown::Both).map_err(display_error)?;
        drop(client);

        let target = receive_worker_until(
            "R7N DNS policy application target",
            &target_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7N DNS policy application target", target_worker)?;
        if target.accepted_connections != 1
            || target.request_bytes != request.len()
            || target.response_bytes != response.len()
        {
            return Err(format!(
                "unexpected R7N DNS policy target evidence: {target:?}"
            ));
        }
        let observation_connections = receive_worker_until(
            "R7N Reality observation target",
            &observation_receiver,
            absolute_deadline,
        )?;
        join_signalled_worker("R7N Reality observation target", observation_worker)?;
        if observation_connections != 1 {
            return Err(format!(
                "R7N Reality observation target accepted {observation_connections} connections"
            ));
        }

        dns_peer_remaining(absolute_deadline, "Rust runtime shutdown")?;
        let shutdown_started = Instant::now();
        let report = runtime.shutdown().map_err(display_error)?;
        let shutdown_elapsed = shutdown_started.elapsed();
        if shutdown_elapsed > Duration::from_secs(10) {
            return Err(format!("R7N runtime shutdown took {shutdown_elapsed:?}"));
        }
        let client_pid = client_process.pid();
        if let Some(status) = client_process.try_status()? {
            return Err(format!(
                "V9D R7N DNS client process {client_pid} exited {status} before controlled cleanup: {}",
                client_process.log_tail()
            ));
        }
        dns_peer_remaining(absolute_deadline, "stock V9D process termination")?;
        let client_status = client_process.terminate()?;
        if !client_process.reaped {
            return Err(format!(
                "V9D R7N DNS client process {client_pid} was not reaped after {client_status}"
            ));
        }

        assert_clean_report(&report)?;
        let dns_requests = dns_fixture.finish()?;
        if dns_requests != case.expected_requests() {
            return Err(format!(
                "R7N DNS request multiset was {dns_requests:?}, expected {:?}",
                case.expected_requests()
            ));
        }
        assert_r7n_dns_policy_network_report(&report, case, dns_requests.len())?;
        assert_tcp_listener_released(client_address, "V9D R7N DNS client inbound")?;
        assert_tcp_listener_released(runtime_address, "Rust R7N Reality listener")?;
        assert_tcp_listener_released(target_address, "R7N application target")?;
        assert_tcp_listener_released(observation_address, "R7N Reality observation target")?;
        dns_peer_remaining(absolute_deadline, "R7N case cleanup")?;

        let network = report
            .configured_network()
            .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
        eprintln!(
            "R7N_DNS_POLICY_INTEROP|case={}|scenario={:?}|mode={}|pid={}|target_domain={}|dns_request_multiset={:?}|target_connections=1|observation_connections=1|request_bytes={}|response_bytes={}|server_attempts={}|policy_fallbacks={}|parallel_lookups={}|filtered_answers={}|cache_inserts={}|udp_queries={}|shutdown_ms={}|status=pass",
            case.name,
            case.scenario,
            transport_case.mode,
            client_pid,
            case.target_domain,
            dns_requests,
            request.len(),
            response.len(),
            network.server_attempts(),
            network.policy_fallbacks(),
            network.parallel_lookups(),
            network.filtered_answers(),
            network.cache_inserts(),
            network.udp_queries(),
            shutdown_elapsed.as_millis(),
        );
        Ok(())
    })
}

fn assert_r7n_dns_policy_network_report(
    report: &ConfigDrivenRealityH2RunReport,
    case: R7nDnsCase,
    dns_requests: usize,
) -> Result<(), String> {
    let network = report
        .configured_network()
        .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
    let policy = case.expected_policy_counters();
    if network.commands_admitted() != 2
        || network.commands_rejected() != 0
        || network.lookups_succeeded() != 1
        || network.lookups_failed() != 0
        || network.dials_succeeded() != 1
        || network.dials_failed() != 0
        || network.cache_inserts() != 1
        || network.cache_hits() != 0
        || network.udp_queries() != dns_requests
        || network.tcp_fallbacks() != 0
        || network.cancelled() != 0
        || network.timeouts() != 0
        || network.queue_saturation() != 0
        || network.server_attempts() != policy.server_attempts
        || network.policy_fallbacks() != policy.policy_fallbacks
        || network.parallel_lookups() != policy.parallel_lookups
        || network.filtered_answers() != policy.filtered_answers
    {
        return Err(format!(
            "unexpected R7N DNS policy network report for {}: {network:?}",
            case.name
        ));
    }
    Ok(())
}

fn assert_r7o_dns_bootstrap_network_report(
    report: &ConfigDrivenRealityH2RunReport,
) -> Result<(), String> {
    let network = report
        .configured_network()
        .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
    if network.commands_admitted() != 3
        || network.commands_rejected() != 0
        || network.lookups_succeeded() != 2
        || network.lookups_failed() != 0
        || network.dials_succeeded() != 1
        || network.dials_failed() != 0
        || network.cache_inserts() != 1
        || network.cache_hits() != 1
        || network.udp_queries() != 2
        || network.tcp_fallbacks() != 0
        || network.server_attempts() != 2
        || network.policy_fallbacks() != 0
        || network.parallel_lookups() != 0
        || network.filtered_answers() != 0
        || network.bootstrap_lookups() != 2
        || network.bootstrap_root_attempts() != 1
        || network.bootstrap_policy_fallbacks() != 0
        || network.bootstrap_parallel_lookups() != 0
        || network.bootstrap_cache_inserts() != 1
        || network.bootstrap_cache_hits() != 1
        || network.bootstrap_filtered_answers() != 0
        || network.endpoint_failovers() != 0
        || network.endpoint_rebinds() != 0
        || network.bootstrap_failures() != 0
        || network.cancelled() != 0
        || network.timeouts() != 0
        || network.queue_saturation() != 0
    {
        return Err(format!(
            "unexpected R7O DNS bootstrap network report: {network:?}"
        ));
    }
    Ok(())
}

fn assert_r7p_dns_tcp_bootstrap_network_report(
    report: &ConfigDrivenRealityH2RunReport,
) -> Result<(), String> {
    let network = report
        .configured_network()
        .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
    if network.commands_admitted() != 3
        || network.commands_rejected() != 0
        || network.lookups_succeeded() != 2
        || network.lookups_failed() != 0
        || network.dials_succeeded() != 1
        || network.dials_failed() != 0
        || network.cache_inserts() != 1
        || network.cache_hits() != 1
        || network.udp_queries() != 1
        || network.tcp_fallbacks() != 0
        || network.configured_tcp_queries() != 1
        || network.configured_tcp_connects() != 1
        || network.configured_tcp_failures() != 0
        || network.server_attempts() != 2
        || network.policy_fallbacks() != 0
        || network.parallel_lookups() != 0
        || network.filtered_answers() != 0
        || network.bootstrap_lookups() != 2
        || network.bootstrap_root_attempts() != 1
        || network.bootstrap_policy_fallbacks() != 0
        || network.bootstrap_parallel_lookups() != 0
        || network.bootstrap_cache_inserts() != 1
        || network.bootstrap_cache_hits() != 1
        || network.bootstrap_filtered_answers() != 0
        || network.endpoint_failovers() != 0
        || network.endpoint_rebinds() != 0
        || network.bootstrap_failures() != 0
        || network.cancelled() != 0
        || network.timeouts() != 0
        || network.queue_saturation() != 0
    {
        return Err(format!(
            "unexpected R7P configured TCP DNS bootstrap network report: {network:?}"
        ));
    }
    Ok(())
}

fn assert_configured_dns_network_report(
    report: &ConfigDrivenRealityH2RunReport,
) -> Result<(), String> {
    let network = report
        .configured_network()
        .ok_or_else(|| "runtime report omitted configured-network accounting".to_owned())?;
    if network.commands_admitted() != 3
        || network.commands_rejected() != 0
        || network.lookups_succeeded() != 2
        || network.lookups_failed() != 0
        || network.dials_succeeded() != 1
        || network.dials_failed() != 0
        || network.cache_inserts() != 1
        || network.cache_hits() != 1
        || network.udp_queries() != 1
        || network.tcp_fallbacks() != 0
        || network.cancelled() != 0
        || network.timeouts() != 0
        || network.queue_saturation() != 0
    {
        return Err(format!(
            "unexpected configured DNS network report: {network:?}"
        ));
    }
    Ok(())
}

fn assert_clean_report(report: &ConfigDrivenRealityH2RunReport) -> Result<(), String> {
    let server = report
        .server()
        .ok_or_else(|| "runtime report omitted server accounting".to_owned())?;
    if server.accepted_connections() != 1
        || server.handshake_failures() != 0
        || server.authenticated_started() != 1
        || server.authenticated_failed() != 0
        || server.fallback_started() != 0
        || server.worker_panics() != 0
    {
        return Err(format!("unexpected Reality server report: {server:?}"));
    }
    let h2 = report.h2();
    if h2.parents_failed() != 0
        || h2.accepted_requests() == 0
        || h2.completed_requests() != h2.accepted_requests()
        || h2.legacy_requests() != h2.accepted_requests()
        || h2.handled_requests() != 0
        || h2.applications_dispatched() != 0
        || h2.route_failures() != 0
        || h2.legacy_failures() != 0
        || h2.application_dispatch_failures() != 0
        || h2.request_panics() != 0
    {
        return Err(format!("unexpected H2 report: {h2:?}"));
    }
    let endpoint = report
        .endpoint()
        .ok_or_else(|| "runtime report omitted endpoint accounting".to_owned())?;
    // The peer holds its process open until the runtime has exercised the
    // physical-first shutdown path. Depending on which final bookkeeping turn
    // wins, the already verified application is reported as clean EOF or as
    // cancellation; exactly one terminal outcome must still be accounted.
    if endpoint.applications_received() != 1
        || endpoint.applications_started() != 1
        || endpoint
            .applications_end_of_stream()
            .saturating_add(endpoint.applications_cancelled())
            != 1
        || endpoint.applications_blocked() != 0
        || endpoint.application_failures() != 0
        || endpoint.application_panics() != 0
        || endpoint.application_cleanup_failures() != 0
        || endpoint.applications_aborted_on_shutdown() != 0
        || endpoint.shutdown_timed_out()
    {
        return Err(format!("unexpected endpoint report: {endpoint:?}"));
    }
    Ok(())
}

fn assert_enhanced_report(
    report: &ConfigDrivenRealityH2RunReport,
    relay: &ParentRelayEvidence,
) -> Result<(), String> {
    let server = report
        .server()
        .ok_or_else(|| "runtime report omitted server accounting".to_owned())?;
    if server.accepted_connections() != relay.accepted_parents
        || server.handshake_failures() != 0
        || server.handshakes_cancelled() != 0
        || server.authenticated_started() != relay.accepted_parents
        || server
            .authenticated_completed()
            .saturating_add(server.authenticated_cancelled())
            != server.authenticated_started()
        || server.authenticated_failed() != 0
        || server.authenticated_cancelled() > 1
        || server.fallback_started() != 0
        || server.worker_panics() != 0
    {
        return Err(format!("unexpected enhanced Reality report: {server:?}"));
    }
    let h2 = report.h2();
    if h2
        .parents_completed()
        .saturating_add(h2.parents_failed())
        .saturating_add(h2.parents_cancelled())
        != relay.accepted_parents
        || h2.reports_merged() != relay.accepted_parents
        || h2.parents_failed() != 0
        || h2.parents_cancelled() > 1
        || h2.accepted_requests() < 2
        || h2.completed_requests() != h2.accepted_requests()
        || h2.legacy_requests() != 0
        || h2.handled_requests() != h2.accepted_requests()
        || h2.applications_dispatched() != 1
        || h2.route_failures() != 0
        || h2.legacy_failures() != 0
        || h2.application_dispatch_failures() != 0
        || h2.request_panics() != 0
        || h2.requests_aborted() != 0
        || h2.drain_timeouts() != 0
        || h2.first_parent_failure().is_some()
    {
        return Err(format!("unexpected enhanced H2 report: {h2:?}"));
    }
    let endpoint = report
        .endpoint()
        .ok_or_else(|| "runtime report omitted endpoint accounting".to_owned())?;
    if endpoint.applications_received() != 1
        || endpoint.applications_started() != 1
        || endpoint.applications_end_of_stream() != 1
        || endpoint.applications_cancelled() != 0
        || endpoint.application_failures() != 0
        || endpoint.application_panics() != 0
        || endpoint.application_cleanup_failures() != 0
        || endpoint.applications_aborted_on_shutdown() != 0
        || endpoint.shutdown_timed_out()
    {
        return Err(format!("unexpected enhanced endpoint report: {endpoint:?}"));
    }
    if relay.accepted_parents < 2 || relay.dropped_parents != 1 {
        return Err(format!(
            "unexpected physical parent relay evidence: {relay:?}"
        ));
    }
    Ok(())
}

fn assert_final_v27_packet_report(report: &ConfigDrivenRealityH2RunReport) -> Result<(), String> {
    let server = report
        .server()
        .ok_or_else(|| "runtime report omitted server accounting".to_owned())?;
    if server.accepted_connections() != 1
        || server.handshake_failures() != 0
        || server.authenticated_started() != 1
        || server
            .authenticated_completed()
            .saturating_add(server.authenticated_cancelled())
            != 1
        || server.authenticated_failed() != 0
        || server.fallback_started() != 0
        || server.worker_panics() != 0
    {
        return Err(format!("unexpected Final-v27 Reality report: {server:?}"));
    }
    let h2 = report.h2();
    if h2
        .parents_completed()
        .saturating_add(h2.parents_failed())
        .saturating_add(h2.parents_cancelled())
        != 1
        || h2.reports_merged() != 1
        || h2.parents_failed() != 0
        || h2.accepted_requests() < 2
        || h2.completed_requests() != h2.accepted_requests()
        || h2.legacy_requests() != 0
        || h2.handled_requests() != h2.accepted_requests()
        || h2.applications_dispatched() != 1
        || h2.route_failures() != 0
        || h2.legacy_failures() != 0
        || h2.application_dispatch_failures() != 0
        || h2.request_panics() != 0
        || h2.requests_aborted() != 0
        || h2.drain_timeouts() != 0
        || h2.first_parent_failure().is_some()
    {
        return Err(format!("unexpected Final-v27 H2 report: {h2:?}"));
    }
    let endpoint = report
        .endpoint()
        .ok_or_else(|| "runtime report omitted endpoint accounting".to_owned())?;
    if endpoint.applications_received() != 1
        || endpoint.applications_started() != 1
        || endpoint
            .applications_end_of_stream()
            .saturating_add(endpoint.applications_cancelled())
            != 1
        || endpoint.application_failures() != 0
        || endpoint.application_panics() != 0
        || endpoint.application_cleanup_failures() != 0
        || endpoint.applications_aborted_on_shutdown() != 0
        || endpoint.shutdown_timed_out()
    {
        return Err(format!(
            "unexpected Final-v27 endpoint report: {endpoint:?}"
        ));
    }
    Ok(())
}

fn run_enhanced_application_target(
    listener: &TcpListener,
    expected_request: &[u8],
    response: &[u8],
    relay: &ParentRelayControl,
    close: &mpsc::Receiver<()>,
) -> Result<TargetEvidence, String> {
    let (mut socket, _) = accept_with_deadline(listener, ACCEPT_TIMEOUT)?;
    set_socket_timeouts(&socket)?;
    let mut request = vec![0_u8; expected_request.len()];
    socket.read_exact(&mut request).map_err(display_error)?;
    if request != expected_request {
        return Err(format!(
            "enhanced target uplink mismatch: got {} byte(s), expected {}",
            request.len(),
            expected_request.len()
        ));
    }
    socket
        .write_all(&response[..ENHANCED_PREFIX_BYTES])
        .map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    wait_for_relay_drop(relay)?;
    socket
        .write_all(&response[ENHANCED_PREFIX_BYTES..])
        .map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    close
        .recv_timeout(WORKER_SIGNAL_TIMEOUT)
        .map_err(|error| format!("waiting to release enhanced target EOF: {error}"))?;
    socket.shutdown(Shutdown::Write).map_err(display_error)?;

    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .map_err(display_error)?;
    let mut duplicate = [0_u8; 1];
    match socket.read(&mut duplicate) {
        Ok(0) => {}
        Ok(read) => {
            return Err(format!(
                "enhanced target received {read} duplicate/trailing uplink byte(s)"
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        Err(error) => return Err(display_error(error)),
    }

    listener.set_nonblocking(true).map_err(display_error)?;
    thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => return Err("enhanced target accepted an unexpected second connection".to_owned()),
        Err(error) => return Err(display_error(error)),
    }
    Ok(TargetEvidence {
        accepted_connections: 1,
        request_bytes: request.len(),
        response_bytes: response.len(),
    })
}

fn run_application_target(
    listener: &TcpListener,
    expected_request: &[u8],
    response: &[u8],
) -> Result<TargetEvidence, String> {
    let (mut socket, _) = accept_with_deadline(listener, ACCEPT_TIMEOUT)?;
    set_socket_timeouts(&socket)?;
    let mut request = vec![0_u8; expected_request.len()];
    socket.read_exact(&mut request).map_err(display_error)?;
    if request != expected_request {
        return Err(format!(
            "target uplink mismatch: got {} byte(s), expected {}",
            request.len(),
            expected_request.len()
        ));
    }
    let response_prefix_length = response.len() / 2;
    socket
        .write_all(&response[..response_prefix_length])
        .map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    let mut trailing_uplink = Vec::new();
    socket
        .read_to_end(&mut trailing_uplink)
        .map_err(display_error)?;
    if !trailing_uplink.is_empty() {
        return Err(format!(
            "target received {} trailing byte(s) before uplink EOF",
            trailing_uplink.len()
        ));
    }
    socket
        .write_all(&response[response_prefix_length..])
        .map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    socket.shutdown(Shutdown::Write).map_err(display_error)?;
    listener.set_nonblocking(true).map_err(display_error)?;
    thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => return Err("target accepted an unexpected second connection".to_owned()),
        Err(error) => return Err(display_error(error)),
    }
    Ok(TargetEvidence {
        accepted_connections: 1,
        request_bytes: request.len(),
        response_bytes: response.len(),
    })
}

fn run_immediate_application_target(
    listener: &TcpListener,
    expected_request: &[u8],
    response: &[u8],
) -> Result<TargetEvidence, String> {
    let (mut socket, _) = accept_with_deadline(listener, ACCEPT_TIMEOUT)?;
    set_socket_timeouts(&socket)?;
    let mut request = vec![0_u8; expected_request.len()];
    socket.read_exact(&mut request).map_err(display_error)?;
    if request != expected_request {
        return Err(format!(
            "configured DNS target uplink mismatch: got {} byte(s), expected {}",
            request.len(),
            expected_request.len()
        ));
    }
    socket.write_all(response).map_err(display_error)?;
    socket.flush().map_err(display_error)?;
    socket.shutdown(Shutdown::Write).map_err(display_error)?;
    let mut trailing_uplink = Vec::new();
    let trailing_result = socket.read_to_end(&mut trailing_uplink);
    if !trailing_uplink.is_empty() {
        return Err(format!(
            "configured DNS target received {} trailing uplink byte(s)",
            trailing_uplink.len()
        ));
    }
    if let Err(error) = trailing_result
        && !matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
        )
    {
        return Err(display_error(error));
    }
    listener.set_nonblocking(true).map_err(display_error)?;
    thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => {
            return Err(
                "configured DNS target accepted an unexpected second connection".to_owned(),
            );
        }
        Err(error) => return Err(display_error(error)),
    }
    Ok(TargetEvidence {
        accepted_connections: 1,
        request_bytes: request.len(),
        response_bytes: response.len(),
    })
}

fn run_observation_target(listener: &TcpListener) -> Result<usize, String> {
    run_observation_target_with_capacity(listener, false)
}

fn run_mldsa65_observation_target(listener: &TcpListener) -> Result<usize, String> {
    run_observation_target_with_capacity(listener, true)
}

fn run_observation_target_with_capacity(
    listener: &TcpListener,
    mldsa65_capacity: bool,
) -> Result<usize, String> {
    let (socket, _) = accept_with_deadline(listener, ACCEPT_TIMEOUT)?;
    run_observation_connection_with_capacity(socket, mldsa65_capacity)?;
    listener.set_nonblocking(true).map_err(display_error)?;
    thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(1),
        Ok(_) => Err("Reality observation target accepted a second connection".to_owned()),
        Err(error) => Err(display_error(error)),
    }
}

fn run_observation_targets(listener: &TcpListener, stop: &AtomicBool) -> Result<usize, String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let deadline = Instant::now() + WORKER_SIGNAL_TIMEOUT;
    let mut accepted = 0_usize;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).map_err(display_error)?;
                run_observation_connection(socket)?;
                accepted = accepted.saturating_add(1);
                if accepted > 8 {
                    return Err("Reality observation target exceeded eight parents".to_owned());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    return Ok(accepted);
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Reality observation target did not stop within {WORKER_SIGNAL_TIMEOUT:?}"
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn run_observation_connection(socket: TcpStream) -> Result<(), String> {
    run_observation_connection_with_capacity(socket, false)
}

fn run_observation_connection_with_capacity(
    mut socket: TcpStream,
    mldsa65_capacity: bool,
) -> Result<(), String> {
    set_socket_timeouts(&socket)?;
    let config = if mldsa65_capacity {
        mldsa65_observation_server_config()
    } else {
        observation_server_config()?
    };
    let mut server = ServerConnection::new(config).map_err(display_error)?;
    let read = server.read_tls(&mut socket).map_err(display_error)?;
    if read == 0 {
        return Err("Reality observation target received EOF before ClientHello".to_owned());
    }
    server.process_new_packets().map_err(display_error)?;
    while server.wants_write() {
        if server.write_tls(&mut socket).map_err(display_error)? == 0 {
            return Err("Reality observation target made no write progress".to_owned());
        }
    }
    socket.flush().map_err(display_error)?;
    let mut end = [0_u8; 1];
    match socket.read(&mut end) {
        Ok(0) => {}
        Err(error) if mldsa65_capacity && error.kind() == io::ErrorKind::ConnectionReset => {}
        Ok(_) => return Err("Reality observation connection contained trailing data".to_owned()),
        Err(error) => return Err(display_error(error)),
    }
    Ok(())
}

fn observation_server_config() -> Result<Arc<ServerConfig>, String> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(display_error)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(ORDINARY_LEAF)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
    )
    .map_err(display_error)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn mldsa65_observation_server_config() -> Arc<ServerConfig> {
    static CONFIG: OnceLock<Arc<ServerConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters = CertificateParams::default();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let padding = (0..32 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        parameters
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 3],
                padding,
            ));
        let certificate = parameters.self_signed(&key_pair).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

fn receive_worker<T>(
    name: &str,
    receiver: &mpsc::Receiver<Result<T, String>>,
) -> Result<T, String> {
    receiver
        .recv_timeout(WORKER_SIGNAL_TIMEOUT)
        .map_err(|error| format!("waiting for {name}: {error}"))?
}

fn receive_worker_until<T>(
    name: &str,
    receiver: &mpsc::Receiver<Result<T, String>>,
    absolute_deadline: Instant,
) -> Result<T, String> {
    let timeout = dns_peer_remaining(absolute_deadline, name)?.min(WORKER_SIGNAL_TIMEOUT);
    receiver
        .recv_timeout(timeout)
        .map_err(|error| format!("waiting for {name} within the DNS peer deadline: {error}"))?
}

fn join_signalled_worker(
    name: &str,
    worker: thread::ScopedJoinHandle<'_, ()>,
) -> Result<(), String> {
    let deadline = Instant::now() + WORKER_JOIN_TIMEOUT;
    while !worker.is_finished() {
        if Instant::now() >= deadline {
            return Err(format!("{name} did not exit after signalling completion"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    worker.join().map_err(|_| format!("{name} worker panicked"))
}

fn accept_with_deadline(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((socket, peer)) => {
                socket.set_nonblocking(false).map_err(display_error)?;
                return Ok((socket, peer));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(format!("listener accept timed out after {timeout:?}"));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn connect_when_ready(
    address: SocketAddr,
    process: &mut impl retaining_identity69::ReadyProcess,
) -> Result<TcpStream, String> {
    let deadline = Instant::now() + PROCESS_START_TIMEOUT;
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "V9D process exited {status} before its local inbound became ready: {}",
                process.log_tail()
            ));
        }
        match TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
            Ok(socket) => return Ok(socket),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::AddrNotAvailable
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "V9D local inbound {address} was not ready: {}",
                        process.log_tail()
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn connect_when_ready_until(
    address: SocketAddr,
    process: &mut ManagedChild,
    absolute_deadline: Instant,
) -> Result<TcpStream, String> {
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "V9D process exited {status} before its local inbound became ready: {}",
                process.log_tail()
            ));
        }
        let remaining = dns_peer_remaining(absolute_deadline, "stock V9D local inbound readiness")?;
        let attempt = remaining.min(Duration::from_millis(200));
        match TcpStream::connect_timeout(&address, attempt) {
            Ok(socket) => return Ok(socket),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::AddrNotAvailable
                ) =>
            {
                let remaining =
                    dns_peer_remaining(absolute_deadline, "stock V9D local inbound readiness")?;
                thread::sleep(remaining.min(Duration::from_millis(50)));
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn accept_peer_ready(
    listener: &TcpListener,
    process: &mut ManagedChild,
) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let deadline = Instant::now() + PROCESS_START_TIMEOUT;
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "V9D overlay peer exited {status} before readiness: {}",
                process.log_tail()
            ));
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).map_err(display_error)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "V9D overlay peer did not signal readiness: {}",
                        process.log_tail()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn run_parent_relay(
    listener: &TcpListener,
    upstream: SocketAddr,
    control: &Arc<ParentRelayControl>,
) -> Result<ParentRelayEvidence, String> {
    listener.set_nonblocking(true).map_err(display_error)?;
    let mut accepted_parents = 0_usize;
    let mut dropped_parents = 0_usize;
    let mut accept_deadline = Instant::now() + WORKER_SIGNAL_TIMEOUT;
    loop {
        if control.stop.load(Ordering::Acquire) {
            return Ok(ParentRelayEvidence {
                accepted_parents,
                dropped_parents,
            });
        }
        let client = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= accept_deadline {
                    return Err(format!(
                        "parent relay accept timed out after {WORKER_SIGNAL_TIMEOUT:?}"
                    ));
                }
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(error) => return Err(display_error(error)),
        };
        client.set_nonblocking(false).map_err(display_error)?;
        let server =
            TcpStream::connect_timeout(&upstream, Duration::from_secs(2)).map_err(display_error)?;
        accepted_parents += 1;
        let generation = control.drop_generation.load(Ordering::Acquire);
        relay_one_parent(client, server, control, generation)?;
        if control.drop_generation.load(Ordering::Acquire) > generation {
            dropped_parents += 1;
            control
                .dropped_parents
                .store(dropped_parents, Ordering::Release);
        }
        accept_deadline = Instant::now() + WORKER_SIGNAL_TIMEOUT;
    }
}

fn relay_one_parent(
    client: TcpStream,
    server: TcpStream,
    control: &Arc<ParentRelayControl>,
    generation: usize,
) -> Result<(), String> {
    let client_reader = client.try_clone().map_err(display_error)?;
    let server_reader = server.try_clone().map_err(display_error)?;
    let done = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| -> Result<(), String> {
        let uplink_control = Arc::clone(control);
        let uplink_done = Arc::clone(&done);
        let uplink = scope.spawn(move || {
            relay_direction(
                client_reader,
                server,
                &uplink_control,
                generation,
                &uplink_done,
            )
        });
        let downlink_control = Arc::clone(control);
        let downlink_done = Arc::clone(&done);
        let downlink = scope.spawn(move || {
            relay_direction(
                server_reader,
                client,
                &downlink_control,
                generation,
                &downlink_done,
            )
        });
        uplink
            .join()
            .map_err(|_| "parent relay uplink worker panicked".to_owned())??;
        downlink
            .join()
            .map_err(|_| "parent relay downlink worker panicked".to_owned())??;
        Ok(())
    })
}

fn relay_direction(
    mut reader: TcpStream,
    mut writer: TcpStream,
    control: &ParentRelayControl,
    generation: usize,
    done: &AtomicBool,
) -> Result<(), String> {
    reader
        .set_read_timeout(Some(RELAY_POLL_TIMEOUT))
        .map_err(display_error)?;
    writer
        .set_write_timeout(Some(SOCKET_TIMEOUT))
        .map_err(display_error)?;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if done.load(Ordering::Acquire)
            || control.stop.load(Ordering::Acquire)
            || control.drop_generation.load(Ordering::Acquire) > generation
        {
            done.store(true, Ordering::Release);
            let _ = reader.shutdown(Shutdown::Both);
            let _ = writer.shutdown(Shutdown::Both);
            return Ok(());
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                done.store(true, Ordering::Release);
                let _ = writer.shutdown(Shutdown::Both);
                return Ok(());
            }
            Ok(read) => {
                if let Err(error) = writer.write_all(&buffer[..read]) {
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                    ) {
                        done.store(true, Ordering::Release);
                        return Ok(());
                    }
                    return Err(display_error(error));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                done.store(true, Ordering::Release);
                let _ = writer.shutdown(Shutdown::Both);
                return Ok(());
            }
            Err(error) => return Err(display_error(error)),
        }
    }
}

fn wait_for_relay_drop(control: &ParentRelayControl) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while control.dropped_parents.load(Ordering::Acquire) == 0 {
        if Instant::now() >= deadline {
            return Err("parent relay did not drop the requested generation".to_owned());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn set_socket_timeouts(socket: &TcpStream) -> Result<(), String> {
    socket
        .set_read_timeout(Some(SOCKET_TIMEOUT))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(SOCKET_TIMEOUT))
        .map_err(display_error)
}

fn set_socket_deadline(
    socket: &TcpStream,
    absolute_deadline: Instant,
    phase: &str,
) -> Result<(), String> {
    let timeout = dns_peer_remaining(absolute_deadline, phase)?.min(SOCKET_TIMEOUT);
    socket
        .set_read_timeout(Some(timeout))
        .map_err(display_error)?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(display_error)
}

fn dns_peer_remaining(absolute_deadline: Instant, phase: &str) -> Result<Duration, String> {
    absolute_deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| {
            format!("DNS peer case exceeded its {DNS_PEER_CASE_TIMEOUT:?} deadline during {phase}")
        })
}

fn interop_policy() -> ConfigDrivenRealityH2Policy {
    ConfigDrivenRealityH2Policy::new(
        RealityServerExecutionLimits::new(4, 2, Duration::from_millis(10))
            .expect("interop server policy is valid"),
        RealityXhttpH2EndpointPolicy::new(8, 4, Duration::from_millis(10), Duration::from_secs(3))
            .expect("interop endpoint policy is valid"),
    )
}

fn rust_core_process_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), poll)
        .expect("Rust/Rust SOCKS handshake policy is valid");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(15), poll)
        .expect("Rust/Rust SOCKS session policy is valid");
    let listener = SocksListenerPolicy::new(16, 32, poll, Duration::from_secs(5), session)
        .expect("Rust/Rust SOCKS listener policy is valid");
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(8))
        .expect("Rust/Rust Core policy is valid")
}

fn rust_core_client_security() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .expect("bundled WebPKI roots are valid");
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        Duration::from_millis(10),
    )
    .expect("Rust/Rust Reality deadlines are valid");
    let endpoint = VlessXhttpClientEndpointPolicy::new(
        reality,
        Duration::from_secs(8),
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("Rust/Rust XHTTP endpoint policy is valid");
    CoreVlessClientConfig::new(endpoint, [26, 6, 27], provider, verifier)
}

fn rust_core_packet_exchange(listener: SocketAddr, target: SocketAddr) -> Result<(), String> {
    let SocketAddr::V4(target) = target else {
        return Err("Rust/Rust process target must be IPv4".to_owned());
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend(std::iter::repeat_n(0x3c, ENHANCED_REQUEST_BYTES));
    let mut client = TcpStream::connect(listener).map_err(display_error)?;
    set_socket_timeouts(&client)?;
    client.write_all(&request).map_err(display_error)?;
    client.flush().map_err(display_error)?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!(
            "unexpected Rust Core SOCKS method reply {method:?}"
        ));
    }
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).map_err(display_error)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!(
            "unexpected Rust Core SOCKS connect reply {reply:?}"
        ));
    }
    let mut response = Vec::new();
    client.read_to_end(&mut response).map_err(display_error)?;
    if response != vec![0xc3; ENHANCED_RESPONSE_BYTES] {
        return Err(format!(
            "Rust Core secure process downlink mismatch: got {} byte(s), expected {ENHANCED_RESPONSE_BYTES}",
            response.len()
        ));
    }
    client.shutdown(Shutdown::Both).map_err(display_error)?;
    Ok(())
}

fn validate_rust_core_process_report(report: &CoreRunReport) -> Result<(), String> {
    let platform = report.platform();
    if !report.is_clean()
        || report.dispatcher().established() != 1
        || platform.sockets_created() != 1
        || platform.policy_calls() != 1
        || platform.sockets_protected() != 1
        || platform.sockets_bound() != 1
        || platform.connects_started() != 1
        || platform.connects_completed() != 1
        || platform.failures() != 0
        || report.vless_endpoints().len() != 1
    {
        return Err(format!("unexpected Rust Core process report: {report:?}"));
    }
    let endpoint = report.vless_endpoints()[0].report();
    if endpoint.sessions_aborted() != 0
        || endpoint.parent_workers_observed() != 1
        || endpoint.parent_workers_remaining() != 0
        || endpoint.worker_join_error().is_some()
        || endpoint.packet_ack_capability() != Some(VlessXhttpPacketAckCapability::Supported)
    {
        return Err(format!(
            "unexpected Rust Core process endpoint report: {endpoint:?}"
        ));
    }
    Ok(())
}

fn required_env_path(name: &str) -> Result<PathBuf, String> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("Rust Core client helper is missing {name}"))
}

fn required_env_socket_addr(name: &str) -> Result<SocketAddr, String> {
    std::env::var(name)
        .map_err(|_| format!("Rust Core client helper is missing {name}"))?
        .parse()
        .map_err(|error| format!("Rust Core client helper has invalid {name}: {error}"))
}

fn server_json(case: LegacyCase, listener_port: u16, target: SocketAddr) -> String {
    format!(
        r#"{{
            "inbounds":[{{
                "tag":"public-h2",
                "listen":"127.0.0.1",
                "port":{listener_port},
                "protocol":"vless",
                "settings":{{
                    "clients":[{{
                        "id":"{VLESS_UUID}",
                        "email":"interop@example.test",
                        "flow":"{}"
                    }}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "target":"{target}",
                        "serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{"protocol":"freedom","tag":"direct"}}],
            "routing":{{
                "domainStrategy":"AsIs",
                "rules":[{{
                    "type":"field",
                    "network":"tcp",
                    "outboundTag":"direct"
                }}]
            }}
        }}"#,
        case.flow, case.mode
    )
}

fn encrypted_mldsa65_server_json(
    case: LegacyCase,
    listener_port: u16,
    target: SocketAddr,
) -> String {
    let decryption = format!(
        "mlkem768x25519plus.random.60s.100-35-35.{}",
        test_vless_encryption_secret()
    );
    let seed = base64url_no_pad(&MLDSA65_SEED_BYTES);
    server_json(case, listener_port, target)
        .replacen(
            r#""decryption":"none""#,
            &format!(r#""decryption":"{decryption}""#),
            1,
        )
        .replacen(
            &format!(r#""shortIds":["{REALITY_SHORT_ID}"]"#),
            &format!(r#""shortIds":["{REALITY_SHORT_ID}"],"mldsa65Seed":"{seed}""#),
            1,
        )
}

fn configured_dns_server_json(
    case: LegacyCase,
    listener_port: u16,
    reality_target: SocketAddr,
    dns_server: SocketAddr,
) -> String {
    format!(
        r#"{{
            "inbounds":[{{
                "tag":"public-h2",
                "listen":"127.0.0.1",
                "port":{listener_port},
                "protocol":"vless",
                "settings":{{
                    "clients":[{{
                        "id":"{VLESS_UUID}",
                        "email":"r7m-dns-interop@example.test",
                        "flow":"{}"
                    }}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "target":"{reality_target}",
                        "serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom",
                "tag":"direct",
                "settings":{{"domainStrategy":"UseIPv4"}}
            }}],
            "routing":{{
                "domainStrategy":"IPOnDemand",
                "rules":[{{
                    "type":"field",
                    "network":"tcp",
                    "ip":["127.0.0.0/8"],
                    "outboundTag":"direct"
                }}]
            }},
            "dns":{{
                "queryStrategy":"UseIPv4",
                "servers":[{{
                    "address":"{}",
                    "port":{},
                    "queryStrategy":"UseIPv4",
                    "timeoutMs":1000
                }}]
            }}
        }}"#,
        case.flow,
        case.mode,
        dns_server.ip(),
        dns_server.port(),
    )
}

fn r7o_dns_bootstrap_server_json(
    case: LegacyCase,
    listener_port: u16,
    reality_target: SocketAddr,
    bootstrap_server: SocketAddr,
    domain_nameserver: SocketAddr,
) -> String {
    format!(
        r#"{{
            "inbounds":[{{
                "tag":"public-h2",
                "listen":"127.0.0.1",
                "port":{listener_port},
                "protocol":"vless",
                "settings":{{
                    "clients":[{{
                        "id":"{VLESS_UUID}",
                        "email":"r7o-dns-bootstrap-interop@example.test",
                        "flow":"{}"
                    }}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "target":"{reality_target}",
                        "serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom",
                "tag":"direct",
                "settings":{{"domainStrategy":"UseIPv4"}}
            }}],
            "routing":{{
                "domainStrategy":"IPOnDemand",
                "rules":[{{
                    "type":"field",
                    "network":"tcp",
                    "ip":["127.0.0.0/8"],
                    "outboundTag":"direct"
                }}]
            }},
            "dns":{{
                "queryStrategy":"UseIPv4",
                "servers":[
                    {{
                        "address":"{}",
                        "port":{},
                        "queryStrategy":"UseIPv4",
                        "timeoutMs":1000,
                        "domains":["full:{R7O_NAMESERVER_DOMAIN}"],
                        "skipFallback":true,
                        "finalQuery":true
                    }},
                    {{
                        "address":"{R7O_NAMESERVER_DOMAIN}",
                        "port":{},
                        "queryStrategy":"UseIPv4",
                        "timeoutMs":1000
                    }}
                ]
            }}
        }}"#,
        case.flow,
        case.mode,
        bootstrap_server.ip(),
        bootstrap_server.port(),
        domain_nameserver.port(),
    )
}

fn r7p_dns_tcp_bootstrap_server_json(
    case: LegacyCase,
    listener_port: u16,
    reality_target: SocketAddr,
    tcp_bootstrap_server: SocketAddr,
    domain_nameserver: SocketAddr,
) -> String {
    format!(
        r#"{{
            "inbounds":[{{
                "tag":"public-h2",
                "listen":"127.0.0.1",
                "port":{listener_port},
                "protocol":"vless",
                "settings":{{
                    "clients":[{{
                        "id":"{VLESS_UUID}",
                        "email":"r7p-dns-tcp-interop@example.test",
                        "flow":"{}"
                    }}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "target":"{reality_target}",
                        "serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom",
                "tag":"direct",
                "settings":{{"domainStrategy":"UseIPv4"}}
            }}],
            "routing":{{
                "domainStrategy":"IPOnDemand",
                "rules":[{{
                    "type":"field",
                    "network":"tcp",
                    "ip":["127.0.0.0/8"],
                    "outboundTag":"direct"
                }}]
            }},
            "dns":{{
                "queryStrategy":"UseIPv4",
                "servers":[
                    {{
                        "address":"tcp+local://{}:{}",
                        "queryStrategy":"UseIPv4",
                        "timeoutMs":1000,
                        "domains":["full:{R7P_NAMESERVER_DOMAIN}"],
                        "skipFallback":true,
                        "finalQuery":true
                    }},
                    {{
                        "address":"{R7P_NAMESERVER_DOMAIN}",
                        "port":{},
                        "queryStrategy":"UseIPv4",
                        "timeoutMs":1000
                    }}
                ]
            }}
        }}"#,
        case.flow,
        case.mode,
        tcp_bootstrap_server.ip(),
        tcp_bootstrap_server.port(),
        domain_nameserver.port(),
    )
}

fn r7n_dns_policy_json(case: R7nDnsCase, dns_servers: &[SocketAddr]) -> String {
    let [first, second] = dns_servers else {
        panic!("R7N DNS policy fixture must expose exactly two servers");
    };
    match case.scenario {
        R7nDnsScenario::DomainsSelect => format!(
            r#"{{
                "queryStrategy":"UseIPv4",
                "servers":[
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":1000}},
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":1000,
                      "domains":["full:{}"]}}
                ]
            }}"#,
            first.ip(),
            first.port(),
            second.ip(),
            second.port(),
            case.target_domain,
        ),
        R7nDnsScenario::ExpectedUnexpectedFallback => format!(
            r#"{{
                "queryStrategy":"UseIPv4",
                "servers":[
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":1000,
                      "expectedIPs":["127.0.0.0/8"],
                      "unexpectedIPs":["127.0.0.0/8"]}},
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":1000}}
                ]
            }}"#,
            first.ip(),
            first.port(),
            second.ip(),
            second.port(),
        ),
        R7nDnsScenario::ParallelPolicyGroup => format!(
            r#"{{
                "queryStrategy":"UseIPv4",
                "enableParallelQuery":true,
                "servers":[
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":5000}},
                    {{"address":"{}","port":{},"queryStrategy":"UseIPv4","timeoutMs":5000}}
                ]
            }}"#,
            first.ip(),
            first.port(),
            second.ip(),
            second.port(),
        ),
    }
}

fn r7n_dns_policy_server_json(
    case: R7nDnsCase,
    listener_port: u16,
    reality_target: SocketAddr,
    dns_servers: &[SocketAddr],
) -> String {
    let dns = r7n_dns_policy_json(case, dns_servers);
    let transport_case = case.legacy();
    format!(
        r#"{{
            "inbounds":[{{
                "tag":"public-h2",
                "listen":"127.0.0.1",
                "port":{listener_port},
                "protocol":"vless",
                "settings":{{
                    "clients":[{{
                        "id":"{VLESS_UUID}",
                        "email":"r7n-dns-policy-interop@example.test",
                        "flow":"{}"
                    }}],
                    "decryption":"none"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "target":"{reality_target}",
                        "serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20
                    }}
                }}
            }}],
            "outbounds":[{{
                "protocol":"freedom",
                "tag":"direct",
                "settings":{{"domainStrategy":"UseIPv4"}}
            }}],
            "routing":{{
                "domainStrategy":"AsIs",
                "rules":[{{
                    "type":"field",
                    "network":"tcp",
                    "outboundTag":"direct"
                }}]
            }},
            "dns":{dns}
        }}"#,
        transport_case.flow, transport_case.mode,
    )
}

fn client_json(
    case: LegacyCase,
    local_port: u16,
    target: SocketAddr,
    rust_endpoint: SocketAddr,
    public_key: [u8; 32],
) -> String {
    let xmux = if case.mode == "packet-up" {
        r#", "xmux":{"maxConnections":1,"hMaxRequestTimes":20}"#
    } else {
        ""
    };
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "tag":"fixture-in",
                "listen":"127.0.0.1",
                "port":{local_port},
                "protocol":"dokodemo-door",
                "settings":{{
                    "address":"{}",
                    "port":{},
                    "network":"tcp"
                }}
            }}],
            "outbounds":[{{
                "tag":"rust-r7l",
                "protocol":"vless",
                "settings":{{
                    "address":"{}",
                    "port":{},
                    "id":"{VLESS_UUID}",
                    "encryption":"none",
                    "flow":"{}"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "fingerprint":"hellochrome_133",
                        "serverName":"{SERVER_NAME}",
                        "publicKey":"{}",
                        "shortId":"{REALITY_SHORT_ID}",
                        "spiderX":"/"
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMinPostsIntervalMs":1{xmux}
                    }}
                }}
            }}]
        }}"#,
        target.ip(),
        target.port(),
        rust_endpoint.ip(),
        rust_endpoint.port(),
        case.flow,
        base64url_no_pad(&public_key),
        case.mode,
    )
}

fn encrypted_mldsa65_client_json(
    case: LegacyCase,
    local_port: u16,
    target: SocketAddr,
    rust_endpoint: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: &[u8],
) -> String {
    let encryption = format!(
        "mlkem768x25519plus.random.0rtt.100-35-35.{}",
        test_vless_encryption_public()
    );
    let verify = base64url_no_pad(mldsa65_verify_key);
    client_json(case, local_port, target, rust_endpoint, public_key)
        .replacen(
            r#""encryption":"none""#,
            &format!(r#""encryption":"{encryption}""#),
            1,
        )
        .replacen(
            &format!(r#""shortId":"{REALITY_SHORT_ID}","#),
            &format!(r#""shortId":"{REALITY_SHORT_ID}","mldsa65Verify":"{verify}","#),
            1,
        )
}

fn rust_core_encrypted_mldsa65_client_json(
    case: LegacyCase,
    local: SocketAddr,
    rust_endpoint: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: &[u8],
) -> String {
    let encryption = format!(
        "mlkem768x25519plus.random.0rtt.100-35-35.{}",
        test_vless_encryption_public()
    );
    let verify = base64url_no_pad(mldsa65_verify_key);
    format!(
        r#"{{
            "inbounds":[{{
                "protocol":"socks",
                "tag":"local",
                "listen":"{}",
                "port":{},
                "settings":{{}}
            }}],
            "outbounds":[{{
                "tag":"rust-rust-secure",
                "protocol":"vless",
                "settings":{{
                    "address":"{}",
                    "port":{},
                    "id":"{VLESS_UUID}",
                    "encryption":"{encryption}",
                    "flow":"{}"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "fingerprint":"chrome",
                        "serverName":"{SERVER_NAME}",
                        "publicKey":"{}",
                        "shortId":"{REALITY_SHORT_ID}",
                        "mldsa65Verify":"{verify}"
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMaxBufferedPosts":8,
                        "scStreamUpServerSecs":20,
                        "scMinPostsIntervalMs":1,
                        "xmux":{{"maxConnections":1,"hMaxRequestTimes":20}}
                    }}
                }}
            }}]
        }}"#,
        local.ip(),
        local.port(),
        rust_endpoint.ip(),
        rust_endpoint.port(),
        case.flow,
        base64url_no_pad(&public_key),
        case.mode,
    )
}

fn test_vless_encryption_secret() -> String {
    base64url_no_pad(&VLESS_ENCRYPTION_SECRET_BYTES)
}

fn test_vless_encryption_public() -> String {
    let public = x25519_public_key(&VLESS_ENCRYPTION_SECRET_BYTES)
        .expect("the fixed process-test X25519 secret is valid");
    base64url_no_pad(&public)
}

fn configured_dns_client_json(
    case: LegacyCase,
    local_port: u16,
    target_domain: &str,
    target_port: u16,
    rust_endpoint: SocketAddr,
    public_key: [u8; 32],
) -> String {
    format!(
        r#"{{
            "log":{{"loglevel":"warning"}},
            "inbounds":[{{
                "tag":"fixture-in",
                "listen":"127.0.0.1",
                "port":{local_port},
                "protocol":"dokodemo-door",
                "settings":{{
                    "address":"{target_domain}",
                    "port":{target_port},
                    "network":"tcp"
                }}
            }}],
            "outbounds":[{{
                "tag":"rust-r7m",
                "protocol":"vless",
                "settings":{{
                    "address":"{}",
                    "port":{},
                    "id":"{VLESS_UUID}",
                    "encryption":"none",
                    "flow":"{}"
                }},
                "streamSettings":{{
                    "network":"xhttp",
                    "security":"reality",
                    "realitySettings":{{
                        "fingerprint":"hellochrome_133",
                        "serverName":"{SERVER_NAME}",
                        "publicKey":"{}",
                        "shortId":"{REALITY_SHORT_ID}",
                        "spiderX":"/"
                    }},
                    "xhttpSettings":{{
                        "host":"{SERVER_NAME}",
                        "path":"/xhttp/",
                        "mode":"{}",
                        "xPaddingBytes":100,
                        "scMaxEachPostBytes":4096,
                        "scMinPostsIntervalMs":1
                    }}
                }}
            }}]
        }}"#,
        rust_endpoint.ip(),
        rust_endpoint.port(),
        case.flow,
        base64url_no_pad(&public_key),
        case.mode,
    )
}

fn validate_configured_dns_query(query: &[u8], expected_domain: &str) -> Result<(), String> {
    if query.len() < 17 {
        return Err(format!(
            "DNS fixture received a {}-byte query, expected at least 17",
            query.len()
        ));
    }
    let read_u16 = |offset: usize| u16::from_be_bytes([query[offset], query[offset + 1]]);
    let flags = read_u16(2);
    if flags != 0x0100
        || read_u16(4) != 1
        || read_u16(6) != 0
        || read_u16(8) != 0
        || read_u16(10) != 0
    {
        return Err("DNS fixture received an unexpected header".to_owned());
    }
    let mut cursor = 12_usize;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(
            *query
                .get(cursor)
                .ok_or_else(|| "DNS query name was truncated".to_owned())?,
        );
        cursor += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return Err("DNS fixture rejects compressed or oversized query labels".to_owned());
        }
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= query.len())
            .ok_or_else(|| "DNS query label was truncated".to_owned())?;
        let label = std::str::from_utf8(&query[cursor..end])
            .map_err(|_| "DNS query label was not ASCII/UTF-8".to_owned())?;
        labels.push(label);
        cursor = end;
    }
    if cursor.checked_add(4) != Some(query.len()) {
        return Err("DNS fixture received trailing query data".to_owned());
    }
    let domain = labels.join(".");
    if domain != expected_domain {
        return Err(format!(
            "DNS fixture received domain {domain:?}, expected {expected_domain:?}"
        ));
    }
    if read_u16(cursor) != 1 || read_u16(cursor + 2) != 1 {
        return Err("DNS fixture expected exactly one IN A question".to_owned());
    }
    Ok(())
}

fn configured_dns_answer(query: &[u8], answer: [u8; 4]) -> Vec<u8> {
    configured_dns_answers(query, &[answer])
}

fn configured_dns_answers(query: &[u8], answers: &[[u8; 4]]) -> Vec<u8> {
    let answer_count = u16::try_from(answers.len()).expect("DNS fixture answer count fits u16");
    let mut response = Vec::with_capacity(query.len() + 16 * answers.len());
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&answer_count.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    for answer in answers {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(answer);
    }
    response
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | second.unwrap_or(0) >> 4)],
        ));
        if let Some(second) = second {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | third.unwrap_or(0) >> 6)],
            ));
        }
        if let Some(third) = third {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
}

fn redacted_config_sha256(config: &str) -> String {
    let redacted = config
        .replace(VLESS_UUID, "<redacted-test-uuid>")
        .replace(REALITY_SHORT_ID, "<redacted-test-short-id>")
        .replace(REALITY_PRIVATE_KEY_BASE64URL, "<redacted-test-key>")
        .replace(
            &test_vless_encryption_secret(),
            "<redacted-test-vless-encryption-secret>",
        )
        .replace(
            &base64url_no_pad(&MLDSA65_SEED_BYTES),
            "<redacted-test-mldsa65-seed>",
        );
    hex_encode(digest(&SHA256, redacted.as_bytes()).as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(TABLE[usize::from(byte >> 4)]));
        output.push(char::from(TABLE[usize::from(byte & 0x0f)]));
    }
    output
}

fn loopback_listener() -> Result<(TcpListener, SocketAddr), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(display_error)?;
    let address = listener.local_addr().map_err(display_error)?;
    Ok((listener, address))
}

fn unused_port() -> Result<u16, String> {
    let (listener, address) = loopback_listener()?;
    drop(listener);
    Ok(address.port())
}

fn assert_tcp_listener_released(address: SocketAddr, name: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match TcpListener::bind(address) {
            Ok(listener) => {
                drop(listener);
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) && Instant::now() < deadline => {}
            Err(error) => {
                return Err(format!(
                    "{name} listener at {address} was not rebindable after owner join: {error}"
                ));
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("weneed-runtime lives under workspace/crates")
        .to_path_buf()
}

fn configure_child_process(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    #[cfg(target_os = "linux")]
    let _ = command;
}

fn audit_root() -> PathBuf {
    workspace_root().join(".audit/r7l/interop")
}

fn r7m_audit_root() -> PathBuf {
    workspace_root().join(".audit/r7m/interop")
}

fn r7n_audit_root() -> PathBuf {
    workspace_root().join(".audit/r7n/interop")
}

fn r7o_audit_root() -> PathBuf {
    workspace_root().join(".audit/r7o/interop")
}

fn r7p_audit_root() -> PathBuf {
    workspace_root().join(".audit/r7p/interop")
}

fn v9d_binary() -> Result<PathBuf, String> {
    let path = std::env::var_os("XRAY_V9D_BIN").map_or_else(
        || audit_root().join("bin").join(V9D_BINARY_NAME),
        PathBuf::from,
    );
    if !path.is_file() {
        return Err(format!(
            "frozen V9D binary is missing at {}; build commit 5fcc711d into .audit/r7l/interop/bin first",
            path.display()
        ));
    }
    Ok(path)
}

fn final_v27_binary() -> Result<PathBuf, String> {
    let path = std::env::var_os("XRAY_FINAL_V27_BIN").map_or_else(
        || audit_root().join("bin").join(FINAL_V27_BINARY_NAME),
        PathBuf::from,
    );
    let bytes = fs::read(&path).map_err(|error| {
        format!(
            "reading frozen Final-v27 binary {}: {error}",
            path.display()
        )
    })?;
    let actual = hex_encode(digest(&SHA256, &bytes).as_ref());
    if actual != FINAL_V27_SHA256 {
        return Err(format!(
            "Final-v27 binary identity mismatch at {}: got {actual}, expected {FINAL_V27_SHA256}",
            path.display()
        ));
    }
    Ok(path)
}

fn verify_frozen_v9d_binary(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|error| {
        format!(
            "reading frozen V9D binary identity from {}: {error}",
            path.display()
        )
    })?;
    let actual = hex_encode(digest(&SHA256, &bytes).as_ref());
    if !PINNED_V9D_SHA256.contains(&actual.as_str()) {
        return Err(format!(
            "frozen V9D binary identity mismatch at {}: got {actual}, expected one of [{}]",
            path.display(),
            PINNED_V9D_SHA256.join(", ")
        ));
    }
    Ok(actual)
}

fn v9d_peer_binary() -> Result<PathBuf, String> {
    let path = std::env::var_os("XRAY_V9D_PEER_BIN").map_or_else(
        || audit_root().join("bin").join(V9D_PEER_BINARY_NAME),
        PathBuf::from,
    );
    if !path.is_file() {
        return Err(format!(
            "frozen V9D overlay peer is missing at {}; build the recorded Go overlay at commit 5fcc711d first",
            path.display()
        ));
    }
    Ok(path)
}

fn overlay_peer_log(case: LegacyCase) -> PathBuf {
    audit_root()
        .join("logs")
        .join(format!("{}.overlay-peer.log", case.name))
}

fn create_log(path: &Path) -> Result<File, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(display_error)?;
    }
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(display_error)
}

fn redacted_log_tail(path: &Path) -> String {
    let mut text =
        fs::read_to_string(path).unwrap_or_else(|error| format!("<log read failed: {error}>"));
    if text.len() > 4_096 {
        let mut start = text.len() - 4_096;
        while !text.is_char_boundary(start) {
            start += 1;
        }
        text = text[start..].to_owned();
    }
    text.replace(VLESS_UUID, "<redacted-test-uuid>")
        .replace(REALITY_SHORT_ID, "<redacted-test-short-id>")
        .replace(REALITY_PRIVATE_KEY_BASE64URL, "<redacted-test-key>")
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[test]
#[ignore = "requires frozen Final-v27 Go process; original H2 inbox retaining qualification"]
fn final_v27_client_h2_original_full_inbox_consumption_recovers_under_original_budget() {
    if let Err(error) =
        run_final_v27_client_packet_up_case_scoped(FINAL_V27_RETAINING_CLIENT_CASE, false, true)
    {
        panic!("{} failed: {error}", FINAL_V27_RETAINING_CLIENT_CASE.name);
    }
}
