// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{RealityTargetPlan, parse_core_config_json};
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError,
    ResolveQuery, Resolver,
};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfigDrivenNetworkBuildFailure, ConfigDrivenNetworkDependencies,
    ConfigDrivenRealityH2Policy, ConfigDrivenRealityH2Runtime, ConfigDrivenResolver,
    ConfigDrivenTcpDialer, CoreHostPolicy, CoreInstanceBuilder, CoreSocksExecutionMode,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    RealityClientDeadlinePolicy, RealityServerExecutionLimits, RealityXhttpH2EndpointPolicy,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy, VlessXhttpClientEndpointPolicy,
};

use super::common::{
    self, CAPACITY, Context, Control, IO, NAME, POLL, PhaseCommand, ROUND_LIMIT, SHORT_ID,
    Scenario, Summary, UUID, emit, fail,
};

// Synthetic, already registered test identity from v9d_config_driven_interop.rs.
// Never substitute production secrets, and never emit this field.
const TEST_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const CERT: &[u8] = include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");

#[derive(Clone, Default)]
struct NoDns {
    calls: Arc<AtomicUsize>,
}
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Err(ResolveError::failed("H2 fixture only permits literal IPv4"))
    }
}
impl ConfigDrivenResolver for NoDns {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {}
}

struct ExactDialer {
    address: SocketAddr,
    stop: CancellationToken,
    calls: Arc<AtomicUsize>,
    platform: PlatformNetwork,
    round_deadline: Instant,
}
impl Dialer for ExactDialer {
    type Connection = TcpStream;
    fn dial(&self, destination: &Destination) -> Result<TcpStream, DialError> {
        if self.stop.is_cancelled()
            || destination.network() != Network::Tcp
            || destination.host() != &Host::Ip(self.address.ip())
            || destination.port() != self.address.port()
        {
            return Err(DialError::new("target rejected or dialer cancelled"));
        }
        self.calls.fetch_add(1, Ordering::AcqRel);
        // The fixture's existing I/O and fixed round watchdogs bound this one
        // socket attempt. POLL controls cancellation checks, not total dial
        // time; a temporarily pending loopback connect is never re-dialed.
        let deadline = (Instant::now() + IO).min(self.round_deadline);
        let socket = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                self.address,
                None,
                deadline,
                POLL,
                &self.stop,
            )
            .map_err(|error| DialError::new(error.to_string()))?;
        // Preserve the old std::net::TcpStream connect default for this
        // target fixture; PlatformNetwork finalization enables TCP_NODELAY.
        socket
            .set_nodelay(false)
            .map_err(|error| DialError::new(error.to_string()))?;
        Ok(socket)
    }
}
impl ConfigDrivenTcpDialer for ExactDialer {
    fn cancellation_bound(&self) -> Duration {
        Duration::from_millis(100)
    }
    fn cancel(&self) {
        self.stop.cancel();
    }
}

fn client_policy() -> io::Result<CoreHostPolicy> {
    // Existing v9d_config_driven_interop::rust_core_process_policy, changing
    // only both admitted capacities to the Goal's common 2048.
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), POLL).map_err(fail)?;
    let session = SocksSessionPolicy::new(handshake, IO, POLL).map_err(fail)?;
    let listener =
        SocksListenerPolicy::new(CAPACITY, CAPACITY, POLL, Duration::from_secs(5), session)
            .map_err(fail)?;
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(8)).map_err(fail)
}

fn client_security() -> io::Result<CoreVlessClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(fail)?;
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
    Ok(CoreVlessClientConfig::new(
        policy,
        [26, 6, 27],
        provider,
        verifier,
    ))
}

fn await_drain_until(control: &Control, deadline: Instant) -> bool {
    while !control.drain.is_cancelled() && !control.abort.is_cancelled() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL);
    }
    !control.abort.is_cancelled()
}

static NEXT_CORE_GENERATION: AtomicUsize = AtomicUsize::new(1);

fn client_xmux(mode: &str) -> (String, String) {
    if mode == "packet-up" {
        (
            r#", "xmux":{"hMaxRequestTimes":1000000}"#.to_string(),
            "hMaxRequestTimes1000000_other_original_defaults".to_string(),
        )
    } else {
        // Packet uses the approved shared request budget. Stream modes now
        // honor the two topology fields client-side (stream xmux batch,
        // fidelity in qualification variants; omission exercises the
        // automatic rand(32,64)/3 policy.
        match std::env::var("H2_BENCH_STREAM_XMUX_JSON") {
            Ok(json) if !json.is_empty() => {
                let label: String = json
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                    .collect();
                (format!(r#", "xmux":{json}"#), format!("explicit_{label}"))
            }
            _ => (
                String::new(),
                "omitted_auto_rand32to64_connections3".to_string(),
            ),
        }
    }
}

fn validate_test_public_key(public_key: &str) -> io::Result<()> {
    if public_key.len() != 43
        || !public_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(fail("invalid test public key encoding"));
    }
    Ok(())
}

fn client_config_json(
    mode: &str,
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
    xmux_json: &str,
) -> String {
    format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"h2-socks","listen":"127.0.0.1","port":{},"settings":{{"auth":"noauth","udp":false}}}}],"outbounds":[{{"protocol":"vless","tag":"h2-reality","settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"fingerprint":"hellochrome_133","serverName":"{NAME}","publicKey":"{public_key}","shortId":"{SHORT_ID}","spiderX":"/"}},"xhttpSettings":{{"host":"{NAME}","path":"/xhttp/","mode":"{mode}","xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20{xmux_json}}}}}}}]}}"#,
        socks.port(),
        server.ip(),
        server.port()
    )
}

fn emit_client_prepared(
    context: &Context,
    json: &str,
    xmux_label: &str,
    prepared_after_owner_us: u128,
) {
    emit(
        context,
        "STAGE",
        &format!(
            "stage=prepared|time_origin=client_round_owner_entry|prepared_after_owner_us={prepared_after_owner_us}|config_sha256={}|active_capacity={CAPACITY}|handshake_capacity={CAPACITY}|socks_handshake_ms=3000|establish_ms=15000|reality_total_ms=10000|tcp_ms=3000|tls_ms=7000|h2_header_ms=8000|endpoint_join_ms=5000|listener_shutdown_ms=5000|core_shutdown_ms=8000|poll_ms=10|xmux={xmux_label}|h2_settings=original_unchanged",
            common::hash(json.as_bytes())
        ),
    );
}

struct ClientWaitOwner<'a> {
    core_control: &'a weneed_runtime::CoreControl,
    native_control: Option<&'a weneed_runtime::CoreControl>,
    socks: SocketAddr,
    core_generation: usize,
    client_owner_started: Instant,
}

fn await_client_drain(
    context: &Context,
    control: &Control,
    owner: &ClientWaitOwner<'_>,
    collected: &mut NativeRecordAccumulator,
    deadline: Instant,
) -> bool {
    let ClientWaitOwner {
        core_control, native_control, socks, core_generation, client_owner_started,
    } = *owner;
    let mut orderly = true;
    let mut pending_checkpoint: Option<(usize, usize, Instant)> = None;
    let mut next_checkpoint = 0;
    while !control.drain.is_cancelled() && !control.abort.is_cancelled() {
        if let Some(native_control) = native_control {
            collected.drain(context, native_control);
        } else {
            #[cfg(feature = "experimental-h2-async")]
            collected.drain_sync(context, core_control);
            #[cfg(not(feature = "experimental-h2-async"))]
            NativeRecordAccumulator::drain_sync(context, core_control);
        }
        if context.config.scenario != Scenario::Ordinary {
            if pending_checkpoint.is_none()
                && let Some(command) = control.take_command()
            {
                    match command {
                        PhaseCommand::Checkpoint { id, completed } if id == next_checkpoint => {
                            pending_checkpoint = Some((id, completed, Instant::now()));
                            next_checkpoint += 1;
                        }
                        _ => {
                            emit(
                                context,
                                "ERROR",
                                "stage=client_checkpoint|detail=invalid_command_order",
                            );
                            orderly = false;
                            break;
                        }
                    }
            }
            if let Some((id, expected, started)) = pending_checkpoint {
                let (population_clean, fields) =
                    checkpoint_population(context, core_control, collected, expected);
                let status = core_control.status();
                let running = status.state() == weneed_runtime::CoreLifecycleState::Running
                    && !status.shutdown_requested()
                    && !status.terminal_report_available();
                let clean = population_clean && running;
                if clean || started.elapsed() >= Duration::from_secs(8) || !running {
                    control.complete_command();
                    pending_checkpoint = None;
                    emit(
                        context,
                        "CHECKPOINT",
                        &format!(
                            "id={id}|expected_completed={expected}|clean={clean}|core_running={running}|core_generation={core_generation}|socks={socks}|since_owner_start_us={}|observation_us={}|{fields}",
                            client_owner_started.elapsed().as_micros(),
                            started.elapsed().as_micros()
                        ),
                    );
                    if !clean {
                        orderly = false;
                        break;
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            orderly = false;
            break;
        }
        thread::sleep(POLL);
    }
    orderly &= !control.abort.is_cancelled();
    orderly
}

#[cfg(feature = "experimental-h2-async")]
fn emit_sync_error_observations(context: &Context) {
    if weneed_runtime::h2_diag_observe::enabled() {
        for line in weneed_runtime::h2_diag_observe::report_lines() {
            emit(context, "DIAG_OBSERVE", &line);
        }
    }
}

fn sync_client_summary(
    context: &Context,
    core_control: &weneed_runtime::CoreControl,
    #[cfg(feature = "experimental-h2-async")]
    collected: &mut NativeRecordAccumulator,
    #[cfg(not(feature = "experimental-h2-async"))]
    _collected: &mut NativeRecordAccumulator,
    report: &weneed_runtime::CoreRunReport,
    orderly: bool,
    resolver_calls: &AtomicUsize,
) -> Summary {
    #[cfg(feature = "experimental-h2-async")]
    collected.drain_sync(context, core_control);
    #[cfg(not(feature = "experimental-h2-async"))]
    NativeRecordAccumulator::drain_sync(context, core_control);
    #[cfg(feature = "experimental-h2-async")]
    let sync_records_clean = collected.sync_complete(context, core_control);
    #[cfg(not(feature = "experimental-h2-async"))]
    let sync_records_clean = NativeRecordAccumulator::sync_complete(context, core_control);
    #[cfg(feature = "experimental-h2-async")]
    emit_sync_error_observations(context);
    for endpoint in report.vless_endpoints() {
        emit_h2_numeric(
            context,
            &endpoint.report().h2_numeric(),
            endpoint.report().xmux_numeric(),
        );
    }
    let expected = context.config.sessions();
    let endpoint_clean = report.vless_endpoints().len() == 1
        && report.vless_endpoints().iter().all(|endpoint| {
            let report = endpoint.report();
            report.sessions_aborted() == 0
                && report.parent_workers_remaining() == 0
                && report.worker_join_error().is_none()
        });
    emit(
        context,
        "CORE",
        &format!(
            "report_kind=sync|execution_mode=Sync|clean={}|resolver_calls={}|established={}|shutdown_us={}|parent_workers_observed={}|parent_workers_remaining={}|endpoint_clean={endpoint_clean}|h2_numeric={:?}|xmux_numeric={:?}|report={}",
            report.is_clean(),
            resolver_calls.load(Ordering::Acquire),
            report.dispatcher().established(),
            report.shutdown_duration().as_micros(),
            report
                .vless_endpoints()
                .iter()
                .map(|endpoint| endpoint.report().parent_workers_observed())
                .sum::<usize>(),
            report
                .vless_endpoints()
                .iter()
                .map(|endpoint| endpoint.report().parent_workers_remaining())
                .sum::<usize>(),
            report
                .vless_endpoints()
                .iter()
                .map(|e| e.report().h2_numeric())
                .collect::<Vec<_>>(),
            report
                .vless_endpoints()
                .iter()
                .map(|e| e.report().xmux_numeric())
                .collect::<Vec<_>>(),
            common::field(&format!("{report:?}"))
        ),
    );
    let completed = report
        .listeners()
        .iter()
        .map(|listener| listener.report().report().completed())
        .sum();
    let accepted = report
        .listeners()
        .iter()
        .map(|listener| listener.report().report().accepted())
        .sum();
    let listener_clean = report.listeners().len() == 1
        && report.listeners().iter().all(|listener| {
            let run = listener.report();
            let counts = run.report();
            !run.shutdown_bound_exceeded()
                && counts.failed() == 0
                && counts.panicked() == 0
                && counts.blocked() == 0
                && counts.cancelled() == 0
                && counts.pending() == 0
                && counts.active() == 0
                && counts.workers_started() == counts.completed()
                && counts.workers_joined() == counts.completed()
        });
    let clean = orderly
        && sync_records_clean
        && report.is_clean()
        && endpoint_clean
        && listener_clean
        && completed == expected
        && accepted == expected
        && report.dispatcher().established() == expected
        && resolver_calls.load(Ordering::Acquire) == 0;
    Summary {
        expected,
        accepted,
        completed,
        failed: usize::from(!clean),
        joined: completed,
        clean,
        ..Summary::default()
    }
}

fn emit_native_failure_boundary(
    context: &Context,
    report: &weneed_runtime::CoreRunReport,
    collected: &NativeRecordAccumulator,
) {
    emit(
        context,
        "CORE_FAILURE_BOUNDARY",
        &format!(
            "report={}|collected_records={}|unique_ids={}|records_clean={}|up_bytes={}|down_bytes={}",
            common::field(&format!("{report:?}")),
            collected.records,
            collected.unique_ids,
            collected.clean,
            collected.up_bytes,
            collected.down_bytes,
        ),
    );
}

pub fn client(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<String, String>>,
) -> io::Result<Summary> {
    let client_owner_started = Instant::now();
    emit(
        context,
        "STAGE",
        "stage=prepare_begin|entry=corehost_socks_reality_h2",
    );
    let server = context.address("server")?;
    let public_key = context.value("public_key")?;
    validate_test_public_key(public_key)?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let mode = &context.config.mode;
    let (xmux_json, xmux_label) = client_xmux(mode);
    let json = client_config_json(mode, socks, server, public_key, &xmux_json);
    let resolver = NoDns::default();
    let resolver_calls = Arc::clone(&resolver.calls);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let execution_mode = match context.config.client_mode.as_str() {
        "sync" => CoreSocksExecutionMode::Sync,
        "native" => CoreSocksExecutionMode::NativeH2Experimental,
        _ => return Err(fail("invalid validated H2 client mode")),
    };
    let plan = CoreInstanceBuilder::new(
        parse_core_config_json(&json).map_err(fail)?,
        resolver,
        FirstAddress,
        platform,
        client_policy()?,
    )
    .with_vless_client(client_security()?)
    .with_socks_execution_mode(execution_mode)
    .prepare()
    .map_err(fail)?;
    let prepared_after_owner_us = client_owner_started.elapsed().as_micros();
    emit_client_prepared(context, &json, &xmux_label, prepared_after_owner_us);
    drop(reservation);
    let core_start_invoked = Instant::now();
    let core = plan.start().map_err(fail)?;
    let core_start_call_us = core_start_invoked.elapsed().as_micros();
    let core_control = core.control();
    #[cfg(feature = "experimental-h2-async")]
    if context.config.client_mode == "sync" {
        core_control.enable_sync_socks_session_observation(0)?;
    }
    let native_control = (context.config.client_mode == "native").then(|| core_control.clone());
    let core_generation = NEXT_CORE_GENERATION.fetch_add(1, Ordering::Relaxed);
    ready.send(Ok(format!("address={socks}|core_generation={core_generation}|core_started_after_owner_us={}|core_start_call_us={core_start_call_us}|lifecycle=Running", client_owner_started.elapsed().as_micros()))).map_err(fail)?;
    // The existing fixed round owner drains Q2 while waiting for DRAIN.
    // No additional worker, enlarged queue, or historical full-record Vec.
    let mut collected = NativeRecordAccumulator::new(context.config.sessions());
    let deadline = Instant::now() + ROUND_LIMIT;
    let orderly = await_client_drain(
        context, control,
        &ClientWaitOwner {
            core_control: &core_control, native_control: native_control.as_ref(),
            socks, core_generation, client_owner_started,
        },
        &mut collected, deadline,
    );
    emit(context, "STAGE", "stage=core_shutdown_begin");
    let report = core.shutdown().map_err(fail)?;
    if report.socks_execution_mode() != execution_mode {
        return Err(fail(
            "Core execution mode differs from the requested client mode",
        ));
    }
    if let Some(native_control) = native_control {
        let summary = native_client_summary(
            context,
            &native_control,
            &mut collected,
            &report,
            orderly,
            resolver_calls.load(Ordering::Acquire),
        );
        if !summary.as_ref().is_ok_and(|summary| summary.clean) {
            emit_native_failure_boundary(context, &report, &collected);
        }
        return summary;
    }
    Ok(sync_client_summary(context, &core_control, &mut collected, &report, orderly, &resolver_calls))
}

// P01 has at most 5 * C1000 sessions per independent round.
// This bitmap never grows based on received IDs and stores no session reports.
const MAX_ROUND_SESSIONS: usize = 5000;
struct NativeRecordAccumulator {
    #[cfg(feature = "experimental-h2-async")]
    ids: [u64; MAX_ROUND_SESSIONS.div_ceil(64)],
    #[cfg(not(feature = "experimental-h2-async"))]
    _ids_storage: [u64; MAX_ROUND_SESSIONS.div_ceil(64)],
    #[cfg(feature = "experimental-h2-async")]
    expected: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _expected_storage: usize,
    unique_ids: usize,
    records: usize,
    clean: bool,
    up_bytes: u64,
    down_bytes: u64,
    #[cfg(feature = "experimental-h2-async")]
    batches: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _batches_storage: usize,
    #[cfg(feature = "experimental-h2-async")]
    batch_len_peak: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _batch_len_peak_storage: usize,
    #[cfg(feature = "experimental-h2-async")]
    batch_capacity_peak: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _batch_capacity_peak_storage: usize,
    #[cfg(feature = "experimental-h2-async")]
    batch_capacity_bytes_peak: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _batch_capacity_bytes_peak_storage: usize,
    #[cfg(feature = "experimental-h2-async")]
    batch_string_capacity_bytes_peak: usize,
    #[cfg(not(feature = "experimental-h2-async"))]
    _batch_string_capacity_bytes_peak_storage: usize,
}
impl NativeRecordAccumulator {
    #[cfg(not(feature = "experimental-h2-async"))]
    fn drain_sync(_context: &Context, _control: &weneed_runtime::CoreControl) {}
    #[cfg(not(feature = "experimental-h2-async"))]
    fn sync_complete(context: &Context, _control: &weneed_runtime::CoreControl) -> bool {
        emit(
            context,
            "SYNC_BOUNDARY",
            "availability=not_exposed|reason=experimental_h2_feature_disabled",
        );
        true
    }
    #[cfg(feature = "experimental-h2-async")]
    fn drain_sync(&mut self, context: &Context, control: &weneed_runtime::CoreControl) {
        let Some(records) = control.drain_sync_socks_sessions(0) else {
            self.clean = false;
            return;
        };
        if records.is_empty() {
            return;
        }
        self.batches += 1;
        self.batch_len_peak = self.batch_len_peak.max(records.len());
        self.batch_capacity_peak = self.batch_capacity_peak.max(records.capacity());
        self.batch_capacity_bytes_peak = self
            .batch_capacity_bytes_peak
            .max(records.capacity() * std::mem::size_of::<weneed_runtime::SyncSocksSessionRecord>());
        for record in records {
            self.records += 1;
            let identity_clean = self.insert_id(record.id) && record.inbound_index == 0;
            let t = record.timings;
            let record_clean = identity_clean
                && !record.panicked
                && record.result == Some(Ok(weneed_runtime::SocksSessionTermination::EndOfStream))
                && t.is_some_and(|t| {
                    t.handshake_finished.is_some()
                        && t.connect_reply.is_some()
                        && t.session_finished.is_some()
                });
            self.clean &= record_clean;
            let field = |value: Option<Duration>| {
                value.map_or_else(|| "not_observed".to_owned(), |v| v.as_micros().to_string())
            };
            emit(
                context,
                "SYNC_SESSION",
                &format!(
                    "record_id={}|record_clean={record_clean}|socks_peer={}|time_origin=sync_listener_admission|termination={:?}|panicked={}|handshake_finished_us={}|connect_reply_us={}|session_finished_us={}|sync_dispatch_finished_us={}|sync_relay_returned_us={}|method_reply_us=not_exposed|upload_ready_us=not_exposed|first_upload_submitted_us=not_exposed|first_upload_us=not_exposed|first_upload_exact_acked_us={}|first_download_us=not_exposed|upload_eof_us=not_exposed|downlink_eof_us=not_exposed|relay_finished_us=not_exposed|close_finished_us=not_exposed|close_duration_us=not_exposed|pipeline_bytes=not_exposed|up_bytes=not_exposed|down_bytes=not_exposed",
                    record.id,
                    record.peer_addr,
                    record.result,
                    record.panicked,
                    field(t.and_then(|t| t.handshake_finished)),
                    field(t.and_then(|t| t.connect_reply)),
                    field(t.and_then(|t| t.session_finished)),
                    field(t.and_then(|t| t.dispatch_finished)),
                    field(t.and_then(|t| t.relay_returned)),
                    if context.config.mode == "packet-up" {
                        "not_exposed"
                    } else {
                        "N/A"
                    }
                ),
            );
        }
    }
    #[cfg(feature = "experimental-h2-async")]
    fn sync_complete(&self, context: &Context, control: &weneed_runtime::CoreControl) -> bool {
        let Some(s) = control.sync_socks_session_observation_snapshot(0) else {
            return false;
        };
        let clean = self.clean
            && self.records == self.expected
            && self.unique_ids == self.expected
            && s.records_observed == self.expected
            && s.records_dropped == 0
            && s.memory.queue_len == 0;
        emit(
            context,
            "SYNC_BOUNDARY",
            &format!(
                "clean={clean}|records={}|unique_ids={}|snapshot={s:?}|accumulator_id_limit={}|accumulator_id_bytes={}|transferred_batches={}|transferred_batch_len_peak={}|transferred_batch_capacity_peak={}|transferred_batch_capacity_bytes_peak={}|consumer_full_records_retained_after_batch=0|overlap_bound=q2_plus_one_transferred_batch_plus_id_bitmap|structure_bytes_are_not_os_memory=true",
                self.records,
                self.unique_ids,
                self.expected,
                std::mem::size_of_val(&self.ids),
                self.batches,
                self.batch_len_peak,
                self.batch_capacity_peak,
                self.batch_capacity_bytes_peak
            ),
        );
        clean
    }

    fn new(expected: usize) -> Self {
        Self {
            #[cfg(feature = "experimental-h2-async")]
            ids: [0; MAX_ROUND_SESSIONS.div_ceil(64)],
            #[cfg(not(feature = "experimental-h2-async"))]
            _ids_storage: [0; MAX_ROUND_SESSIONS.div_ceil(64)],
            #[cfg(feature = "experimental-h2-async")]
            expected,
            #[cfg(not(feature = "experimental-h2-async"))]
            _expected_storage: expected,
            unique_ids: 0,
            records: 0,
            clean: expected <= MAX_ROUND_SESSIONS,
            up_bytes: 0,
            down_bytes: 0,
            #[cfg(feature = "experimental-h2-async")]
            batches: 0,
            #[cfg(not(feature = "experimental-h2-async"))]
            _batches_storage: 0,
            #[cfg(feature = "experimental-h2-async")]
            batch_len_peak: 0,
            #[cfg(not(feature = "experimental-h2-async"))]
            _batch_len_peak_storage: 0,
            #[cfg(feature = "experimental-h2-async")]
            batch_capacity_peak: 0,
            #[cfg(not(feature = "experimental-h2-async"))]
            _batch_capacity_peak_storage: 0,
            #[cfg(feature = "experimental-h2-async")]
            batch_capacity_bytes_peak: 0,
            #[cfg(not(feature = "experimental-h2-async"))]
            _batch_capacity_bytes_peak_storage: 0,
            #[cfg(feature = "experimental-h2-async")]
            batch_string_capacity_bytes_peak: 0,
            #[cfg(not(feature = "experimental-h2-async"))]
            _batch_string_capacity_bytes_peak_storage: 0,
        }
    }
    #[cfg(feature = "experimental-h2-async")]
    fn insert_id(&mut self, id: usize) -> bool {
        if id == 0 || id > self.expected || id > MAX_ROUND_SESSIONS {
            return false;
        }
        let index = id - 1;
        let mask = 1_u64 << (index % 64);
        let seen = &mut self.ids[index / 64];
        if *seen & mask != 0 {
            return false;
        }
        *seen |= mask;
        self.unique_ids += 1;
        true
    }
    #[cfg(not(feature = "experimental-h2-async"))]
    fn drain(&mut self, _context: &Context, _control: &weneed_runtime::CoreControl) {
        self.clean = false;
    }
    #[cfg(feature = "experimental-h2-async")]
    fn drain(&mut self, context: &Context, control: &weneed_runtime::CoreControl) {
        use weneed_runtime::AsyncH2SocksSessionTermination;
        let records = control.drain_native_h2_socks_sessions();
        if records.is_empty() {
            return;
        }
        self.batches += 1;
        self.batch_len_peak = self.batch_len_peak.max(records.len());
        self.batch_capacity_peak = self.batch_capacity_peak.max(records.capacity());
        let capacity_bytes = records.capacity()
            * std::mem::size_of::<weneed_runtime::CoreNativeH2SocksSessionRecord>();
        self.batch_capacity_bytes_peak = self.batch_capacity_bytes_peak.max(capacity_bytes);
        let string_capacity_bytes: usize = records
            .iter()
            .map(|record| {
                record
                    .report
                    .protocol_session_id
                    .as_ref()
                    .map_or(0, String::capacity)
            })
            .sum();
        self.batch_string_capacity_bytes_peak = self
            .batch_string_capacity_bytes_peak
            .max(string_capacity_bytes);
        self.clean &= records.len() <= 4096;
        let packet = context.config.mode == "packet-up";
        for record in records {
            let session = &record.report;
            let mode_result = if packet {
                matches!(
                    session.result,
                    Ok(AsyncH2SocksSessionTermination::PacketClosed { .. })
                ) && session.packet.is_some_and(|counts| {
                    counts.failed_operations == 0 && counts.active_operations == 0
                }) && session.streaming.is_none()
                    && session.exact_ack_observed.is_some()
                    && session.payload_progress.is_some_and(|progress| {
                        progress.submitted() == context.config.payload && progress.uncertain() == 0
                    })
                    && session.upload_end.is_none()
            } else {
                matches!(
                    session.result,
                    Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed)
                ) && session.packet.is_none()
                    && session.payload_progress.is_none()
                    && session.exact_ack_observed.is_none()
                    && session.streaming.is_some_and(|counts| {
                        counts.write_failures == 0
                            && counts.queued_upload_bytes == context.config.payload as u64
                            && counts.delivered_download_bytes == context.config.download as u64
                            && counts.queued_upload_end_markers == 1
                    })
                    && session.upload_end.is_some()
                    && session.timings.upload_eof.is_some()
                    && session.timings.downlink_eof.is_some()
                    && session.timings.first_upload_exact_acked.is_none()
            };
            let counts = &session.counters;
            let record_clean = self.insert_id(record.id)
                && mode_result
                && session.close_error.is_none()
                && session.connect_reply == Some(weneed_socks_wire::SocksReplyCode::Succeeded)
                && counts.uplink.read_bytes == context.config.payload as u64
                && counts.uplink.committed_bytes == context.config.payload as u64
                && counts.downlink.read_bytes == context.config.download as u64
                && counts.downlink.committed_bytes == context.config.download as u64
                && counts.uplink.first_write_failure.is_none()
                && counts.downlink.first_write_failure.is_none()
                && session.timings.upload_ready.is_some()
                && session.timings.connect_reply.is_some()
                && session.timings.relay_finished.is_some()
                && session.timings.close_finished.is_some();
            self.clean &= record_clean;
            self.records += 1;
            self.up_bytes += counts.uplink.committed_bytes;
            self.down_bytes += counts.downlink.committed_bytes;
            emit_native_session(context, &record, record_clean, packet);
        }

        // Consuming iteration drops each report immediately after output.
        // IntoIter releases this one transferred allocation before returning.
    }
}
#[cfg(feature = "experimental-h2-async")]
fn emit_native_session(
    context: &Context,
    record: &weneed_runtime::CoreNativeH2SocksSessionRecord,
    record_clean: bool,
    packet: bool,
) {
    let session = &record.report;
    let counts = &session.counters;
    emit(
        context,
        "NATIVE_SESSION",
        &format!(
            "record_id={}|record_clean={record_clean}|socks_peer={}|time_origin=native_session_admission|termination={:?}|up_bytes={}|down_bytes={}|pipeline_bytes={}|pipeline_committed={}|exact_ack_observed={}|packet_uncertain_bytes={}|upload_end={}|first_upload_submitted_us={}|method_reply_us={}|handshake_finished_us={}|upload_ready_us={}|connect_reply_us={}|first_upload_us={}|first_upload_exact_acked_us={}|first_download_us={}|upload_eof_us={}|downlink_eof_us={}|relay_finished_us={}|close_finished_us={}|close_duration_us={}|session_finished_us={}|packet_counters={}|stream_counters={}|report={}",
            record.id,
            record.peer_addr,
            session.result,
            counts.uplink.committed_bytes,
            counts.downlink.committed_bytes,
            counts.pipeline_bytes,
            counts.pipeline_committed,
            session
                .exact_ack_observed
                .map_or_else(|| "not_applicable".to_owned(), |value| value.to_string()),
            session.payload_progress.map_or_else(
                || "not_applicable".to_owned(),
                |value| value.uncertain().to_string()
            ),
            session
                .upload_end
                .map_or_else(|| "not_applicable".to_owned(), |value| format!("{value:?}")),
            session.timings.first_upload_submitted.map_or_else(
                || "not_observed".to_owned(),
                |value| value.as_micros().to_string()
            ),
            duration_field(session.timings.method_reply),
            duration_field(session.timings.handshake_finished),
            duration_field(session.timings.upload_ready),
            duration_field(session.timings.connect_reply),
            duration_field(session.timings.first_upload),
            if packet {
                duration_field(session.timings.first_upload_exact_acked)
            } else {
                "not_applicable".to_owned()
            },
            duration_field(session.timings.first_download),
            if packet {
                "not_applicable".to_owned()
            } else {
                duration_field(session.timings.upload_eof)
            },
            duration_field(session.timings.downlink_eof),
            duration_field(session.timings.relay_finished),
            duration_field(session.timings.close_finished),
            duration_field(session.timings.close_duration),
            session.timings.session_finished.as_micros(),
            session
                .packet
                .map_or_else(|| "not_applicable".to_owned(), |value| format!("{value:?}")),
            session
                .streaming
                .map_or_else(|| "not_applicable".to_owned(), |value| format!("{value:?}")),
            if context.config.diagnostics || !record_clean {
                common::field(&format!("{session:?}"))
            } else {
                "diagnostics_off".to_owned()
            },
        ),
    );
}

#[cfg(feature = "experimental-h2-async")]
fn duration_field(value: Option<Duration>) -> String {
    value.map_or_else(
        || "not_observed".to_owned(),
        |value| value.as_micros().to_string(),
    )
}

#[cfg(not(feature = "experimental-h2-async"))]
fn native_client_summary(
    _context: &Context,
    _control: &weneed_runtime::CoreControl,
    _collected: &mut NativeRecordAccumulator,
    _report: &weneed_runtime::CoreRunReport,
    _orderly: bool,
    _resolver_calls: usize,
) -> io::Result<Summary> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native H2 apparatus requires experimental-h2-async",
    ))
}

#[cfg(feature = "experimental-h2-async")]
struct NativeSummaryFacts<'a> {
    context: &'a Context,
    report: &'a weneed_runtime::CoreRunReport,
    native: &'a weneed_runtime::CoreNativeH2SocksReport,
    snapshot: &'a weneed_runtime::CoreNativeH2SocksSnapshot,
    endpoint: &'a weneed_runtime::VlessXhttpH2AsyncEndpointReport,
    driver: &'a weneed_runtime::VlessXhttpH2AsyncDriverReport,
    memory: &'a weneed_runtime::CoreNativeSocksMemorySnapshot,
    collected: &'a NativeRecordAccumulator,
    expected: usize,
    packet: bool,
    mode_matches: bool,
    records_clean: bool,
    retained_up_bytes: u64,
    retained_down_bytes: u64,
}

#[cfg(feature = "experimental-h2-async")]
struct NativeOwnerQualification {
    snapshot_matches: bool,
    population_clean: bool,
    endpoint_clean: bool,
}

#[cfg(feature = "experimental-h2-async")]
struct NativeRecordQualification {
    records_accounted: bool,
    records_complete: bool,
}

#[cfg(feature = "experimental-h2-async")]
struct NativeQualification {
    owners: NativeOwnerQualification,
    records: NativeRecordQualification,
    clean: bool,
}

#[cfg(feature = "experimental-h2-async")]
impl NativeSummaryFacts<'_> {
    fn emit_boundary(&self) {
        let context = self.context;
        let snapshot = self.snapshot;
        let memory = self.memory;
        let endpoint = self.endpoint;
        let driver = self.driver;
        let native = self.native;
        let collected = self.collected;
        emit(
            context,
            "NATIVE_BOUNDARY",
            &format!(
                "snapshot={snapshot:?}|memory={memory:?}|endpoint_counters={:?}|endpoint={endpoint:?}|driver={driver:?}|accumulator_id_limit={}|accumulator_id_bytes={}|accumulator_unique_ids={}|transferred_batch_len_peak={}|transferred_batch_capacity_peak={}|transferred_batch_capacity_bytes_peak={}|transferred_batches={}|transferred_batch_string_capacity_bytes_peak={}|consumer_full_records_retained_after_batch=0|overlap_bound=q2_capacity_and_strings_plus_one_transferred_batch_and_strings_plus_id_bitmap|structure_bytes_are_not_os_memory=true",
                native.endpoint_counters,
                collected.expected,
                std::mem::size_of_val(&collected.ids),
                collected.unique_ids,
                collected.batch_len_peak,
                collected.batch_capacity_peak,
                collected.batch_capacity_bytes_peak,
                collected.batches,
                collected.batch_string_capacity_bytes_peak,
            ),
        );
    }

    fn qualify(&self, orderly: bool, resolver_calls: usize) -> NativeQualification {
        let context = self.context;
        let report = self.report;
        let native = self.native;
        let snapshot = self.snapshot;
        let endpoint = self.endpoint;
        let memory = self.memory;
        let collected = self.collected;
        let expected = self.expected;
        let packet = self.packet;
        let mode_matches = self.mode_matches;
        let records_clean = self.records_clean;
        let retained_up_bytes = self.retained_up_bytes;
        let retained_down_bytes = self.retained_down_bytes;
        let parent = endpoint.parent;
        let snapshot_matches = *snapshot == native.snapshot;
        let records_accounted = collected.records == snapshot.reports_completed
            && memory.drained_records == collected.records;
        let records_complete = collected.records == expected
            && collected.unique_ids == expected
            && snapshot.records_dropped == 0;
        let population_clean = snapshot.accepted == expected
            && snapshot.reports_completed == expected
            && snapshot.tasks_started == expected
            && snapshot.tasks_finished == expected
            && snapshot.tasks_joined == expected
            && snapshot.blocked == 0
            && snapshot.address_rejected == 0
            && snapshot.cancelled == 0
            && snapshot.session_errors == 0
            && snapshot.close_errors == 0
            && if packet {
                snapshot.packet_closed == expected && snapshot.streaming_closed == 0
            } else {
                snapshot.streaming_closed == expected && snapshot.packet_closed == 0
            };
        let endpoint_clean = mode_matches
            && native.endpoint_counters.sessions_started == expected as u64
            && native.endpoint_counters.sessions_finished == expected as u64
            && endpoint.sessions_aborted == 0
            && endpoint.sessions_remaining == 0
            && endpoint.admissions_remaining == 0
            && endpoint.close_errors == 0
            && !endpoint.shutdown_bound_exceeded
            && parent.is_quiescent()
            && parent.h2_connections != 0
            && parent.reality_authenticated_connections != 0
            && parent.streams_opened >= expected as u64
            && parent.connection_errors == 0
            && parent.parent_panics == 0
            && parent.request_panics == 0;
        let clean = orderly
            && report.is_clean()
            && native.clean
            && native.resource_cleanup_clean
            && snapshot_matches
            && population_clean
            && endpoint_clean
            && records_accounted
            && records_clean
            && records_complete
            && memory.queue_len == 0
            && memory.queue_limit == 4096
            && memory.queue_len_peak <= 4096
            && retained_up_bytes == expected as u64 * context.config.payload as u64
            && retained_down_bytes == expected as u64 * context.config.download as u64
            && report.listeners().is_empty()
            && report.vless_endpoints().is_empty()
            && report.dispatcher().established() == expected
            && resolver_calls == 0;
        NativeQualification {
            owners: NativeOwnerQualification { snapshot_matches, population_clean, endpoint_clean },
            records: NativeRecordQualification { records_accounted, records_complete },
            clean,
        }
    }

    fn emit_core(&self, qualification: &NativeQualification, resolver_calls: usize) {
        let context = self.context;
        let report = self.report;
        let native = self.native;
        let snapshot = self.snapshot;
        let endpoint = self.endpoint;
        let driver = self.driver;
        let memory = self.memory;
        let collected = self.collected;
        let packet = self.packet;
        let records_clean = self.records_clean;
        let retained_up_bytes = self.retained_up_bytes;
        let retained_down_bytes = self.retained_down_bytes;
        let parent = endpoint.parent;
        let snapshot_matches = qualification.owners.snapshot_matches;
        let population_clean = qualification.owners.population_clean;
        let endpoint_clean = qualification.owners.endpoint_clean;
        let records_accounted = qualification.records.records_accounted;
        let records_complete = qualification.records.records_complete;
        emit(
            context,
            "CORE",
            &format!(
                "report_kind=native_h2|execution_mode=NativeH2Experimental|clean={}|native_clean={}|resource_cleanup_clean={}|resolver_calls={resolver_calls}|established={}|shutdown_us={}|endpoint_clean={endpoint_clean}|snapshot_matches={snapshot_matches}|population_clean={population_clean}|reports_completed={}|accepted={}|tasks_joined={}|packet_closed={}|streaming_closed={}|retained_records={}|retained_records_semantics=total_observed_not_live_retention|records_dropped={}|records_accounted={records_accounted}|retained_records_clean={records_clean}|records_complete={records_complete}|retained_up_bytes={retained_up_bytes}|retained_down_bytes={retained_down_bytes}|queue_len_after_drain={}|parent_tasks_started={}|parent_tasks_finished={}|parent_tasks_joined={}|active_parent_tasks={}|h2_connections={}|reality_authenticated_connections={}|streams_opened={}|connection_tasks_started={}|connection_tasks_joined={}|request_tasks_started={}|request_tasks_joined={}|active_request_owners={}|parent_quiescent={}|send_capacity_waits={}|driver_tasks={}|driver_sessions={}|driver_admissions={}|driver_shutdown_bound_exceeded={}|packet_exact_acked={}|packet_unconfirmed={}|stream_queued_upload_bytes={}|stream_delivered_download_bytes={}|stream_upload_markers={}|packet_ack_capability={}|report={}",
                report.is_clean(),
                native.clean,
                native.resource_cleanup_clean,
                report.dispatcher().established(),
                report.shutdown_duration().as_micros(),
                snapshot.reports_completed,
                snapshot.accepted,
                snapshot.tasks_joined,
                snapshot.packet_closed,
                snapshot.streaming_closed,
                collected.records,
                snapshot.records_dropped,
                memory.queue_len,
                parent.parent_tasks_started,
                parent.parent_tasks_finished,
                parent.parent_tasks_joined,
                parent.active_parent_tasks,
                parent.h2_connections,
                parent.reality_authenticated_connections,
                parent.streams_opened,
                parent.connection_tasks_started,
                parent.connection_tasks_joined,
                parent.request_tasks_started,
                parent.request_tasks_joined,
                parent.active_request_owners,
                parent.is_quiescent(),
                parent.send_capacity_waits,
                snapshot.driver.tasks,
                snapshot.driver.sessions,
                snapshot.driver.admissions,
                driver.shutdown_bound_exceeded,
                if packet {
                    native.endpoint_counters.packet_exact_acked.to_string()
                } else {
                    "not_applicable".to_owned()
                },
                if packet {
                    native.endpoint_counters.packet_unconfirmed.to_string()
                } else {
                    "not_applicable".to_owned()
                },
                if packet {
                    "not_applicable".to_owned()
                } else {
                    native
                        .endpoint_counters
                        .stream_queued_upload_bytes
                        .to_string()
                },
                if packet {
                    "not_applicable".to_owned()
                } else {
                    native
                        .endpoint_counters
                        .stream_delivered_download_bytes
                        .to_string()
                },
                if packet {
                    "not_applicable".to_owned()
                } else {
                    native.endpoint_counters.stream_upload_markers.to_string()
                },
                endpoint.packet_ack_capability.map_or_else(
                    || if packet {
                        "not_observed".to_owned()
                    } else {
                        "not_applicable".to_owned()
                    },
                    |value| format!("{value:?}")
                ),
                common::field(&format!("{report:?}")),
            ),
        );
    }
}

#[cfg(feature = "experimental-h2-async")]
fn native_client_summary(
    context: &Context,
    control: &weneed_runtime::CoreControl,
    collected: &mut NativeRecordAccumulator,
    report: &weneed_runtime::CoreRunReport,
    orderly: bool,
    resolver_calls: usize,
) -> io::Result<Summary> {
    use weneed_runtime::VlessXhttpClientMode;

    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("Native H2 Core report was not observed"))?;
    let snapshot = control
        .native_h2_socks_snapshot()
        .ok_or_else(|| fail("Native H2 control snapshot was not observed"))?;
    let endpoint = native
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("Native H2 endpoint report was not observed"))?;
    let driver = native
        .driver
        .as_ref()
        .ok_or_else(|| fail("Native H2 driver report was not observed"))?;
    emit_h2_numeric(context, &endpoint.parent.numeric, endpoint.xmux_numeric);
    emit(
        context,
        "CLOSE_TIMING",
        &format!(
            "time_origin=original_owner_local|unit=us|frontend_owner_shutdown_us={}|endpoint_shutdown_us={}|driver_shutdown_us={}|timer_join_us={}|nested_intervals_not_additive=true",
            native.shutdown_duration.as_micros(),
            endpoint.duration.as_micros(),
            driver.duration.as_micros(),
            driver.timer_join_duration.as_micros()
        ),
    );
    collected.drain(context, control);
    let memory = control
        .native_h2_socks_memory_snapshot()
        .ok_or_else(|| fail("Native H2 queue observation was not observed"))?;
    let expected = context.config.sessions();
    let packet = context.config.mode == "packet-up";
    let mode_matches = matches!(
        (context.config.mode.as_str(), endpoint.mode),
        ("packet-up", VlessXhttpClientMode::PacketUp)
            | ("stream-one", VlessXhttpClientMode::StreamOne)
            | ("stream-up", VlessXhttpClientMode::StreamUp)
    );
    let records_clean = collected.clean;
    let retained_up_bytes = collected.up_bytes;
    let retained_down_bytes = collected.down_bytes;
    let facts = NativeSummaryFacts {
        context, report, native, snapshot: &snapshot, endpoint, driver, memory: &memory,
        collected, expected, packet, mode_matches, records_clean, retained_up_bytes, retained_down_bytes,
    };
    facts.emit_boundary();
    if weneed_runtime::h2_diag_observe::enabled() {
        for line in weneed_runtime::h2_diag_observe::report_lines() {
            emit(context, "DIAG_OBSERVE", &line);
        }
    }
    let qualification = facts.qualify(orderly, resolver_calls);
    facts.emit_core(&qualification, resolver_calls);
    Ok(Summary {
        expected,
        accepted: snapshot.accepted,
        completed: snapshot.reports_completed,
        joined: snapshot.tasks_joined,
        failed: usize::from(!qualification.clean),
        clean: qualification.clean,
        ..Summary::default()
    })
}

struct Observation {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<usize>>>,
}

impl Observation {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let owned_stop = Arc::clone(&stop);
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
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
        let worker = thread::Builder::new()
            .name("h2-observation-fixture".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + ROUND_LIMIT;
                let mut accepted = 0;
                while !owned_stop.load(Ordering::Acquire) {
                    if Instant::now() >= deadline {
                        return Err(fail("observation fixture watchdog"));
                    }
                    match listener.accept() {
                        Ok((socket, _)) => {
                            observation_connection(socket, &config, &owned_stop)?;
                            accepted += 1;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(POLL);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(accepted)
            })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    fn finish(&mut self) -> io::Result<usize> {
        self.stop.store(true, Ordering::Release);
        self.worker
            .take()
            .ok_or_else(|| fail("observation already joined"))?
            .join()
            .map_err(|_| fail("observation fixture panicked"))?
    }
}
impl Drop for Observation {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.finish();
        }
    }
}

fn observation_connection(
    mut socket: TcpStream,
    config: &Arc<ServerConfig>,
    stop: &AtomicBool,
) -> io::Result<()> {
    socket.set_read_timeout(Some(POLL))?;
    socket.set_write_timeout(Some(IO))?;
    let mut server = ServerConnection::new(Arc::clone(config)).map_err(fail)?;
    let deadline = Instant::now() + IO;
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail("observation ClientHello deadline"));
        }
        match server.read_tls(&mut socket) {
            Ok(0) => return Err(fail("observation EOF before ClientHello")),
            Ok(_) => {
                server.process_new_packets().map_err(fail)?;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
        if server.wants_write() {
            break;
        }
    }
    while server.wants_write() {
        if server.write_tls(&mut socket)? == 0 {
            return Err(fail("observation zero write"));
        }
    }
    socket.flush()?;
    let mut byte = [0; 1];
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail("observation EOF deadline"));
        }
        match socket.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(fail("unexpected observation trailing data")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

fn server_config_json(mode: &str, port: u16, observation_address: SocketAddr) -> String {
    format!(
        r#"{{"inbounds":[{{"tag":"h2-public","listen":"127.0.0.1","port":{port},"protocol":"vless","settings":{{"clients":[{{"id":"{UUID}","flow":""}}],"decryption":"none"}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"target":"{observation_address}","serverNames":["{NAME}"],"privateKey":"{TEST_PRIVATE_KEY}","shortIds":["{SHORT_ID}"]}},"xhttpSettings":{{"host":"{NAME}","path":"/xhttp/","mode":"{mode}","xPaddingBytes":100,"scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20}}}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}],"routing":{{"domainStrategy":"AsIs","rules":[{{"type":"field","network":"tcp","outboundTag":"direct"}}]}}}}"#
    )
}

fn server_policy() -> io::Result<ConfigDrivenRealityH2Policy> {
    let policy = ConfigDrivenRealityH2Policy::new(
        RealityServerExecutionLimits::new(CAPACITY, CAPACITY, POLL).map_err(fail)?,
        RealityXhttpH2EndpointPolicy::new(CAPACITY, CAPACITY, POLL, Duration::from_secs(3))
            .map_err(fail)?,
    );
    Ok(policy)
}

fn server_summary(
    context: &Context,
    report: &weneed_runtime::ConfigDrivenRealityH2RunReport,
    orderly: bool,
    shutdown_ok: bool,
    observation_ok: bool,
    dials: &AtomicUsize,
    resolver_calls: &AtomicUsize,
) -> Summary {
    let expected = context.config.sessions();
    let h2 = report.h2();
    let physical_clean = report.server().is_some_and(|server| {
        server.handshake_failures() == 0
            && server.authenticated_failed() == 0
            && server.fallback_started() == 0
            && server.worker_panics() == 0
    });
    let endpoint_clean = report.endpoint().is_some_and(|endpoint| {
        endpoint.applications_started() == expected
            && endpoint.applications_received() == expected
            && endpoint.applications_end_of_stream() + endpoint.applications_cancelled() == expected
            && endpoint.application_failures() == 0
            && endpoint.application_panics() == 0
            && endpoint.application_cleanup_failures() == 0
            && endpoint.applications_aborted_on_shutdown() == 0
            && !endpoint.shutdown_timed_out()
    });
    let clean = orderly
        && shutdown_ok
        && observation_ok
        && physical_clean
        && endpoint_clean
        && h2.parents_failed() == 0
        && h2.route_failures() == 0
        && h2.legacy_failures() == 0
        && h2.application_dispatch_failures() == 0
        && h2.request_panics() == 0
        && h2.requests_aborted() == 0
        && h2.drain_timeouts() == 0
        && h2.completed_requests() == h2.accepted_requests()
        && dials.load(Ordering::Acquire) == expected
        && resolver_calls.load(Ordering::Acquire) == 0;
    emit(
        context,
        "H2",
        &format!(
            "parents_completed={}|parents_cancelled={}|parents_failed={}|accepted_stream_requests={}|completed_stream_requests={}|logical_applications={}|physical_identity_per_session=not_exposed_by_current_public_api|window_waits=not_exposed_by_current_public_api",
            h2.parents_completed(),
            h2.parents_cancelled(),
            h2.parents_failed(),
            h2.accepted_requests(),
            h2.completed_requests(),
            report.endpoint().map_or(
                0,
                weneed_runtime::RealityXhttpH2EndpointReport::applications_started
            )
        ),
    );
    let completed = report.endpoint().map_or(0, |endpoint| {
        endpoint.applications_end_of_stream() + endpoint.applications_cancelled()
    });
    Summary {
        expected,
        accepted: report.endpoint().map_or(
            0,
            weneed_runtime::RealityXhttpH2EndpointReport::applications_received,
        ),
        completed,
        failed: usize::from(!clean),
        joined: completed,
        clean,
        ..Summary::default()
    }
}

pub fn server(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<String, String>>,
) -> io::Result<Summary> {
    let round_deadline = Instant::now() + ROUND_LIMIT;
    emit(
        context,
        "STAGE",
        "stage=prepare_begin|entry=config_driven_default_reality_h2",
    );
    let target = context.address("target")?;
    let mut observation = Observation::start()?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let port = reservation.local_addr()?.port();
    let mode = &context.config.mode;
    let observation_address = observation.address;
    let json = server_config_json(mode, port, observation_address);
    let plan = parse_core_config_json(&json).map_err(fail)?;
    let dials = Arc::new(AtomicUsize::new(0));
    let factory_dials = Arc::clone(&dials);
    let target_platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let factory_platform = target_platform.clone();
    let resolver = NoDns::default();
    let resolver_calls = Arc::clone(&resolver.calls);
    // Configurable owner capacities, not new H2 wire SETTINGS. The previous
    // tiny interop fixture used 4/2 and 8/4; this bounded C1000 fixture uses
    // 2048 consistently across all modes and both future client choices.
    let policy = server_policy()?;
    emit(
        context,
        "STAGE",
        &format!(
            "stage=prepared|redacted_config_sha256={}|server_active_capacity={CAPACITY}|server_handshake_capacity={CAPACITY}|application_queue_capacity={CAPACITY}|application_capacity={CAPACITY}|endpoint_shutdown_ms=3000|poll_ms=10|h2_settings=original_unchanged|observation_helper_threads=1|target_dial_io_ms=15000|target_dial_round_ms=180000|target_dial_poll_ms=10|target_dial_cancel_bound_ms=100|target_dial_retries=0|target_dial_nodelay=false",
            common::hash(
                json.replace(TEST_PRIVATE_KEY, "<registered-test-key>")
                    .as_bytes()
            )
        ),
    );
    drop(reservation);
    let runtime = ConfigDrivenRealityH2Runtime::spawn(
        plan,
        move |_: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                observation_address,
                resolver.clone(),
                ExactDialer {
                    address: target,
                    stop: CancellationToken::new(),
                    calls: Arc::clone(&factory_dials),
                    platform: factory_platform,
                    round_deadline,
                },
                FirstAddress,
            ))
        },
        policy,
    )
    .map_err(fail)?;
    ready
        .send(Ok(format!(
            "address={}|public_key={}",
            runtime.local_addr(),
            common::base64url(&runtime.public_key())
        )))
        .map_err(fail)?;
    let orderly = await_drain_until(control, round_deadline);
    emit(context, "STAGE", "stage=server_shutdown_begin");
    let shutdown = runtime.shutdown();
    let observation_result = observation.finish();
    let report = match &shutdown {
        Ok(report) => report,
        Err(error) => error.report(),
    };
    emit(
        context,
        "SERVER",
        &format!(
            "shutdown_ok={}|observation_joined=true|planned_fixed_observation_hold_us=0|observation_protocol_wait_us=not_exposed|observation_result={}|dials={}|resolver_calls={}|target_dial_platform={}|report={}",
            shutdown.is_ok(),
            common::field(&format!("{observation_result:?}")),
            dials.load(Ordering::Acquire),
            resolver_calls.load(Ordering::Acquire),
            common::field(&format!("{:?}", target_platform.report())),
            common::field(&format!("{report:?}"))
        ),
    );
    if weneed_runtime::h2_diag_observe::enabled() {
        for line in weneed_runtime::h2_diag_observe::report_lines() {
            emit(context, "DIAG_OBSERVE", &line);
        }
    }
    Ok(server_summary(
        context, report, orderly, shutdown.is_ok(), observation_result.is_ok(),
        &dials, &resolver_calls,
    ))
}

fn checkpoint_population(
    context: &Context,
    control: &weneed_runtime::CoreControl,
    collected: &NativeRecordAccumulator,
    expected: usize,
) -> (bool, String) {
    if context.config.client_mode == "sync" {
        let Some(counts) = control.sync_socks_listener_snapshot(0) else {
            return (false, "report_kind=sync|snapshot=not_available".to_owned());
        };
        let clean = counts.accepted() == expected
            && counts.completed() == expected
            && counts.workers_started() == expected
            && counts.workers_joined() == expected
            && counts.active() == 0
            && counts.pending() == 0
            && counts.failed() == 0
            && counts.cancelled() == 0
            && counts.blocked() == 0
            && counts.panicked() == 0;
        return (
            clean,
            format!(
                "report_kind=sync|accepted={}|completed={}|joined={}|active={}|pending={}|snapshot={counts:?}|semantics=actual_sync_workers_joined_core_retained",
                counts.accepted(),
                counts.completed(),
                counts.workers_joined(),
                counts.active(),
                counts.pending()
            ),
        );
    }
    native_checkpoint_population(control, collected, expected)
}
#[cfg(feature = "experimental-h2-async")]
fn native_checkpoint_population(
    control: &weneed_runtime::CoreControl,
    collected: &NativeRecordAccumulator,
    expected: usize,
) -> (bool, String) {
    let (Some(s), Some(memory)) = (
        control.native_h2_socks_snapshot(),
        control.native_h2_socks_memory_snapshot(),
    ) else {
        return (
            false,
            "report_kind=native_h2|snapshot=not_available".to_owned(),
        );
    };
    let clean = s.listener_alive
        && s.owner_alive
        && s.accepted == expected
        && s.reports_completed == expected
        && s.tasks_started == expected
        && s.tasks_finished == expected
        && s.tasks_joined == expected
        && s.active == 0
        && s.handshakes == 0
        && s.frontend_tasks == 0
        && s.sockets == 0
        // The retained listener's original accept future owns one reservation
        // from each semaphore before accept. These are not admitted sessions;
        // full Core shutdown still requires the original final zero counters.
        && s.reserved_active == 1
        && s.reserved_handshakes == 1
        && s.driver.tasks == 0
        && s.driver.sessions == 0
        && s.driver.admissions == 0
        && s.driver.timer_subscriptions == 0
        && s.records_dropped == 0
        && s.session_errors == 0
        && s.close_errors == 0
        && s.cancelled == 0
        && s.blocked == 0
        && s.task_panics == 0
        && s.tasks_aborted == 0
        && collected.clean
        && collected.records == expected
        && collected.unique_ids == expected
        && memory.queue_len == 0
        && memory.queue_limit == 4096;
    (
        clean,
        format!(
            "report_kind=native_h2|accepted={}|completed={}|joined={}|active={}|pending={}|collected_records={}|records_dropped={}|queue_len={}|snapshot={s:?}|memory={memory:?}|semantics=actual_native_sessions_and_tasks_joined_core_retained",
            s.accepted,
            s.reports_completed,
            s.tasks_joined,
            s.active,
            s.handshakes,
            collected.records,
            s.records_dropped,
            memory.queue_len
        ),
    )
}
#[cfg(not(feature = "experimental-h2-async"))]
fn native_checkpoint_population(
    _control: &weneed_runtime::CoreControl,
    _collected: &NativeRecordAccumulator,
    _expected: usize,
) -> (bool, String) {
    (
        false,
        "report_kind=native_h2|snapshot=unsupported".to_owned(),
    )
}

/// One terminal fixed-schema numeric event per field; no business hot-path log.
fn emit_h2_numeric(
    context: &Context,
    report: &weneed_runtime::H2NumericReport,
    xmux: Option<Result<weneed_runtime::H2XmuxNumericReport, weneed_runtime::H2XmuxError>>,
) {
    for (metric, value) in [
        (
            "reality_tcp_connect_setup",
            report.reality_tcp_connect_setup,
        ),
        (
            "reality_tls_drive_validate",
            report.reality_tls_drive_validate,
        ),
        ("send_capacity_pending", report.send_capacity_pending),
        (
            "receive_credit_queue_pending",
            report.receive_credit_queue_pending,
        ),
    ] {
        let field = |v: Option<u64>| v.map_or_else(|| "not_observed".to_owned(), |v| v.to_string());
        emit(
            context,
            "H2_NUMERIC",
            &format!(
                "metric={metric}|scope=client_endpoint_lifetime|clock=local_monotonic|unit=ns|started={}|finished={}|succeeded={}|failed_or_dropped={}|active={}|peak_active={}|total_ns={}|last_ns={}|peak_ns={}|ready_semantics=wait_future_terminal_not_capacity_success|receive_semantics=queue_admission_before_credit_release_not_window_exhaustion",
                value.started,
                value.finished,
                value.succeeded,
                value.failed_or_dropped,
                value.active,
                value.peak_active,
                field(value.total_ns),
                field(value.last_ns),
                field(value.peak_ns)
            ),
        );
    }
    let fields = match xmux {
        None => "availability=N/A|reason=streaming_has_no_xmux_manager".to_owned(),
        Some(Err(error)) => format!("availability=not_exposed|reason={error:?}"),
        Some(Ok(v)) => format!(
            "availability=observed|selection_attempts={}|creation_reservations={}|registered_clients={}|peak_live_clients_at_registration={}|peak_pending_creations={}",
            v.selection_attempts,
            v.creation_reservations,
            v.registered_clients,
            v.peak_live_clients_at_registration,
            v.peak_pending_creations
        ),
    };
    emit(
        context,
        "H2_NUMERIC",
        &format!(
            "metric=xmux|scope=client_endpoint_lifetime|{fields}|parent_semantics=lazy_xmux_client_not_tcp_connection"
        ),
    );
}
