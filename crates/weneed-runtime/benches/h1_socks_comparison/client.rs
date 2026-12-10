// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The client role owns an actual configured `CoreHost` for each PREPARE/DRAIN.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use weneed_config_adapter::parse_core_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    CoreControl, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, CoreSocksExecutionMode,
    CoreVlessClientConfig, RealityClientDeadlinePolicy, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy, VlessXhttpClientEndpointPolicy,
};

use super::ack_qualification::{ClientQualification, CoreSocksAckControl};
use super::common::{
    self, ClientMode, Context, Control, IO_TIMEOUT, POLL_INTERVAL, RoundSummary, VLESS_UUID, emit,
    failure,
};
use super::reports::{H1ResourceSamples, SessionRecords};

pub const ACTIVE_CAPACITY: usize = 2048;
pub const HANDSHAKE_CAPACITY: usize = 2048;
pub const LISTENER_SHUTDOWN: Duration = Duration::from_secs(10);
pub const CORE_SHUTDOWN: Duration = Duration::from_secs(26);
const OBSERVATION_INTERVAL: Duration = Duration::from_millis(100);

struct NeverResolver(Arc<AtomicUsize>);
impl Resolver for NeverResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ResolveError::EmptyResponse)
    }
}

fn mode(context: &Context) -> CoreSocksExecutionMode {
    match context.config.client_mode {
        ClientMode::Sync => CoreSocksExecutionMode::Sync,
        ClientMode::NativeAsync => CoreSocksExecutionMode::NativeH1Experimental,
    }
}

fn policy() -> CoreHostPolicy {
    let handshake =
        SocksHandshakePolicy::new(IO_TIMEOUT, POLL_INTERVAL).expect("fixed handshake policy");
    let session = SocksSessionPolicy::new(handshake, IO_TIMEOUT, POLL_INTERVAL)
        .expect("fixed session policy");
    let listener = SocksListenerPolicy::new(
        HANDSHAKE_CAPACITY,
        ACTIVE_CAPACITY,
        POLL_INTERVAL,
        LISTENER_SHUTDOWN,
        session,
    )
    .expect("fixed listener policy");
    CoreHostPolicy::new(1, listener, POLL_INTERVAL, POLL_INTERVAL, CORE_SHUTDOWN)
        .expect("fixed Core policy")
}

fn vless_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .expect("fixed public verifier dependencies");
    let reality =
        RealityClientDeadlinePolicy::new(IO_TIMEOUT, IO_TIMEOUT, IO_TIMEOUT, POLL_INTERVAL)
            .expect("fixed unused secure-transport policy");
    let endpoint = VlessXhttpClientEndpointPolicy::new(
        reality,
        IO_TIMEOUT,
        POLL_INTERVAL,
        Duration::from_secs(5),
    )
    .expect("fixed endpoint policy");
    CoreVlessClientConfig::new(endpoint, [26, 6, 27], provider, verifier)
}

fn config_json(context: &Context, socks: SocketAddr, server: SocketAddr) -> String {
    // The same existing workload/XMUX definition is wrapped in a real Core JSON.
    // Only ephemeral role addresses and the explicit execution-mode API vary.
    format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"h1-socks-local","listen":"{}","port":{},"settings":{{"auth":"noauth","udp":false}}}}],"outbounds":[{{"protocol":"vless","tag":"h1-socks-outbound","settings":{{"address":"{}","port":{},"id":"{VLESS_UUID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"host":"www.microsoft.com","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}},"xPaddingBytes":100,"uplinkDataPlacement":"body","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20,"xmux":{{"maxConcurrency":{},"maxConnections":{},"cMaxReuseTimes":{},"hMaxRequestTimes":100000,"hMaxReusableSecs":600}}}}}}}}]}}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port(),
        context.config.profile.parent_logical_limit(),
        context.config.parent_cap(),
        context.config.profile.reuse(),
    )
}

fn start_core(
    context: &Context,
    control: &Control,
    resolver_calls: &Arc<AtomicUsize>,
    platform: weneed_runtime::PlatformNetwork,
    qualification: Option<&ClientQualification>,
) -> io::Result<(CoreInstance, SocketAddr, u128, Instant)> {
    let prepare_started = Instant::now();
    emit(
        context,
        "SOCKS_CORE",
        "stage=prepare_begin|entry=corehost_socks|product_workers_created_before_prepare=false",
    );
    // Core currently publishes configured addresses. Reserve an ephemeral address
    // in this accounted PREPARE phase, then release it before product start.
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let server = context.require_address("server")?;
    let json = config_json(context, socks, server);
    let config = parse_core_config_json(&json).map_err(|error| failure(error.to_string()))?;
    let mut client = vless_config();
    if let Some(qualification) = qualification {
        client = client.with_h1_ack_qualification(qualification.run.clone());
    }
    let prepared = CoreInstanceBuilder::new(
        config,
        NeverResolver(Arc::clone(resolver_calls)),
        FirstAddress,
        platform,
        policy(),
    )
    .with_vless_client(client)
    .with_socks_execution_mode(mode(context))
    .prepare()
    .map_err(|error| failure(error.to_string()))?;
    emit(
        context,
        "SOCKS_CORE",
        &format!(
            "stage=prepared|entry=corehost_socks|config_sha256={}|active_capacity={ACTIVE_CAPACITY}|handshake_capacity={HANDSHAKE_CAPACITY}|core_shutdown_ms={}|listener_shutdown_ms={}|endpoint_shutdown_ms=5000|driver_drain_ms=5000|driver_abort_ms=5000|fixed_join_allowance_ms=1000|report_queue_capacity={}|report_drain_interval_ms=1|relay_buffer_bytes_per_direction=16384|socks_auth=noauth",
            common::hash(json.as_bytes()),
            CORE_SHUTDOWN.as_millis(),
            LISTENER_SHUTDOWN.as_millis(),
            2 * ACTIVE_CAPACITY,
        ),
    );
    super::reports::emit_memory(context, "prepared", 0, None);
    if common::memory_experiment::enabled(context) {
        common::memory_experiment::Gate::new(
            context,
            "prepared",
            "core_started=false|business_completed=0|native_memory_snapshot_available=false",
        )?
        .wait(context, control)?;
    }
    drop(reservation);
    let start_started = Instant::now();
    let core = prepared
        .start()
        .map_err(|error| failure(error.to_string()))?;
    if core.listener_addrs() != [socks] || core.status().socks_execution_mode() != mode(context) {
        return Err(failure(
            "Core published a different listener or execution mode",
        ));
    }
    let prepare_start_us = prepare_started.elapsed().as_micros();
    emit(
        context,
        "SOCKS_CORE",
        &format!(
            "stage=started|entry=corehost_socks|actual_mode={:?}|socks_addr={socks}|start_us={}|prepare_start_us={prepare_start_us}|native_owned_threads_configured={}|fixture_owner_threads=2",
            mode(context),
            start_started.elapsed().as_micros(),
            if context.config.client_mode == ClientMode::NativeAsync {
                "5"
            } else {
                "not_applicable"
            }
        ),
    );
    Ok((core, socks, prepare_start_us, prepare_started))
}

fn collect_records(
    context: &Context,
    core: &CoreControl,
    records: &mut SessionRecords,
    qualification: &mut Option<ClientQualification>,
) -> io::Result<()> {
    let mut first_error = None;
    for record in core.drain_native_socks_sessions() {
        if let Err(error) = records.observe(context, &record) {
            first_error.get_or_insert(error);
        }
        if let Some(qualification) = qualification.as_mut()
            && let Err(error) = qualification.observe_session(&record)
        {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn observe_until_stop(
    context: &Context,
    control: &Control,
    core: &CoreControl,
    records: &mut SessionRecords,
    qualification: &mut Option<ClientQualification>,
    resources: &mut H1ResourceSamples,
) -> io::Result<()> {
    let mut sampled = Instant::now();
    if let Some(snapshot) = core.native_socks_snapshot() {
        super::reports::emit_snapshot(context, "started", &snapshot);
    }
    let mut memory = super::memory_client::Observation::new(context, records)?;
    loop {
        collect_records(context, core, records, qualification)?;
        if let Some(qualification) = qualification.as_mut() {
            qualification.poll(core)?;
        }
        if let Some(memory) = memory.as_mut() {
            memory.poll(context, control, core, records, resources)?;
        }
        if control.abort.is_cancelled()
            || control.drain.is_cancelled()
            || core.status().shutdown_requested()
        {
            if memory
                .as_ref()
                .is_some_and(|observation| !observation.complete())
            {
                return Err(failure(
                    "memory experiment stopped before all observation gates completed",
                ));
            }
            break;
        }
        if sampled.elapsed() >= OBSERVATION_INTERVAL {
            resources.sample(context, "running", core);
            if let Some(snapshot) = core.native_socks_snapshot() {
                super::reports::emit_snapshot(context, "running", &snapshot);
            }
            sampled = Instant::now();
        }
        thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "One Core owner covers start, observed workload, drain, and actual join"
)]
pub fn run_client(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
    ack_control: Option<Arc<CoreSocksAckControl>>,
) -> io::Result<RoundSummary> {
    let mut qualification = ack_control
        .map(|control| ClientQualification::from_context(context, control))
        .transpose()?;
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let platform = common::platform();
    let (platform, diagnostics) =
        super::diagnostics::ClientDiagnostics::prepare(context, platform)?;
    let (core, address, prepare_start_us, core_origin) = start_core(
        context,
        control,
        &resolver_calls,
        platform.clone(),
        qualification.as_ref(),
    )?;
    let core_control = core.control();
    let mut resources = H1ResourceSamples::new(core_origin);
    resources.sample(context, "started", &core_control);
    ready
        .send(Ok(address))
        .map_err(|_| failure("client readiness receiver was dropped"))?;
    let mut records = SessionRecords::default();
    let workload = observe_until_stop(
        context,
        control,
        &core_control,
        &mut records,
        &mut qualification,
        &mut resources,
    );
    resources.sample(context, "before_shutdown", &core_control);
    let shutdown_started = Instant::now();
    emit(
        context,
        "SOCKS_CORE",
        "stage=shutdown_requested|entry=corehost_socks",
    );
    core_control.request_shutdown();
    let mut drain_error = None;
    let mut sampled = Instant::now();
    resources.sample(context, "draining", &core_control);
    while !core_control.status().terminal_report_available() {
        if let Err(error) =
            collect_records(context, &core_control, &mut records, &mut qualification)
        {
            drain_error.get_or_insert(error);
        }
        if sampled.elapsed() >= OBSERVATION_INTERVAL {
            resources.sample(context, "draining", &core_control);
            sampled = Instant::now();
        }
        thread::sleep(POLL_INTERVAL);
    }
    // This is the existing external round owner: no sampler thread or runtime.
    // Terminal report availability still requires shutdown() to join the owner.
    let report = core
        .shutdown()
        .map_err(|error| failure(error.to_string()))?;
    let shutdown_finished = Instant::now();
    let drained = collect_records(context, &core_control, &mut records, &mut qualification);
    resources.sample(context, "joined", &core_control);
    let qualified = qualification.as_mut().map_or(Ok(()), |qualification| {
        qualification.finish(&report, shutdown_started, shutdown_finished)
    });
    let error = workload
        .err()
        .or(drain_error)
        .or_else(|| drained.err())
        .or_else(|| qualified.err());
    if let Some(error) = &error {
        emit(
            context,
            "ERROR",
            &format!(
                "stage=client-observation|detail={}",
                common::field(&error.to_string())
            ),
        );
    }
    let mut summary = super::reports::summarize_core(
        context,
        &report,
        &records,
        &platform,
        resolver_calls.load(Ordering::SeqCst),
        prepare_start_us,
        shutdown_finished.duration_since(shutdown_started),
    );
    resources.append_summary(&mut summary, &report);
    summary.clean &= error.is_none() && !control.abort.is_cancelled();
    summary.failure += usize::from(error.is_some());
    let listener_rebind = common::rebinds(address);
    emit(
        context,
        "SOCKS_CORE",
        &format!(
            "stage=joined|entry=corehost_socks|actual_mode={:?}|core_complete=true|core_is_clean={}|listener_rebind={listener_rebind}|shutdown_wall_us={}",
            report.socks_execution_mode(),
            report.is_clean(),
            shutdown_finished
                .duration_since(shutdown_started)
                .as_micros()
        ),
    );
    if !listener_rebind {
        summary.clean = false;
        summary.failure += 1;
    }
    if common::memory_experiment::enabled(context) && summary.clean {
        let gate = common::memory_experiment::Gate::new(
            context,
            "joined",
            &format!(
                "core_alive=false|core_complete=true|core_is_clean=true|local_session_owner_available=true|owners_remaining=0|{}",
                records.memory_retention_fields()
            ),
        );
        if let Err(error) = gate.and_then(|gate| gate.wait(context, control)) {
            emit(
                context,
                "ERROR",
                &format!(
                    "stage=memory-joined|detail={}",
                    common::field(&error.to_string())
                ),
            );
            summary.clean = false;
            summary.failure += 1;
        }
    }
    if let Some(diagnostics) = diagnostics {
        diagnostics.finish(context)?;
    }
    Ok(summary)
}
