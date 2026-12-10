// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! legacy Xray `xray.exe` 做双方向 XHTTP/H3 全链互操作。

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use weneed_config_adapter::parse_outbound_handler_json;
use weneed_h3_transport::tls;
use weneed_runtime::{
    VlessXhttpH3ClientEndpointPlan, VlessXhttpH3ClientEndpointPolicy, VlessXhttpPacketAckCapability,
};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};

#[path = "xhttp_h3_interop_peer/application_threads.rs"]
mod application_threads;
use application_threads::{
    ApplicationThreadMetrics, ThreadMetricsJournal, application_runtime, parse_echo_endpoint,
};
#[path = "xhttp_h3_interop_peer/weaknet_diagnostics.rs"]
mod weaknet_diagnostics;
use weaknet_diagnostics::{FenceHandle, WeaknetDiagnostics};

const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const CLIENT_TAG: &str = "h3-interop-client";

/// 弱网格服务端终局超时(>180s)的等待点定位用——区分 peer 侧无界 join
/// 与产品 endpoint 的有界步。
fn terminal_debug(message: &str) {
    if std::env::var("XH3P_DEBUG_TERMINAL").is_ok() {
        eprintln!("XH3P_DEBUG_TERMINAL|{message}");
    }
}

/// Incremental evidence must survive a later application/endpoint join stall.
/// The final count comparison, not file existence, establishes completeness.
struct RequestEvidence {
    file: Option<std::fs::File>,
    written: usize,
    thread_metrics: ThreadMetricsJournal,
    weaknet_diagnostics: Option<WeaknetDiagnostics>,
}

/// The evidence clock must not repoll an application join or change its wakeup
/// chain. A separate observer thread only reads counters and writes the journal.
struct RequestEvidenceMonitor {
    stop: Option<std::sync::mpsc::Sender<()>>,
    task: Option<std::thread::JoinHandle<Result<RequestEvidence, String>>>,
    idle: Option<RequestEvidence>,
    fence_diagnostics: Option<FenceHandle>,
}

impl RequestEvidenceMonitor {
    fn start(
        observer: weneed_runtime::XhttpH3PacketEndpointObserver,
        metrics: Option<Arc<ApplicationThreadMetrics>>,
    ) -> Result<Self, String> {
        let mut evidence = RequestEvidence::new(metrics)?;
        let fence_diagnostics = evidence
            .weaknet_diagnostics
            .as_ref()
            .map(WeaknetDiagnostics::fence_handle);
        if evidence.file.is_none()
            && !evidence.thread_metrics.has_file()
            && evidence.weaknet_diagnostics.is_none()
        {
            return Ok(Self {
                stop: None,
                task: None,
                idle: Some(evidence),
                fence_diagnostics,
            });
        }
        let (stop, stopped) = std::sync::mpsc::channel();
        let task = std::thread::Builder::new()
            .name("h3-request-evidence".to_owned())
            .spawn(move || {
                loop {
                    match stopped.recv_timeout(Duration::from_millis(100)) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            evidence.flush(&observer, "periodic")?;
                        }
                    }
                }
                Ok(evidence)
            })
            .map_err(|error| format!("start request evidence observer failed: {error}"))?;
        Ok(Self {
            stop: Some(stop),
            task: Some(task),
            idle: None,
            fence_diagnostics,
        })
    }

    fn finish(
        mut self,
        observer: &weneed_runtime::XhttpH3PacketEndpointObserver,
    ) -> Result<RequestEvidence, String> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let mut evidence = if let Some(task) = self.task.take() {
            task.join()
                .map_err(|_| "request evidence observer panicked".to_owned())??
        } else {
            self.idle
                .take()
                .ok_or_else(|| "idle request evidence is missing".to_owned())?
        };
        evidence.flush(observer, "monitor-finished")?;
        Ok(evidence)
    }
}

impl Drop for RequestEvidenceMonitor {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

impl RequestEvidence {
    fn new(metrics: Option<Arc<ApplicationThreadMetrics>>) -> Result<Self, String> {
        let file = std::env::var("XH3P_OBSERVATIONS_PATH")
            .ok()
            .map(|path| {
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(path)
                    .map_err(|error| format!("create request evidence failed: {error}"))
            })
            .transpose()?;
        Ok(Self {
            file,
            written: 0,
            thread_metrics: ThreadMetricsJournal::new(metrics)?,
            weaknet_diagnostics: WeaknetDiagnostics::from_environment()?,
        })
    }

    fn flush(
        &mut self,
        observer: &weneed_runtime::XhttpH3PacketEndpointObserver,
        phase: &str,
    ) -> Result<(), String> {
        self.thread_metrics.record(phase)?;
        if let Some(diagnostics) = &mut self.weaknet_diagnostics {
            diagnostics.poll(observer, phase)?;
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let observations = observer.observations_since(self.written);
        for observation in &observations {
            writeln!(
                file,
                "{} {} reliable={:?} ack={:?} ack_only={:?} close={:?} fencing={:?} attempt={:?} seq={} observation_index={}",
                observation.method(),
                observation.uri(),
                observation.reliable(),
                observation.ack(),
                observation.ack_only(),
                observation.close(),
                observation.fencing(),
                observation.attempt(),
                observation.sequence_present(),
                self.written,
            )
            .map_err(|error| format!("write request evidence failed: {error}"))?;
            self.written += 1;
        }
        file.flush()
            .map_err(|error| format!("flush request evidence failed: {error}"))?;
        Ok(())
    }
}

fn terminal_stage(stage: &str, status: &str, elapsed: Option<Duration>) {
    let elapsed_us = elapsed.map_or_else(
        || "unavailable".to_owned(),
        |value| value.as_micros().to_string(),
    );
    println!("XH3P_TERMINAL_STAGE|stage={stage}|status={status}|elapsed_us={elapsed_us}");
    let _ = std::io::stdout().flush();
}

fn record_application_result<T, E: std::fmt::Display>(
    result: Result<Result<T, E>, tokio::task::JoinError>,
    first_error: &mut Option<String>,
) {
    let error = match result {
        Ok(Ok(_)) => None,
        Ok(Err(error)) => Some(format!("application task failed: {error}")),
        Err(error) => Some(format!("application task join failed: {error}")),
    };
    if first_error.is_none() {
        *first_error = error;
    }
}

/// Completed tasks remain allocated until joined, even after their futures have
/// released application owners. Reap them during the run and retain only the
/// first failure; a failure must not abort pending siblings or skip cleanup.
fn reap_completed_applications<T: 'static, E: std::fmt::Display + 'static>(
    tasks: &mut tokio::task::JoinSet<Result<T, E>>,
    first_error: &mut Option<String>,
) {
    while let Some(result) = tasks.try_join_next() {
        record_application_result(result, first_error);
    }
}

fn print_server_lifecycle(snapshot: &weneed_runtime::H3ServerLifecycleSnapshot) {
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
        "XH3P_SERVER_LIFECYCLE|live_sessions={live_sessions}|accepted_connections={}|accepted_requests={}|completed_connections={}|completed_requests={}|transport_endpoints={}|transport_connections={}|transport_requests={}|transport_tasks={}|transport_listeners={}|peak_endpoints={}|peak_connections={}|peak_requests={}|peak_tasks={}|peak_listeners={}|observations_dropped={}|shutdown_us={shutdown_us}|peak_sampling=admission-completion|stages_dropped={}|quic_connections_before_idle={quic_before_idle}|quic_connections_after_idle={quic_after_idle}|max_connection_rtt_us={max_connection_rtt_us}|peer_close_frames_observed={}|observed_closed_connections={}|close_deadline_coverage_complete={}|idle_wait_budget_us={idle_wait_budget_us}",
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
            "XH3P_SERVER_STAGE|connection_id={connection_id}|stage={}|elapsed_us={elapsed_us}|succeeded={succeeded}",
            stage.name
        );
    }
    println!(
        "XH3P_SERVER_WORK|failed_requests={}|failed_connections={}|request_failure_records={}|request_failures_dropped={}",
        snapshot.failed_requests,
        snapshot.failed_connections,
        snapshot.request_failures.len(),
        snapshot.request_failures_dropped,
    );
    for failure in &snapshot.request_failures {
        let request = &failure.request;
        println!(
            "XH3P_REQUEST_FAILURE|request_index={}|connection_id={}|remote={}|stream_id={}|session={:?}|sequence={:?}|role={}|operation={:?}|finish_phase={:?}|scope={:?}|elapsed_us={}|error={:?}",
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
    print_server_admission(snapshot);
    let _ = std::io::stdout().flush();
}

fn print_server_admission(snapshot: &weneed_runtime::H3ServerLifecycleSnapshot) {
    let handshakes = snapshot
        .endpoint_accepted_handshakes
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    println!(
        "XH3P_ADMISSION_SUMMARY|endpoint_accepted_handshakes={handshakes}|pending_admissions={}|peak_pending_admissions={}|admission_records={}|admission_dropped={}|connection_close_records={}|connection_closes_dropped={}",
        snapshot.pending_admissions,
        snapshot.peak_pending_admissions,
        snapshot.admission_stages.len(),
        snapshot.admission_stages_dropped,
        snapshot.connection_closes.len(),
        snapshot.connection_closes_dropped,
    );
    println!(
        "XH3P_UDP_RECEIVE_BUFFER|before={:?}|requested_minimum={:?}|actual={:?}|available={}|error={:?}",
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
            "XH3P_ADMISSION_STAGE|admission_id={}|stage={}|remote={:?}|connection_id={:?}|elapsed_us={elapsed_us}|succeeded={:?}|cancelled={}|error={:?}",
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
            "XH3P_CONNECTION_CLOSE|connection_id={}|rtt_us={}|close_deadline_remaining_us={remaining_us}|close_reason={:?}|h3_shutdown_error={:?}",
            closed.connection_id,
            closed.rtt.as_micros(),
            closed.close_reason,
            closed.h3_shutdown_error,
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let result = match mode.as_str() {
        "-h" | "--help" => {
            println!(
                "Weneed Core XHTTP/3 interop peer\nUsage: weneed-xhttp-h3-interop-peer <keygen|client|server|echo> [ARGS]"
            );
            Ok(())
        }
        "-V" | "--version" => {
            println!(
                "Weneed Core {} (XHTTP/3 interop peer)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        "keygen" => run_keygen(),
        "client" => run_client(&args.collect::<Vec<_>>()),
        "server" => run_server(&args.collect::<Vec<_>>()),
        "echo" => run_echo(&args.collect::<Vec<_>>()),
        other => Err(format!("unknown mode: {other}")),
    };
    match result {
        Ok(()) => {}
        Err(error) => {
            eprintln!("XH3P_ERROR|{error}");
            std::process::exit(1);
        }
    }
}

struct RejectResolver;

impl weneed_routing_core::Resolver for RejectResolver {
    fn lookup(
        &self,
        _domain: &weneed_routing_core::DomainName,
        _query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        Err(weneed_routing_core::ResolveError::failed(
            "AsIs routing must not resolve in the interop peer",
        ))
    }
}

struct EchoDialer {
    endpoint: SocketAddr,
}

impl weneed_routing_core::Dialer for EchoDialer {
    type Connection = TcpStream;

    fn dial(
        &self,
        _target: &weneed_routing_core::Destination,
    ) -> Result<Self::Connection, weneed_routing_core::DialError> {
        TcpStream::connect(self.endpoint)
            .map_err(|error| weneed_routing_core::DialError::new(error.to_string()))
    }
}

#[derive(Clone, Copy)]
struct FirstAddress;

impl weneed_routing_core::AddressSelector for FirstAddress {
    fn select(&self, _addresses: &[std::net::IpAddr]) -> usize {
        0
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "interop peer server mode end-to-end assembly and terminal assertion harness"
)]
fn run_server(args: &[String]) -> Result<(), String> {
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut decryption = "none".to_owned();
    let mut kill_flag: Option<String> = None;
    let mut stop_flag: Option<String> = None;
    let mut bind = "127.0.0.1:0".to_owned();
    let mut echo_read_timeout = ECHO_READ_TIMEOUT;
    let mut echo_connections = 1_usize;
    let mut external_echo = None;
    let mut echo_options_set = false;
    let mut index = 0;
    while let Some(flag) = args.get(index).map(String::as_str) {
        match flag {
            "--cert" => {
                cert = Some(args.get(index + 1).ok_or("missing --cert value")?.clone());
                index += 1;
            }
            "--key" => {
                key = Some(args.get(index + 1).ok_or("missing --key value")?.clone());
                index += 1;
            }
            "--decryption" => {
                decryption.clone_from(args.get(index + 1).ok_or("missing --decryption value")?);
                index += 1;
            }
            "--kill-flag" => {
                kill_flag = Some(
                    args.get(index + 1)
                        .ok_or("missing --kill-flag value")?
                        .clone(),
                );
                index += 1;
            }
            "--stop-flag" => {
                stop_flag = Some(
                    args.get(index + 1)
                        .ok_or("missing --stop-flag value")?
                        .clone(),
                );
                index += 1;
            }
            // 重启复用同一端口(echo 单连接,会话间重启)。
            "--bind" => {
                bind.clone_from(args.get(index + 1).ok_or("missing --bind value")?);
                index += 1;
            }
            "--external-echo" => {
                external_echo = Some(parse_echo_endpoint(
                    args.get(index + 1).ok_or("missing --external-echo value")?,
                    false,
                )?);
                index += 1;
            }
            "--banner-echo" => echo_options_set = true,
            "--echo-read-timeout-secs" => {
                echo_options_set = true;
                let value = args
                    .get(index + 1)
                    .ok_or("missing --echo-read-timeout-secs value")?;
                echo_read_timeout = Duration::from_secs(
                    value
                        .parse::<u64>()
                        .map_err(|error| format!("bad --echo-read-timeout-secs: {error}"))?,
                );
                index += 1;
            }
            // 共用一个服务端进程(echo 不再单发,消除每会话重启服务端的
            "--echo-connections" => {
                echo_options_set = true;
                let value = args
                    .get(index + 1)
                    .ok_or("missing --echo-connections value")?;
                echo_connections = value
                    .parse::<usize>()
                    .map_err(|error| format!("bad --echo-connections: {error}"))?;
                index += 1;
            }
            other => return Err(format!("unknown server flag: {other}")),
        }
        index += 1;
    }
    let cert = cert.ok_or("server mode requires --cert")?;
    let key = key.ok_or("server mode requires --key")?;
    let kill_flag = kill_flag.ok_or("server mode requires --kill-flag")?;
    let stop_flag = stop_flag.ok_or("server mode requires --stop-flag")?;
    if external_echo.is_some() && echo_options_set {
        return Err(
            "echo fixture options belong to the echo subcommand when --external-echo is set"
                .to_owned(),
        );
    }

    // 客户端经本服务端做两段式回声时需要 banner 触发冲刷(服务端 EchoDialer
    // 恒拨自有 echo,客户端 establish 的 banner 来源;Go 客户端方向保持
    let banner_echo = args.iter().any(|arg| arg == "--banner-echo");
    let (echo_addr, echo) = if let Some(address) = external_echo {
        (address, None)
    } else {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        let echo = EchoOwner::spawn(
            listener,
            banner_echo.then_some(CLIENT_ECHO_BANNER),
            echo_read_timeout,
            echo_connections,
            Some(stop_flag.clone()),
            EchoAcceptLifetime::PerConnection,
            "embedded-server",
        );
        (address, Some(echo))
    };

    let core = weneed_config_adapter::parse_core_config_json(&format!(
        r#"{{
            "inbounds":[{{
                "protocol":"vless","port":443,
                "settings":{{
                    "clients":[{{"id":"{VLESS_UUID}","email":"h3-interop@example.com"}}],
                    "decryption":"{decryption}"
                }}
            }}],
            "outbounds":[{{"protocol":"direct","tag":"selected"}}]
        }}"#
    ))
    .map_err(|error| format!("server core config rejected: {error}"))?;
    let first_inbound = core
        .inbounds()
        .first()
        .ok_or("server core config missing inbound")?;
    let vless_service = Arc::new(
        weneed_runtime::VlessTcpService::from_plans(
            first_inbound,
            core.outbounds(),
            core.routing(),
            RejectResolver,
            EchoDialer {
                endpoint: echo_addr,
            },
            FirstAddress,
        )
        .map_err(|error| format!("vless service build failed: {error}"))?,
    );

    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert)
        .map_err(|error| format!("read certificate PEM: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("parse certificate PEM: {error}"))?;
    let private_key = PrivateKeyDer::from_pem_file(&key)
        .map_err(|error| format!("read private key PEM: {error}"))?;
    let server_config = tls::server_config(certificates, private_key)
        .map_err(|error| format!("server TLS config failed: {error}"))?;
    let plan = weneed_config_adapter::parse_xhttp_json(
        r#"{"mode":"packet-up","path":"/xhttp/","scMaxEachPostBytes":131072,"scMaxBufferedPosts":8}"#,
    )
    .map_err(|error| format!("xhttp plan rejected: {error}"))?;
    let server = weneed_runtime::XhttpH3PacketServerEndpoint::spawn(
        bind.parse::<SocketAddr>()
            .map_err(|error| format!("bad --bind: {error}"))?,
        &plan,
        server_config,
    )
    .map_err(|error| format!("server endpoint spawn failed: {error}"))?;
    println!(
        "XH3P_READY|role=server|addr={}|echo={echo_addr}|echo_mode={}",
        server.local_address(),
        if external_echo.is_some() {
            "external"
        } else {
            "embedded"
        },
    );
    std::io::stdout().flush().ok();

    let app_thread_metrics = ApplicationThreadMetrics::from_environment();
    let runtime = application_runtime(app_thread_metrics.as_ref())?;
    let applications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observer = server.observer();
    let evidence_monitor =
        RequestEvidenceMonitor::start(observer.clone(), app_thread_metrics.clone())?;
    let applications_result = runtime.block_on({
        let server = &server;
        let vless_service = Arc::clone(&vless_service);
        let applications = Arc::clone(&applications);
        let app_thread_metrics = app_thread_metrics.clone();
        let fence_diagnostics = evidence_monitor.fence_diagnostics.clone();
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            let mut first_error = None;
            loop {
                reap_completed_applications(&mut tasks, &mut first_error);
                if std::path::Path::new(&kill_flag).exists() {
                    // fenced-retry 触发：服务端按 QUIC 层强断全部存活连接。
                    if let Some(diagnostics) = &fence_diagnostics {
                        diagnostics.before(0x100);
                    }
                    server.close_connections_abrupt(0x100, b"server fenced-retry trigger");
                    if let Some(diagnostics) = &fence_diagnostics {
                        diagnostics.after(0x100);
                    }
                    let _ = std::fs::remove_file(&kill_flag);
                }
                if std::path::Path::new(&stop_flag).exists() {
                    break;
                }
                match server.take_ready_application() {
                    Ok(Some(application)) => {
                        applications.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        let future =
                            Arc::clone(&vless_service).handle_xhttp_application(application);
                        if let Some(metrics) = &app_thread_metrics {
                            let guard = metrics.start_application();
                            tasks.spawn(async move {
                                let _guard = guard;
                                future.await
                            });
                        } else {
                            tasks.spawn(future);
                        }
                    }
                    Ok(None) => tokio::time::sleep(Duration::from_millis(2)).await,
                    Err(error) => {
                        first_error
                            .get_or_insert_with(|| format!("application handoff failed: {error}"));
                        break;
                    }
                }
            }
            terminal_stage("application_join", "start", None);
            let application_join_started = std::time::Instant::now();
            terminal_debug("accept loop broken, joining application tasks");
            while let Some(result) = tasks.join_next().await {
                record_application_result(result, &mut first_error);
            }
            terminal_stage(
                "application_join",
                if first_error.is_some() {
                    "failed"
                } else {
                    "ok"
                },
                Some(application_join_started.elapsed()),
            );
            terminal_debug("application tasks joined");
            first_error.map_or(Ok(()), Err)
        }
    });

    if let Some(echo) = &echo {
        echo.stop();
    }
    terminal_debug("observations dumping");
    terminal_debug("calling server.shutdown()");
    terminal_stage("server_total", "start", None);
    let server_shutdown_started = std::time::Instant::now();
    let report_result = server.shutdown();
    let server_shutdown_elapsed = server_shutdown_started.elapsed();
    let snapshot = observer.snapshot();
    let mut request_evidence_result = evidence_monitor.finish(&observer);
    let observations = observer.observations();
    print_server_lifecycle(&snapshot);
    terminal_stage(
        "server_total",
        if report_result.is_ok() {
            "ok"
        } else {
            "failed"
        },
        Some(server_shutdown_elapsed),
    );
    if let Ok(request_evidence) = &request_evidence_result {
        println!(
            "XH3P_OBSERVATIONS_FINAL|written={}|accepted_requests={}|complete={}|dropped={}",
            request_evidence.written,
            snapshot.accepted_requests,
            request_evidence.file.is_some()
                && request_evidence.written == snapshot.accepted_requests
                && snapshot.observations_dropped == 0,
            snapshot.observations_dropped,
        );
    }
    terminal_debug("server.shutdown() returned, joining echo");
    terminal_stage("echo_join", "start", None);
    let echo_join_started = std::time::Instant::now();
    let echo_result = echo.map(EchoOwner::join).transpose();
    terminal_stage(
        "echo_join",
        if echo_result.is_ok() { "ok" } else { "failed" },
        Some(echo_join_started.elapsed()),
    );
    terminal_debug("echo joined");
    let before_metrics = match &mut request_evidence_result {
        Ok(evidence) => evidence.thread_metrics.record("before-runtime-drop"),
        Err(_) => Ok(()),
    };
    if let Some(metrics) = &app_thread_metrics {
        metrics.print("before-runtime-drop");
    }
    drop(runtime);
    if let Some(metrics) = &app_thread_metrics {
        metrics.print("after-runtime-drop");
    }
    let after_metrics = match &mut request_evidence_result {
        Ok(evidence) => evidence.thread_metrics.record("after-runtime-drop"),
        Err(_) => Ok(()),
    };
    request_evidence_result?;
    let report =
        report_result.map_err(|error| format!("server endpoint shutdown failed: {error}"))?;
    applications_result?;
    echo_result?;
    before_metrics?;
    after_metrics?;
    if let Some(metrics) = &app_thread_metrics {
        metrics.check_stopped()?;
    }

    let packet_ups = observations
        .iter()
        .filter(|observation| observation.sequence_present())
        .count();
    let attaches = observations
        .iter()
        .filter(|observation| {
            observation.reliable().is_some()
                && observation.ack_only().is_none()
                && observation.close().is_none()
                && !observation.sequence_present()
        })
        .count();
    let resume_attempts: Vec<String> = observations
        .iter()
        .filter_map(|observation| observation.attempt().map(str::to_owned))
        .collect();
    if report.transport() != weneed_h3_transport::task_runtime::Snapshot::ZERO {
        return Err(format!(
            "server transport residue: {:?}",
            report.transport()
        ));
    }
    if report.live_sessions() != 0 {
        return Err(format!(
            "server live sessions residue: {}",
            report.live_sessions()
        ));
    }
    println!(
        "XH3P_TERMINAL|role=server|apps={}|posts={packet_ups}|attaches={attaches}|resume_attempts={}|connections={}|requests={}|live=0|transport_endpoints=0|transport_connections=0|transport_requests=0|transport_tasks=0|transport_listeners=0|server_rebind=true",
        applications.load(std::sync::atomic::Ordering::Acquire),
        resume_attempts.join(","),
        report.accepted_connections(),
        report.accepted_requests(),
    );
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "interop peer client mode end-to-end assembly and terminal assertion harness"
)]
fn run_client(args: &[String]) -> Result<(), String> {
    let mut server: Option<SocketAddr> = None;
    let mut sni = "localhost".to_owned();
    let mut ca: Option<String> = None;
    let mut encryption = "none".to_owned();
    let mut payload_bytes = 48 * 1024_usize;
    let mut fenced = false;
    let mut no_own_echo = false;
    let mut echo_read_timeout = ECHO_READ_TIMEOUT;
    let mut index = 0;
    while let Some(flag) = args.get(index).map(String::as_str) {
        match flag {
            "--server" => {
                server = Some(
                    args.get(index + 1)
                        .ok_or("missing --server value")?
                        .parse()
                        .map_err(|error| format!("bad --server: {error}"))?,
                );
                index += 1;
            }
            "--sni" => {
                sni.clone_from(args.get(index + 1).ok_or("missing --sni value")?);
                index += 1;
            }
            "--ca" => {
                ca = Some(args.get(index + 1).ok_or("missing --ca value")?.clone());
                index += 1;
            }
            "--encryption" => {
                encryption.clone_from(args.get(index + 1).ok_or("missing --encryption value")?);
                index += 1;
            }
            "--payload" => {
                payload_bytes = args
                    .get(index + 1)
                    .ok_or("missing --payload value")?
                    .parse()
                    .map_err(|error| format!("bad --payload: {error}"))?;
                index += 1;
            }
            "--fenced" => fenced = true,
            // 运行时,客户端自有 echo 不会被拨号——跳过 spawn 与 join,banner
            // 改由服务端 echo 经会话送达(占位目的地,服务端忽略)。
            "--no-own-echo" => no_own_echo = true,
            "--echo-read-timeout-secs" => {
                let value = args
                    .get(index + 1)
                    .ok_or("missing --echo-read-timeout-secs value")?;
                echo_read_timeout = Duration::from_secs(
                    value
                        .parse::<u64>()
                        .map_err(|error| format!("bad --echo-read-timeout-secs: {error}"))?,
                );
                index += 1;
            }
            other => return Err(format!("unknown client flag: {other}")),
        }
        index += 1;
    }
    let server = server.ok_or("client mode requires --server")?;
    let ca = ca.ok_or("client mode requires --ca")?;

    // echo 目标（本进程内）;VLESS 请求目的地即它,Go 服务端 freedom 直连。
    // banner 先行:Go 服务端的
    // VLESS 响应头经 BufferedWriter 惰性冲刷,随首个下行负载字节交付;
    // 静默目标 + 客户端半双工 establish 会互相等待。banner 触发冲刷,
    // 客户端建链后先核验 banner 再做两段式回声。
    let own_echo = if no_own_echo {
        None
    } else {
        let echo_listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let echo_addr = echo_listener.local_addr().map_err(|e| e.to_string())?;
        Some((
            echo_addr,
            EchoOwner::spawn(
                echo_listener,
                Some(CLIENT_ECHO_BANNER),
                echo_read_timeout,
                1,
                None,
                EchoAcceptLifetime::PerConnection,
                "embedded-client",
            ),
        ))
    };
    let echo_addr = own_echo.as_ref().map_or_else(
        || SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        |(addr, _)| *addr,
    );

    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(&ca)
        .map_err(|error| format!("read CA PEM: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("parse CA PEM: {error}"))?
    {
        roots.add(certificate).map_err(|error| error.to_string())?;
    }

    let outbound = parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"{CLIENT_TAG}",
            "settings":{{
                "address":"{}","port":{},"id":"{VLESS_UUID}",
                "encryption":"{encryption}"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"tls",
                "tlsSettings":{{"serverName":"{sni}","alpn":["h3"]}},
                "xhttpSettings":{{
                    "host":"{sni}","path":"/xhttp/","mode":"packet-up",
                    "uplinkDataPlacement":"body","scMaxEachPostBytes":131072,
                    "scMaxBufferedPosts":8,
                    "xmux":{{"maxConnections":1,"hMaxRequestTimes":60}}
                }}
            }}
        }}"#,
        server.ip(),
        server.port()
    ))
    .map_err(|error| format!("client outbound config rejected: {error}"))?;
    let client = Arc::new(
        VlessXhttpH3ClientEndpointPlan::from_outbound(
            &outbound,
            VlessXhttpH3ClientEndpointPolicy::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Duration::from_secs(5),
            )
            .map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("client endpoint plan rejected: {error}"))?
        .spawn(server, roots)
        .map_err(|error| format!("client endpoint spawn failed: {error}"))?,
    );

    let payload = pattern_bytes(payload_bytes);
    let destination = weneed_routing_core::Destination::new(
        weneed_routing_core::Network::Tcp,
        weneed_routing_core::Host::Ip(echo_addr.ip()),
        echo_addr.port(),
    );
    let session = client.establish(
        &destination,
        Instant::now() + Duration::from_secs(20),
        &weneed_runtime::CancellationToken::new(),
    );
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            return Err(format!("client establish failed: {error}"));
        }
    };
    let (mut reader, mut writer) = session.into_parts();

    let half = payload.len() / 2;
    let budget = Duration::from_mins(1);
    let banner = read_exact_all_generic(&mut reader, CLIENT_ECHO_BANNER.len(), budget)?;
    if banner != CLIENT_ECHO_BANNER {
        return Err("client echo banner mismatch".to_owned());
    }
    let (first_slice, second_slice) = payload
        .split_at_checked(half)
        .ok_or("payload split out of range")?;
    let write_first = first_slice.to_vec();
    let write_second = second_slice.to_vec();
    writer
        .write_all(&write_first)
        .map_err(|error| format!("client write phase 1 failed: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("client flush phase 1 failed: {error}"))?;
    let first = read_exact_all_generic(&mut reader, half, budget)?;
    if first != write_first {
        return Err("client phase-1 echo mismatch".to_owned());
    }

    if fenced {
        // fenced-retry 触发：客户端按 QUIC 层强断全部物化 parent（上传/下
        // 行同断）,reliable 客户端必须以 resume 断点续传。
        client.close_connections_abrupt(0x100, b"client fenced-retry trigger");
    }

    writer
        .write_all(&write_second)
        .map_err(|error| format!("client write phase 2 failed: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("client flush phase 2 failed: {error}"))?;
    let second = read_exact_all_generic(&mut reader, payload.len() - half, budget)?;
    if second != write_second {
        return Err("client phase-2 echo mismatch (fenced continuation broken)".to_owned());
    }
    writer
        .close_write()
        .map_err(|error| format!("client close_write failed: {error}"))?;

    // 受控关闭形态（L1 语义）：close_write 即客户端发起会话终结的终态动作,
    // 之后下行读面上 typed "reliable downlink is closed" 而非 EOF;
    // sessions_aborted=1 是该形态的期望终值（endpoint shutdown 与会话终局
    // 收尾竞态,Go 服务端随后正常结束会话;服务端侧 EndOfStream 先行形态
    // 的 0 值由链路测试断言覆盖）。
    let report = client.shutdown();
    if let Some((_, echo)) = own_echo {
        echo.join()?;
    }
    let capability = report.packet_ack_capability();
    if capability != VlessXhttpPacketAckCapability::Supported {
        return Err(format!("packet ACK capability mismatch: {capability:?}"));
    }
    if report.parent_pools_failed() != 0
        || report.parent_pools_closed() != report.parent_pools_observed()
    {
        return Err(format!("client pool lifecycle residue: {report:?}"));
    }
    println!(
        "XH3P_TERMINAL|role=client|fenced={fenced}|payload={payload_bytes}|sessions_aborted={}|pools={}/{}|failed={}|ack=Supported",
        report.sessions_aborted(),
        report.parent_pools_closed(),
        report.parent_pools_observed(),
        report.parent_pools_failed(),
    );
    Ok(())
}

fn read_exact_all_generic<R: std::io::Read>(
    reader: &mut R,
    total: usize,
    budget: Duration,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + budget;
    let mut output = vec![0_u8; total];
    let mut filled = 0_usize;
    while filled < total {
        if Instant::now() >= deadline {
            return Err(format!("read timed out at {filled}/{total} bytes"));
        }
        let Some(tail) = output.get_mut(filled..) else {
            break;
        };
        let count = reader
            .read(tail)
            .map_err(|error| format!("read failed: {error}"))?;
        if count == 0 {
            return Err(format!("stream ended early at {filled}/{total} bytes"));
        }
        filled += count;
    }
    Ok(output)
}

fn run_keygen() -> Result<(), String> {
    let secret_bytes = [0x42_u8; X25519_KEY_LEN];
    let public_bytes = x25519_public_key(&secret_bytes).map_err(|error| error.to_string())?;
    let secret = base64url_no_pad(&secret_bytes);
    let public = base64url_no_pad(&public_bytes);
    println!("VLESS_DECRYPTION=mlkem768x25519plus.random.60s.100-35-35.{secret}");
    println!("VLESS_ENCRYPTION=mlkem768x25519plus.random.0rtt.100-35-35.{public}");
    Ok(())
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let Some(&first) = chunk.first() else {
            continue;
        };
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        if let Some(&b) = TABLE.get(usize::from(first >> 2)) {
            output.push(char::from(b));
        }
        if let Some(&b) = TABLE.get(usize::from(((first & 0x03) << 4) | (second >> 4))) {
            output.push(char::from(b));
        }
        if chunk.len() > 1
            && let Some(&b) = TABLE.get(usize::from(((second & 0x0f) << 2) | (third >> 6)))
        {
            output.push(char::from(b));
        }
        if chunk.len() > 2
            && let Some(&b) = TABLE.get(usize::from(third & 0x3f))
        {
            output.push(char::from(b));
        }
    }
    output
}

fn pattern_bytes(total: usize) -> Vec<u8> {
    (0..total)
        .map(|index| {
            let [low, ..] = u32::try_from(index)
                .unwrap_or(0)
                .wrapping_mul(31)
                .wrapping_add(7)
                .to_le_bytes();
            low
        })
        .collect()
}

/// 客户端模式 echo 目标的先行 banner（触发 Go 服务端 VLESS 响应头冲刷）。
const CLIENT_ECHO_BANNER: &[u8; 16] = b"XH3P-BANNER-0001";

/// 放宽——lossy QUIC 链接下服务端终局排干变慢,会话后空闲读容易先超）。
const ECHO_READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct EchoReport {
    accepted: usize,
    spawned: usize,
    completed: usize,
    worker_errors: usize,
    panics: usize,
    first_worker_error: Option<String>,
    transport_error: Option<String>,
}

#[derive(Clone, Copy)]
enum EchoAcceptLifetime {
    /// Original embedded/default fixture: 45 seconds for each next accept.
    PerConnection,
    /// Explicit standalone mode: keep accepting until stop or this deadline.
    UntilStop { deadline: Instant },
}

impl EchoAcceptLifetime {
    fn from_options(until_stop: bool, max_runtime_secs: Option<u64>) -> Result<Self, String> {
        match (until_stop, max_runtime_secs) {
            (false, None) => Ok(Self::PerConnection),
            (true, Some(seconds)) if seconds > 0 => Instant::now()
                .checked_add(Duration::from_secs(seconds))
                .map(|deadline| Self::UntilStop { deadline })
                .ok_or_else(|| "--max-runtime-secs exceeds the monotonic clock range".to_owned()),
            (true, _) => Err("--accept-until-stop requires positive --max-runtime-secs".to_owned()),
            (false, Some(_)) => Err("--max-runtime-secs requires --accept-until-stop".to_owned()),
        }
    }

    fn expired(self) -> bool {
        matches!(self, Self::UntilStop { deadline } if Instant::now() >= deadline)
    }
}

impl EchoReport {
    fn record_worker(&mut self, result: std::thread::Result<Result<(), String>>) {
        self.completed += 1;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                // Preserve the existing fixture policy: worker application
                // errors are observed, but do not become a transport failure.
                self.worker_errors += 1;
                self.first_worker_error.get_or_insert(error);
            }
            Err(_) => {
                self.panics += 1;
                self.transport_error
                    .get_or_insert_with(|| "echo worker panicked".to_owned());
            }
        }
    }

    fn print(&self, label: &str) {
        println!(
            "XH3P_ECHO_LIFECYCLE|role={label}|accepted={}|spawned={}|completed={}|worker_errors={}|panics={}|active={}|transport_ok={}|first_worker_error={:?}|transport_error={:?}",
            self.accepted,
            self.spawned,
            self.completed,
            self.worker_errors,
            self.panics,
            self.spawned.saturating_sub(self.completed),
            self.transport_error.is_none(),
            self.first_worker_error,
            self.transport_error,
        );
    }
}

/// Owns the accept thread through setup and error paths as well as normal exit.
/// Its stop signal only stops accepting; admitted workers retain their existing
/// read timeout and normal EOF/half-close behavior, and are all joined.
struct EchoOwner {
    task: Option<std::thread::JoinHandle<EchoReport>>,
    stop: Arc<AtomicBool>,
    label: &'static str,
}

impl EchoOwner {
    fn spawn(
        listener: TcpListener,
        banner: Option<&'static [u8]>,
        read_timeout: Duration,
        max_connections: usize,
        stop_flag: Option<String>,
        accept_lifetime: EchoAcceptLifetime,
        label: &'static str,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        Self {
            task: Some(spawn_echo(
                listener,
                banner,
                read_timeout,
                max_connections,
                stop_flag,
                Some(Arc::clone(&stop)),
                accept_lifetime,
            )),
            stop,
            label,
        }
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    fn join(mut self) -> Result<EchoReport, String> {
        let task = self
            .task
            .take()
            .ok_or_else(|| "echo task already joined".to_owned())?;
        join_echo(task, self.label)
    }
}

impl Drop for EchoOwner {
    fn drop(&mut self) {
        self.stop();
        if let Some(task) = self.task.take()
            && let Err(error) = join_echo(task, self.label)
        {
            // A preceding setup/application error remains the primary result;
            // cleanup failures are still visible instead of detaching workers.
            eprintln!("XH3P_ECHO_CLEANUP_ERROR|{error}");
        }
    }
}

fn join_echo(task: std::thread::JoinHandle<EchoReport>, label: &str) -> Result<EchoReport, String> {
    let report = task.join().map_err(|_| "echo thread panicked".to_owned())?;
    report.print(label);
    if let Some(error) = &report.transport_error {
        Err(error.clone())
    } else {
        Ok(report)
    }
}

fn run_echo(args: &[String]) -> Result<(), String> {
    let mut bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut stop_flag = None;
    let mut max_connections = 1;
    let mut timeout = ECHO_READ_TIMEOUT;
    let mut banner = None;
    let mut accept_until_stop = false;
    let mut max_runtime_secs = None;
    let mut index = 0;
    while let Some(flag) = args.get(index).map(String::as_str) {
        if flag == "--banner-echo" {
            banner = Some(CLIENT_ECHO_BANNER.as_slice());
            index += 1;
            continue;
        }
        if flag == "--accept-until-stop" {
            accept_until_stop = true;
            index += 1;
            continue;
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing {flag} value"))?;
        match flag {
            "--bind" => bind = parse_echo_endpoint(value, true)?,
            "--stop-flag" => stop_flag = Some(value.clone()),
            "--max-runtime-secs" => {
                max_runtime_secs = Some(
                    value
                        .parse::<u64>()
                        .map_err(|e| format!("bad {flag}: {e}"))?,
                );
            }
            "--echo-connections" => {
                max_connections = value
                    .parse::<usize>()
                    .map_err(|e| format!("bad {flag}: {e}"))?;
            }
            "--echo-read-timeout-secs" => {
                timeout = Duration::from_secs(
                    value
                        .parse::<u64>()
                        .map_err(|e| format!("bad {flag}: {e}"))?,
                );
            }
            _ => return Err(format!("unknown echo flag: {flag}")),
        }
        index += 2;
    }
    let stop_flag = stop_flag.ok_or("echo mode requires --stop-flag")?;
    if max_connections == 0 || timeout.is_zero() {
        return Err("echo connection budget and read timeout must be nonzero".to_owned());
    }
    let accept_lifetime = EchoAcceptLifetime::from_options(accept_until_stop, max_runtime_secs)?;
    let listener = TcpListener::bind(bind).map_err(|error| format!("echo bind failed: {error}"))?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let echo = EchoOwner::spawn(
        listener,
        banner,
        timeout,
        max_connections,
        Some(stop_flag),
        accept_lifetime,
        "echo",
    );
    println!(
        "XH3P_READY|role=echo|addr={address}|accept_until_stop={accept_until_stop}|max_runtime_secs={}",
        max_runtime_secs.map_or_else(|| "unavailable".to_owned(), |seconds| seconds.to_string()),
    );
    let _ = std::io::stdout().flush();
    let result = echo.join();
    let rebind = TcpListener::bind(address)
        .map(drop)
        .map_err(|error| format!("echo TCP rebind failed: {error}"));
    let report = result?;
    rebind?;
    println!(
        "XH3P_TERMINAL|role=echo|accepted={}|spawned={}|completed={}|worker_errors={}|panics={}|active=0|tcp_rebind=true",
        report.accepted, report.spawned, report.completed, report.worker_errors, report.panics,
    );
    Ok(())
}

/// echo 目标：顺序接受至多 `max_connections` 条连接,每条可选先行 banner,
/// 然后全双工回声直到对端关闭写侧,最后关闭写侧。
fn spawn_echo(
    listener: TcpListener,
    banner: Option<&'static [u8]>,
    read_timeout: Duration,
    max_connections: usize,
    stop_flag: Option<String>,
    stop: Option<Arc<AtomicBool>>,
    accept_lifetime: EchoAcceptLifetime,
) -> std::thread::JoinHandle<EchoReport> {
    std::thread::spawn(move || {
        let mut report = EchoReport::default();
        if let Err(error) = listener.set_nonblocking(true) {
            report.transport_error = Some(format!("echo nonblocking failed: {error}"));
            return report;
        }
        let mut workers: Vec<std::thread::JoinHandle<Result<(), String>>> = Vec::new();
        'connections: for _ in 0..max_connections {
            let deadline = Instant::now() + Duration::from_secs(45);
            let socket = loop {
                // Explicit standalone lifetime is checked on every iteration,
                // even while connections keep arriving. A late stop signal
                // cannot turn an expired lifetime into a successful run.
                if accept_lifetime.expired() {
                    report.transport_error = Some("echo maximum runtime expired".to_owned());
                    break 'connections;
                }
                // 预留连接预算永远等不到的第 N+1 条连接不再以 45s 超时
                // 错误收场(修复 cell 末端 echo accept timed out 伪 stall)。
                if stop_flag
                    .as_ref()
                    .is_some_and(|path| std::path::Path::new(path).exists())
                    || stop
                        .as_ref()
                        .is_some_and(|signal| signal.load(Ordering::Acquire))
                {
                    break 'connections;
                }
                // 不再囤积到进程终局(长 soak 下每会话一条 echo 连接，囤积
                // 会把线程句柄累积成单调泄漏假象;join 语义不变——panic 仍
                // 升级为 echo 线程失败，worker 应用错误沿用原终局的不升
                // 级口径)。
                let mut index = 0;
                while index < workers.len() {
                    let Some(worker_ref) = workers.get(index) else {
                        break;
                    };
                    if worker_ref.is_finished() {
                        let worker = workers.swap_remove(index);
                        report.record_worker(worker.join());
                        if report.transport_error.is_some() {
                            break 'connections;
                        }
                    } else {
                        index += 1;
                    }
                }
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if matches!(accept_lifetime, EchoAcceptLifetime::PerConnection)
                            && Instant::now() >= deadline
                        {
                            report.transport_error = Some("echo accept timed out".to_owned());
                            break 'connections;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => {
                        report.transport_error = Some(format!("echo accept failed: {error}"));
                        break 'connections;
                    }
                }
            };
            // 每连接独立线程：一条卡住的连接不再阻塞后续连接的 banner/回声
            report.accepted += 1;
            match std::thread::Builder::new()
                .spawn(move || serve_echo_connection(socket, banner, read_timeout))
            {
                Ok(worker) => {
                    report.spawned += 1;
                    workers.push(worker);
                }
                Err(error) => {
                    report.transport_error = Some(format!("echo worker spawn failed: {error}"));
                    break;
                }
            }
        }
        for worker in workers {
            report.record_worker(worker.join());
        }
        report
    })
}

fn serve_echo_connection(
    mut socket: TcpStream,
    banner: Option<&'static [u8]>,
    read_timeout: Duration,
) -> Result<(), String> {
    socket
        .set_nonblocking(false)
        .map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(read_timeout))
        .map_err(|error| error.to_string())?;
    if let Some(banner) = banner {
        socket
            .write_all(banner)
            .map_err(|error| format!("echo banner write failed: {error}"))?;
    }
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = socket
            .read(&mut buffer)
            .map_err(|error| format!("echo read failed: {error}"))?;
        if count == 0 {
            break;
        }
        let Some(slice) = buffer.get(..count) else {
            return Err("echo read length exceeded buffer".to_owned());
        };
        socket
            .write_all(slice)
            .map_err(|error| format!("echo write failed: {error}"))?;
    }
    socket
        .shutdown(Shutdown::Write)
        .map_err(|error| format!("echo shutdown failed: {error}"))?;
    Ok(())
}

#[cfg(test)]
#[path = "xhttp_h3_interop_peer/echo_fixture_tests.rs"]
mod echo_fixture_tests;

#[cfg(test)]
#[path = "xhttp_h3_interop_peer/application_task_tests.rs"]
mod application_task_tests;
