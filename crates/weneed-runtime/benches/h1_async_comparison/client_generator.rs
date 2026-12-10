// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as AsyncTcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use weneed_routing_core::{Destination, Host, Network};
use weneed_runtime::{
    CancellationToken, PlatformNetwork, PlatformNetworkReport, VlessBodyMode,
    VlessXhttpH1ClientEndpoint, VlessXhttpH1ClientEndpointPlan, VlessXhttpH1ClientEndpointReport,
    VlessXhttpPacketAckCapability,
};

#[cfg(feature = "experimental-h1-async-client")]
use super::ack_qualification::ClientQualification;
use super::common::{
    self, Context, Control, Gauge, IO_TIMEOUT, LiveGuard, Profile, RoundSummary, SLOW_CHUNK,
    SLOW_DELAY, Shape, TARGET_READY, emit, failure,
};

const OPEN_BYTES: usize = 24;
const READY_BYTES: usize = 25;
const TERMINAL_BYTES: usize = 17;
const CLIENT_STACK_BYTES: usize = 512 * 1024;

#[derive(Clone)]
struct Measurements {
    sequence: usize,
    shape: Shape,
    establish_us: u128,
    first_byte_us: u128,
    exchange_us: u128,
    close_us: u128,
    e2e_us: u128,
    thread_queue_us: u128,
    task_queue_us: Option<u128>,
    upload_wait_count: usize,
    upload_wait_us: u128,
    payload_hash: String,
    protocol_session_id: String,
    completed_at: Instant,
    close_trace: Option<String>,
}

#[derive(Default)]
struct PacketTotals {
    attempts: u64,
    retries: u64,
    exact_acked: u64,
    unconfirmed: u64,
    failed_operations: u64,
}

impl PacketTotals {
    fn fields(&self) -> String {
        if cfg!(feature = "experimental-h1-async") {
            format!(
                "packet_metrics_scope=calling_client_worker|packet_attempts={}|packet_retries={}|packet_exact_acked={}|packet_unconfirmed_deliveries={}|packet_failed_operations={}",
                self.attempts,
                self.retries,
                self.exact_acked,
                self.unconfirmed,
                self.failed_operations
            )
        } else {
            "packet_metrics_scope=unavailable|packet_attempts=unavailable|packet_retries=unavailable|packet_exact_acked=unavailable|packet_unconfirmed_deliveries=unavailable|packet_failed_operations=unavailable".to_owned()
        }
    }
}

fn report_session(context: &Context, measurement: &Measurements) {
    let thread_queue = measurement.task_queue_us.map_or_else(
        || measurement.thread_queue_us.to_string(),
        |_| "not_applicable".to_owned(),
    );
    let task_queue = measurement
        .task_queue_us
        .map_or_else(|| "not_applicable".to_owned(), |value| value.to_string());
    emit(
        context,
        "SESSION",
        &format!(
            "sequence={}|wave={}|shape={}|clean=true|establish_us={}|first_byte_us={}|exchange_us={}|close_us={}|e2e_us={}|thread_queue_us={thread_queue}|task_queue_us={task_queue}|upload_wait_count={}|upload_wait_us={}|bytes_up={}|bytes_down={}|payload_sha256={}|protocol_session_id={}|product_eof=true|cancelled=false|close_trace={}",
            measurement.sequence,
            measurement.sequence / context.config.concurrency + 1,
            measurement.shape.name(),
            measurement.establish_us,
            measurement.first_byte_us,
            measurement.exchange_us,
            measurement.close_us,
            measurement.e2e_us,
            measurement.upload_wait_count,
            measurement.upload_wait_us,
            context.config.payload_bytes,
            context.config.payload_bytes,
            measurement.payload_hash,
            measurement.protocol_session_id,
            measurement.close_trace.as_deref().unwrap_or("disabled")
        ),
    );
}

fn report_failure(
    context: &Context,
    sequence: Option<usize>,
    stage: &str,
    error: &io::Error,
    elapsed: Duration,
) {
    emit(
        context,
        "SESSION",
        &format!(
            "sequence={}|clean=false|stage={stage}|io_kind={:?}|raw_os_error={}|elapsed_us={}|detail={}",
            sequence.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            error.kind(),
            error
                .raw_os_error()
                .map_or_else(|| "none".to_owned(), |value| value.to_string()),
            elapsed.as_micros(),
            common::field(&error.to_string())
        ),
    );
}

fn measurement_fields(measurements: &[Measurements]) -> String {
    let establish = measurements
        .iter()
        .map(|value| value.establish_us)
        .collect::<Vec<_>>();
    let first_byte = measurements
        .iter()
        .map(|value| value.first_byte_us)
        .collect::<Vec<_>>();
    let exchange = measurements
        .iter()
        .map(|value| value.exchange_us)
        .collect::<Vec<_>>();
    let close = measurements
        .iter()
        .map(|value| value.close_us)
        .collect::<Vec<_>>();
    let e2e = measurements
        .iter()
        .map(|value| value.e2e_us)
        .collect::<Vec<_>>();
    format!(
        "{}|{}|{}|{}|{}|upload_wait_count={}|upload_wait_us={}",
        common::latency_fields("establish", &establish),
        common::latency_fields("first_byte", &first_byte),
        common::latency_fields("exchange", &exchange),
        common::latency_fields("close", &close),
        common::latency_fields("e2e", &e2e),
        measurements
            .iter()
            .map(|value| value.upload_wait_count)
            .sum::<usize>(),
        measurements
            .iter()
            .map(|value| value.upload_wait_us)
            .sum::<u128>()
    )
}

fn wire_time(value: u128) -> [u8; 8] {
    u64::try_from(value).unwrap_or(u64::MAX).to_be_bytes()
}
fn read_time(bytes: &[u8]) -> u128 {
    u128::from(u64::from_be_bytes(
        bytes.try_into().expect("fixed timestamp field"),
    ))
}

fn open_frame(
    sequence: usize,
    shape: Shape,
    bytes: usize,
    target: SocketAddr,
) -> io::Result<[u8; OPEN_BYTES]> {
    let IpAddr::V4(ip) = target.ip() else {
        return Err(failure("IPC supports IPv4 targets only"));
    };
    let mut frame = [0_u8; OPEN_BYTES];
    frame[..4].copy_from_slice(b"H1AC");
    frame[4] = 1;
    frame[5] = shape.marker();
    frame[6..8].copy_from_slice(&target.port().to_be_bytes());
    frame[8..16].copy_from_slice(
        &u64::try_from(sequence)
            .map_err(|_| failure("sequence exceeds u64"))?
            .to_be_bytes(),
    );
    frame[16..20].copy_from_slice(
        &u32::try_from(bytes)
            .map_err(|_| failure("payload exceeds u32"))?
            .to_be_bytes(),
    );
    frame[20..24].copy_from_slice(&ip.octets());
    Ok(frame)
}

fn validate_open(
    context: &Context,
    frame: &[u8; OPEN_BYTES],
    target: SocketAddr,
) -> io::Result<(usize, Shape)> {
    let sequence = usize::try_from(u64::from_be_bytes(
        frame[8..16].try_into().expect("sequence field"),
    ))
    .map_err(|_| failure("sequence exceeds usize"))?;
    let bytes = u32::from_be_bytes(frame[16..20].try_into().expect("payload field")) as usize;
    let address = SocketAddr::from((
        Ipv4Addr::from(<[u8; 4]>::try_from(&frame[20..24]).expect("IPv4 field")),
        u16::from_be_bytes(frame[6..8].try_into().expect("port field")),
    ));
    let shape = Shape::for_sequence(context.config.profile, sequence);
    if &frame[..4] != b"H1AC"
        || frame[4] != 1
        || frame[5] != shape.marker()
        || bytes != context.config.payload_bytes
        || sequence >= context.config.sessions()
        || address != target
    {
        return Err(failure("IPC open identity/configuration mismatch"));
    }
    Ok((sequence, shape))
}

struct ClientExchangeInputs<'a> {
    endpoint: &'a VlessXhttpH1ClientEndpoint,
    target: SocketAddr,
    seen: &'a Mutex<BTreeSet<usize>>,
    cancellation: &'a CancellationToken,
    accepted: Instant,
    packet_totals: &'a Mutex<PacketTotals>,
    #[cfg(feature = "experimental-h1-async-client")]
    qualification: Option<&'a Arc<ClientQualification>>,
}

impl ClientExchangeInputs<'_> {
    fn destination(&self) -> Destination {
        Destination::new(Network::Tcp, Host::Ip(self.target.ip()), self.target.port())
    }
}

fn open_client_frontend(
    context: &Context,
    frontend: &mut TcpStream,
    inputs: &ClientExchangeInputs<'_>,
    sequence: &mut Option<usize>,
) -> io::Result<(usize, Shape)> {
    frontend.set_nonblocking(false)?;
    frontend.set_nodelay(true)?;
    frontend.set_read_timeout(Some(context.fixture_io_timeout()))?;
    frontend.set_write_timeout(Some(context.fixture_io_timeout()))?;
    let mut open = [0_u8; OPEN_BYTES];
    frontend.read_exact(&mut open)?;
    let (identity, shape) = validate_open(context, &open, inputs.target)?;
    *sequence = Some(identity);
    if !inputs
        .seen
        .lock()
        .map_err(|_| failure("sequence owner poisoned"))?
        .insert(identity)
    {
        return Err(failure("duplicate IPC session sequence"));
    }
    Ok((identity, shape))
}

fn forward_client_ready<R: Read>(
    frontend: &mut TcpStream,
    reader: &mut R,
    started: Instant,
    establish_us: u128,
    stage: &mut &'static str,
) -> io::Result<u128> {
    *stage = "product-ready";
    let mut ready = [0_u8; 8];
    reader.read_exact(&mut ready[..1])?;
    let first_byte_us = started.elapsed().as_micros();
    reader.read_exact(&mut ready[1..])?;
    if &ready != TARGET_READY {
        return Err(failure("target readiness mismatch"));
    }
    let mut ready_frame = [0_u8; READY_BYTES];
    ready_frame[0] = b'R';
    ready_frame[1..9].copy_from_slice(&wire_time(establish_us));
    ready_frame[9..17].copy_from_slice(&wire_time(first_byte_us));
    ready_frame[17..].copy_from_slice(&ready);
    *stage = "ipc-ready";
    frontend.write_all(&ready_frame)?;
    frontend.flush()?;
    Ok(first_byte_us)
}

fn forward_client_upload<W: Write>(
    frontend: &mut TcpStream,
    writer: &mut W,
    payload_bytes: usize,
    shape: Shape,
    stage: &mut &'static str,
) -> io::Result<(Vec<u8>, usize, u128)> {
    let mut upload = vec![0_u8; payload_bytes];
    let chunk_size = if shape.slow_upload() {
        SLOW_CHUNK
    } else {
        upload.len()
    };
    let mut upload_wait_us = 0_u128;
    let mut upload_wait_count = 0_usize;
    for chunk in upload.chunks_mut(chunk_size) {
        *stage = "ipc-upload";
        frontend.read_exact(chunk)?;
        *stage = "product-upload";
        let write_started = Instant::now();
        writer.write_all(chunk)?;
        writer.flush()?;
        upload_wait_us += write_started.elapsed().as_micros();
        upload_wait_count += 1;
        *stage = "ipc-upload-confirm";
        frontend.write_all(b"A")?;
        frontend.flush()?;
    }
    Ok((upload, upload_wait_count, upload_wait_us))
}

fn read_client_response<R: Read>(
    reader: &mut R,
    upload: &[u8],
    started: Instant,
    stage: &mut &'static str,
) -> io::Result<(Vec<u8>, u128)> {
    *stage = "product-response";
    let mut response = vec![0_u8; upload.len()];
    reader.read_exact(&mut response)?;
    if response != upload {
        return Err(failure("product response payload mismatch"));
    }
    *stage = "product-response-eof";
    let mut eof = [0_u8; 1];
    if reader.read(&mut eof)? != 0 {
        return Err(failure("product response has extra bytes instead of EOF"));
    }
    let exchange_us = started.elapsed().as_micros();
    Ok((response, exchange_us))
}

fn forward_client_response(
    frontend: &mut TcpStream,
    response: &[u8],
    exchange_us: u128,
    close_us: u128,
) -> io::Result<Instant> {
    frontend.write_all(response)?;
    let mut terminal = [0_u8; TERMINAL_BYTES];
    terminal[0] = b'E';
    terminal[1..9].copy_from_slice(&wire_time(exchange_us));
    terminal[9..17].copy_from_slice(&wire_time(close_us));
    frontend.write_all(&terminal)?;
    frontend.flush()?;
    frontend.shutdown(Shutdown::Write)?;
    Ok(Instant::now())
}

#[cfg(feature = "experimental-h1-async")]
fn record_client_packets(
    context: &Context,
    packet_totals: &Mutex<PacketTotals>,
    sequence: Option<usize>,
    protocol_session_id: &str,
) {
    let measured = weneed_runtime::take_packet_attempt_metrics();
    let mut totals = packet_totals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    totals.attempts += measured.attempts;
    totals.retries += measured.retries;
    totals.exact_acked += measured.exact_acked;
    totals.unconfirmed += measured.unconfirmed_deliveries;
    totals.failed_operations += measured.failed_operations;
    emit(
        context,
        "PACKET",
        &format!(
            "sequence={}|protocol_session_id={protocol_session_id}|attempts={}|retries={}|exact_acked={}|unconfirmed_deliveries={}|failed_operations={}|scope=calling_client_worker_including_vless_header_excluding_ack_only",
            sequence.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            measured.attempts,
            measured.retries,
            measured.exact_acked,
            measured.unconfirmed_deliveries,
            measured.failed_operations
        ),
    );
}

#[cfg(feature = "experimental-h1-async")]
fn start_close_observation() -> Option<weneed_runtime::H1CloseObservation> {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    ENABLED
        .get_or_init(|| std::env::var("WENEED_H1_CLOSE_TRACE").is_ok_and(|value| value == "1"))
        .then(weneed_runtime::H1CloseObservation::start)
}

// Keep the measured exchange and its ordered qualification/cleanup observations together.
#[allow(clippy::too_many_lines, reason = "synchronous benchmark client exchange keeps handshake, payload transfer, and metric recording sequential")]
fn client_exchange(
    context: &Context,
    mut frontend: TcpStream,
    inputs: &ClientExchangeInputs<'_>,
) -> Option<Measurements> {
    #[cfg(feature = "experimental-h1-async")]
    let observation = start_close_observation();
    let thread_queue_us = inputs.accepted.elapsed().as_micros();
    let worker_started = Instant::now();
    let mut sequence = None;
    let mut stage = "ipc-open";
    #[cfg(feature = "experimental-h1-async-client")]
    let mut qualification_session = None;
    #[cfg(feature = "experimental-h1-async-client")]
    let mut qualification_scope = None;
    #[cfg(feature = "experimental-h1-async")]
    let mut protocol_session_id = "unavailable".to_owned();
    #[cfg(not(feature = "experimental-h1-async"))]
    let protocol_session_id = "unavailable".to_owned();
    #[cfg(feature = "experimental-h1-async")]
    let _ = weneed_runtime::take_packet_attempt_metrics();
    let result = (|| -> io::Result<Measurements> {
        let (identity, shape) =
            open_client_frontend(context, &mut frontend, inputs, &mut sequence)?;
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = inputs.qualification {
            let session = qualification.run.session(identity)?;
            qualification_scope = Some(session.enter_sync_scope());
            qualification_session = Some(session);
        }
        stage = "product-establish";
        let started = Instant::now();
        let destination = inputs.destination();
        let session = inputs
            .endpoint
            .establish(&destination, started + IO_TIMEOUT, inputs.cancellation)
            .map_err(|error| failure(format!("{error:?}")))?;
        let establish_us = started.elapsed().as_micros();
        if session.body_mode() != VlessBodyMode::Plain {
            return Err(failure("unexpected product body mode"));
        }
        let (mut reader, mut writer) = session.into_parts();
        #[cfg(feature = "experimental-h1-async")]
        {
            writer
                .experimental_h1_session_id()
                .unwrap_or("unavailable")
                .clone_into(&mut protocol_session_id);
        }
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(session) = &qualification_session {
            session.bind_protocol_session(&protocol_session_id);
        }
        let first_byte_us = forward_client_ready(
            &mut frontend,
            &mut reader,
            started,
            establish_us,
            &mut stage,
        )?;
        #[cfg(feature = "experimental-h1-async-client")]
        if let (Some(qualification), Some(session)) = (inputs.qualification, &qualification_session)
        {
            qualification.after_ready_sync(session, identity)?;
            ClientQualification::upload_started(session);
        }
        let (upload, upload_wait_count, upload_wait_us) = forward_client_upload(
            &mut frontend,
            &mut writer,
            context.config.payload_bytes,
            shape,
            &mut stage,
        )?;
        let (response, exchange_us) =
            read_client_response(&mut reader, &upload, started, &mut stage)?;
        #[cfg(feature = "experimental-h1-async-client")]
        if let (Some(qualification), Some(session)) = (inputs.qualification, &qualification_session)
        {
            qualification.before_close_sync(session, identity)?;
        }
        stage = "product-close";
        #[cfg(feature = "experimental-h1-async")]
        if let Some(trace) = &observation {
            trace.record("business_eof");
        }
        let close_started = Instant::now();
        drop((reader, writer));
        let close_us = close_started.elapsed().as_micros();
        #[cfg(feature = "experimental-h1-async-client")]
        if let (Some(qualification), Some(session)) = (inputs.qualification, &qualification_session)
        {
            qualification.session_finished(session, identity);
        }
        #[cfg(feature = "experimental-h1-async")]
        if let Some(trace) = &observation {
            trace.record("product_drop_end");
        }
        stage = "ipc-response";
        let completed_at =
            forward_client_response(&mut frontend, &response, exchange_us, close_us)?;
        Ok(Measurements {
            sequence: identity,
            shape,
            establish_us,
            first_byte_us,
            exchange_us,
            close_us,
            e2e_us: completed_at.duration_since(worker_started).as_micros(),
            thread_queue_us,
            task_queue_us: None,
            upload_wait_count,
            upload_wait_us,
            payload_hash: common::hash(&response),
            protocol_session_id: protocol_session_id.clone(),
            completed_at,
            #[cfg(feature = "experimental-h1-async")]
            close_trace: observation
                .as_ref()
                .map(weneed_runtime::H1CloseObservation::snapshot),
            #[cfg(not(feature = "experimental-h1-async"))]
            close_trace: None,
        })
    })();
    #[cfg(feature = "experimental-h1-async-client")]
    if result.is_err()
        && let Some(qualification) = inputs.qualification
    {
        qualification.failed();
    }
    #[cfg(feature = "experimental-h1-async-client")]
    drop(qualification_scope);
    #[cfg(feature = "experimental-h1-async")]
    record_client_packets(
        context,
        inputs.packet_totals,
        sequence,
        &protocol_session_id,
    );
    #[cfg(not(feature = "experimental-h1-async"))]
    let _ = inputs.packet_totals;
    finish_client_exchange(context, result, sequence, stage, worker_started)
}

fn finish_client_exchange(
    context: &Context,
    result: io::Result<Measurements>,
    sequence: Option<usize>,
    stage: &str,
    worker_started: Instant,
) -> Option<Measurements> {
    match result {
        Ok(measurement) => {
            report_session(context, &measurement);
            Some(measurement)
        }
        Err(error) => {
            report_failure(context, sequence, stage, &error, worker_started.elapsed());
            None
        }
    }
}

fn join_client_worker(
    context: &Context,
    handle: JoinHandle<Option<Measurements>>,
    gauge: &Gauge,
    measurements: &mut Vec<Measurements>,
    failures: &mut usize,
) {
    match handle.join() {
        Ok(Some(measurement)) => measurements.push(measurement),
        Ok(None) => *failures += 1,
        Err(_) => {
            *failures += 1;
            emit(
                context,
                "ERROR",
                "stage=client-worker-join|detail=worker_panic",
            );
        }
    }
    gauge.joined();
}

struct ClientWorkerInputs<'a> {
    context: &'a Context,
    endpoint: &'a Arc<VlessXhttpH1ClientEndpoint>,
    target: SocketAddr,
    seen: &'a Arc<Mutex<BTreeSet<usize>>>,
    gauge: &'a Arc<Gauge>,
    cancellation: &'a CancellationToken,
    accepted: usize,
    accepted_at: Instant,
    packet_totals: &'a Arc<Mutex<PacketTotals>>,
    #[cfg(feature = "experimental-h1-async-client")]
    qualification: &'a Option<Arc<ClientQualification>>,
}

fn spawn_client_worker(
    inputs: &ClientWorkerInputs<'_>,
    socket: TcpStream,
) -> io::Result<JoinHandle<Option<Measurements>>> {
    let thread_context = inputs.context.clone();
    let thread_endpoint = Arc::clone(inputs.endpoint);
    let thread_seen = Arc::clone(inputs.seen);
    let thread_gauge = Arc::clone(inputs.gauge);
    let cancellation = inputs.cancellation.clone();
    let thread_packet_totals = Arc::clone(inputs.packet_totals);
    #[cfg(feature = "experimental-h1-async-client")]
    let qualification = inputs.qualification.clone();
    let target = inputs.target;
    let accepted_at = inputs.accepted_at;
    thread::Builder::new()
        .name(format!("h1-client-bridge-{}", inputs.accepted))
        .stack_size(CLIENT_STACK_BYTES)
        .spawn(move || {
            let _live = LiveGuard::new(thread_gauge);
            client_exchange(
                &thread_context,
                socket,
                &ClientExchangeInputs {
                    endpoint: &thread_endpoint,
                    target,
                    seen: &thread_seen,
                    cancellation: &cancellation,
                    accepted: accepted_at,
                    packet_totals: &thread_packet_totals,
                    #[cfg(feature = "experimental-h1-async-client")]
                    qualification: qualification.as_ref(),
                },
            )
        })
}

fn reap_finished_client_workers(
    context: &Context,
    workers: &mut Vec<JoinHandle<Option<Measurements>>>,
    gauge: &Gauge,
    measurements: &mut Vec<Measurements>,
    failures: &mut usize,
) {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            join_client_worker(context, worker, gauge, measurements, failures);
        } else {
            index += 1;
        }
    }
}

struct ClientRoundOutput<'a> {
    context: &'a Context,
    control: &'a Control,
    measurements: &'a [Measurements],
    gauge: &'a Gauge,
    platform: &'a PlatformNetwork,
    platform_report: PlatformNetworkReport,
    report: VlessXhttpH1ClientEndpointReport,
    packet_totals: &'a Mutex<PacketTotals>,
    accepted: usize,
    failures: usize,
    shutdown_us: u128,
    rebind: bool,
}

fn client_round_summary(output: &ClientRoundOutput<'_>) -> io::Result<RoundSummary> {
    let context = output.context;
    let report = output.report;
    let accepted = output.accepted;
    let shutdown_us = output.shutdown_us;
    let rebind = output.rebind;
    let packet_totals = output
        .packet_totals
        .lock()
        .map_err(|_| failure("packet metric owner poisoned"))?;
    let packet_clean = !cfg!(feature = "experimental-h1-async")
        || (packet_totals.exact_acked > 0
            && packet_totals.unconfirmed == 0
            && packet_totals.failed_operations == 0);
    let parent_clean = if context.config.profile == Profile::Churn {
        report.parent_pools_observed() == context.config.sessions()
    } else {
        report.parent_pools_observed() > 0
            && report.parent_pools_observed() <= context.config.parent_cap()
    };
    let clean = !output.control.abort.is_cancelled()
        && output.measurements.len() == context.config.sessions()
        && output.failures == 0
        && accepted == context.config.sessions()
        && output.gauge.clean()
        && rebind
        && parent_clean
        && report.sessions_aborted() == 0
        && report.parent_pools_closed() == report.parent_pools_observed()
        && report.live_connections() == 0
        && report.live_requests() == 0
        && report.pool_shutdown_overruns() == 0
        && report.packet_ack_capability() == VlessXhttpPacketAckCapability::Supported
        && common::platform_clean(
            output.platform_report,
            output.platform.experimental_ack_begin_cancellations(),
            output.platform.experimental_ack_connect_cancellations(),
        )
        && packet_clean;
    Ok(RoundSummary {
        clean,
        success: output.measurements.len(),
        failure: output.failures,
        extra: format!(
            "{}|{}|{}|{}|accepted={accepted}|shutdown_us={shutdown_us}|listener_rebind={rebind}|parent_logical_limit={}|xmux_parent_cap={}|physical_pool_cap=6|parent_pools_observed={}|parent_pools_closed={}|client_live_connections={}|client_live_requests={}|client_sessions_aborted={}|client_pool_shutdown_overruns={}|packet_ack={:?}|client_api=synchronous-product|client_thread_stack_bytes={CLIENT_STACK_BYTES}",
            measurement_fields(output.measurements),
            output.gauge.fields("bridge_threads"),
            common::platform_fields(output.platform),
            packet_totals.fields(),
            context.config.profile.parent_logical_limit(),
            context.config.parent_cap(),
            report.parent_pools_observed(),
            report.parent_pools_closed(),
            report.live_connections(),
            report.live_requests(),
            report.sessions_aborted(),
            report.pool_shutdown_overruns(),
            report.packet_ack_capability()
        ),
    })
}

fn bind_client_frontend() -> io::Result<(tokio::runtime::Runtime, TcpListener, SocketAddr)> {
    let frontend = common::listener()?;
    let address = frontend.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let listener = {
        let _entered = runtime.enter();
        TcpListener::from_std(frontend)?
    };
    Ok((runtime, listener, address))
}

fn accept_client_socket(
    runtime: &tokio::runtime::Runtime,
    listener: &TcpListener,
    control: &Control,
) -> Option<io::Result<TcpStream>> {
    runtime
        .block_on(async {
            tokio::select! {
                () = control.abort.cancelled() => None,
                () = control.drain.cancelled() => None,
                result = listener.accept() => Some(result),
            }
        })
        .map(|accepted| accepted.and_then(|(socket, _)| socket.into_std()))
}

fn build_client_endpoint(
    context: &Context,
    server: SocketAddr,
    platform: &PlatformNetwork,
) -> io::Result<Arc<VlessXhttpH1ClientEndpoint>> {
    Ok(Arc::new(
        VlessXhttpH1ClientEndpointPlan::from_outbound(
            &common::outbound(server, &context.config),
            platform.clone(),
            common::client_policy(),
        )
        .map_err(|error| failure(error.to_string()))?
        .spawn(server)
        .map_err(|error| failure(error.to_string()))?,
    ))
}

pub fn run_client(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
) -> io::Result<RoundSummary> {
    match context.config.client_mode {
        common::ClientMode::Sync => run_sync_client(context, control, ready),
        common::ClientMode::NativeAsync => {
            #[cfg(feature = "experimental-h1-async-client")]
            {
                native_client::run(context, control, ready)
            }
            #[cfg(not(feature = "experimental-h1-async-client"))]
            {
                Err(failure(
                    "native_async client feature is absent; fallback is forbidden",
                ))
            }
        }
    }
}

// One round owner retains the workers through qualification, joining, and final snapshots.
#[allow(clippy::too_many_lines, reason = "synchronous benchmark client round driver coordinates worker threads, barrier timing, and summary aggregation")]
fn run_sync_client(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
) -> io::Result<RoundSummary> {
    let target = context.require_address("target")?;
    let server = context.require_address("server")?;
    let platform = common::platform();
    let endpoint = build_client_endpoint(context, server, &platform)?;
    let (runtime, listener, address) = bind_client_frontend()?;
    let gauge = Arc::new(Gauge::default());
    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    let packet_totals = Arc::new(Mutex::new(PacketTotals::default()));
    #[cfg(feature = "experimental-h1-async-client")]
    let qualification = ClientQualification::from_context(context)?;
    let mut workers: Vec<JoinHandle<Option<Measurements>>> = Vec::new();
    let mut measurements = Vec::with_capacity(context.config.sessions());
    let mut failures = 0_usize;
    let mut accepted = 0_usize;
    let phase_started = Instant::now();
    ready
        .send(Ok(address))
        .map_err(|_| failure("supervisor dropped ready receiver"))?;
    while accepted < context.config.sessions() {
        let next = accept_client_socket(&runtime, &listener, control);
        let Some(next) = next else { break };
        let socket = match next {
            Ok(socket) => socket,
            Err(error) => {
                failures += 1;
                report_failure(context, None, "ipc-accept", &error, phase_started.elapsed());
                break;
            }
        };
        accepted += 1;
        let accepted_at = Instant::now();
        match spawn_client_worker(
            &ClientWorkerInputs {
                context,
                endpoint: &endpoint,
                target,
                seen: &seen,
                gauge: &gauge,
                cancellation: &control.abort,
                accepted,
                accepted_at,
                packet_totals: &packet_totals,
                #[cfg(feature = "experimental-h1-async-client")]
                qualification: &qualification,
            },
            socket,
        ) {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                failures += 1;
                report_failure(
                    context,
                    None,
                    "client-worker-spawn",
                    &error,
                    phase_started.elapsed(),
                );
            }
        }
        reap_finished_client_workers(
            context,
            &mut workers,
            &gauge,
            &mut measurements,
            &mut failures,
        );
    }
    drop(listener);
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(qualification) = &qualification
        && let Err(error) = runtime.block_on(qualification.coordinate(&control.abort))
    {
        failures += 1;
        report_failure(
            context,
            None,
            "ack-qualification-coordinate",
            &error,
            phase_started.elapsed(),
        );
    }
    for worker in workers {
        join_client_worker(context, worker, &gauge, &mut measurements, &mut failures);
    }
    emit(
        context,
        "WORKLOAD_DONE",
        &format!(
            "success={}|failure={failures}|accepted={accepted}",
            measurements.len()
        ),
    );
    runtime.block_on(control.drain.cancelled());
    let shutdown_started = Instant::now();
    let report = *endpoint.shutdown();
    drop(endpoint);
    drop(runtime);
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(qualification) = &qualification
        && let Err(error) = qualification.finish()
    {
        failures += 1;
        report_failure(
            context,
            None,
            "ack-qualification-finish",
            &error,
            phase_started.elapsed(),
        );
    }
    let shutdown_us = shutdown_started.elapsed().as_micros();
    let rebind = common::rebinds(address);
    let platform_report = platform.report();
    client_round_summary(&ClientRoundOutput {
        context,
        control,
        measurements: &measurements,
        gauge: &gauge,
        platform: &platform,
        platform_report,
        report,
        packet_totals: &packet_totals,
        accepted,
        failures,
        shutdown_us,
        rebind,
    })
}

#[cfg(feature = "experimental-h1-async-client")]
mod native_client {
    use std::fmt::Write as _;

    use weneed_runtime::{
        NativeH1ConnectRole, NativeH1ConnectSnapshot, VlessXhttpH1AsyncClientEndpoint,
        VlessXhttpH1AsyncCounters, VlessXhttpH1AsyncDriver, VlessXhttpH1AsyncDriverReport,
        VlessXhttpH1AsyncEndpointReport, VlessXhttpH1AsyncPacketCounters,
        VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf,
    };

    use super::{
        Arc, AsyncReadExt, AsyncTcpStream, AsyncWriteExt, BTreeSet, CancellationToken,
        ClientQualification, Context, Control, Destination, Duration, Gauge, Host, IO_TIMEOUT,
        Instant, JoinSet, LiveGuard, Measurements, Mutex, Network, OPEN_BYTES, PacketTotals,
        PlatformNetwork, Profile, READY_BYTES, RoundSummary, SLOW_CHUNK, Shape, SocketAddr,
        TARGET_READY, TERMINAL_BYTES, TcpListener, VlessXhttpH1ClientEndpointPlan,
        VlessXhttpPacketAckCapability, bounded, common, emit, failure, finish_client_exchange, io,
        measurement_fields, mpsc, report_failure, validate_open, wire_time,
    };

    struct SessionInputs {
        context: Context,
        endpoint: VlessXhttpH1AsyncClientEndpoint,
        target: SocketAddr,
        seen: Arc<Mutex<BTreeSet<usize>>>,
        cancellation: CancellationToken,
        accepted: Instant,
        packet_totals: Arc<Mutex<PacketTotals>>,
        qualification: Option<Arc<ClientQualification>>,
    }

    struct SessionParts {
        reader: VlessXhttpH1AsyncReadHalf,
        writer: VlessXhttpH1AsyncWriteHalf,
    }

    async fn read_product_exact(
        reader: &mut VlessXhttpH1AsyncReadHalf,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            let count = reader.read(&mut bytes[offset..]).await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "product body ended before the exact byte count",
                ));
            }
            offset += count;
        }
        Ok(())
    }

    async fn open_frontend(
        frontend: &mut AsyncTcpStream,
        inputs: &SessionInputs,
        sequence: &mut Option<usize>,
    ) -> io::Result<(usize, Shape)> {
        frontend.set_nodelay(true)?;
        let mut open = [0_u8; OPEN_BYTES];
        bounded(
            &inputs.cancellation,
            inputs.context.fixture_io_timeout(),
            frontend.read_exact(&mut open),
        )
        .await?;
        let (identity, shape) = validate_open(&inputs.context, &open, inputs.target)?;
        *sequence = Some(identity);
        if !inputs
            .seen
            .lock()
            .map_err(|_| failure("sequence owner poisoned"))?
            .insert(identity)
        {
            return Err(failure("duplicate IPC session sequence"));
        }
        Ok((identity, shape))
    }

    async fn forward_ready(
        frontend: &mut AsyncTcpStream,
        reader: &mut VlessXhttpH1AsyncReadHalf,
        cancellation: &CancellationToken,
        fixture_timeout: Duration,
        started: Instant,
        establish_us: u128,
        stage: &mut &'static str,
    ) -> io::Result<u128> {
        *stage = "product-ready";
        let mut ready = [0_u8; 8];
        read_product_exact(reader, &mut ready[..1]).await?;
        let first_byte_us = started.elapsed().as_micros();
        read_product_exact(reader, &mut ready[1..]).await?;
        if &ready != TARGET_READY {
            return Err(failure("target readiness mismatch"));
        }
        let mut frame = [0_u8; READY_BYTES];
        frame[0] = b'R';
        frame[1..9].copy_from_slice(&wire_time(establish_us));
        frame[9..17].copy_from_slice(&wire_time(first_byte_us));
        frame[17..].copy_from_slice(&ready);
        *stage = "ipc-ready";
        bounded(cancellation, fixture_timeout, frontend.write_all(&frame)).await?;
        bounded(cancellation, fixture_timeout, frontend.flush()).await?;
        Ok(first_byte_us)
    }

    async fn forward_upload(
        frontend: &mut AsyncTcpStream,
        writer: &mut VlessXhttpH1AsyncWriteHalf,
        inputs: &SessionInputs,
        shape: Shape,
        stage: &mut &'static str,
    ) -> io::Result<(Vec<u8>, usize, u128)> {
        let mut upload = vec![0_u8; inputs.context.config.payload_bytes];
        let chunk_size = if shape.slow_upload() {
            SLOW_CHUNK
        } else {
            upload.len()
        };
        let mut wait_count = 0;
        let mut wait_us = 0;
        for chunk in upload.chunks_mut(chunk_size) {
            *stage = "ipc-upload";
            bounded(
                &inputs.cancellation,
                inputs.context.fixture_io_timeout(),
                frontend.read_exact(chunk),
            )
            .await?;
            *stage = "product-upload";
            let began = Instant::now();
            writer.write_all(chunk).await?;
            writer.flush().await?;
            wait_us += began.elapsed().as_micros();
            wait_count += 1;
            *stage = "ipc-upload-confirm";
            bounded(
                &inputs.cancellation,
                inputs.context.fixture_io_timeout(),
                frontend.write_all(b"A"),
            )
            .await?;
            bounded(
                &inputs.cancellation,
                inputs.context.fixture_io_timeout(),
                frontend.flush(),
            )
            .await?;
        }
        let progress = writer.progress();
        if progress.submitted() != upload.len()
            || progress.acknowledged() != upload.len()
            || progress.uncertain() != 0
        {
            return Err(failure(
                "native product write did not retain the exact ACK completion boundary",
            ));
        }
        Ok((upload, wait_count, wait_us))
    }

    async fn read_response(
        reader: &mut VlessXhttpH1AsyncReadHalf,
        upload: &[u8],
        started: Instant,
        stage: &mut &'static str,
    ) -> io::Result<(Vec<u8>, u128)> {
        *stage = "product-response";
        let mut response = vec![0_u8; upload.len()];
        read_product_exact(reader, &mut response).await?;
        if response != upload {
            return Err(failure("product response payload mismatch"));
        }
        *stage = "product-response-eof";
        let mut eof = [0_u8; 1];
        if reader.read(&mut eof).await? != 0 {
            return Err(failure("product response has extra bytes instead of EOF"));
        }
        Ok((response, started.elapsed().as_micros()))
    }

    async fn forward_response(
        frontend: &mut AsyncTcpStream,
        cancellation: &CancellationToken,
        fixture_timeout: Duration,
        response: &[u8],
        exchange_us: u128,
        close_us: u128,
    ) -> io::Result<Instant> {
        bounded(cancellation, fixture_timeout, frontend.write_all(response)).await?;
        let mut terminal = [0_u8; TERMINAL_BYTES];
        terminal[0] = b'E';
        terminal[1..9].copy_from_slice(&wire_time(exchange_us));
        terminal[9..17].copy_from_slice(&wire_time(close_us));
        bounded(cancellation, fixture_timeout, frontend.write_all(&terminal)).await?;
        bounded(cancellation, fixture_timeout, frontend.flush()).await?;
        bounded(cancellation, fixture_timeout, frontend.shutdown()).await?;
        Ok(Instant::now())
    }

    fn record_packets(
        inputs: &SessionInputs,
        sequence: Option<usize>,
        session_id: &str,
        measured: VlessXhttpH1AsyncPacketCounters,
    ) {
        {
            let mut totals = inputs
                .packet_totals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            totals.attempts += measured.attempts;
            totals.retries += measured.retries;
            totals.exact_acked += measured.exact_acked;
            totals.unconfirmed += measured.unconfirmed_deliveries;
            totals.failed_operations += measured.failed_operations;
        }
        emit(
            &inputs.context,
            "PACKET",
            &format!(
                "sequence={}|protocol_session_id={session_id}|attempts={}|retries={}|exact_acked={}|unconfirmed_deliveries={}|failed_operations={}|active_operations={}|scope=explicit_native_session_including_vless_header_excluding_ack_only",
                sequence.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                measured.attempts,
                measured.retries,
                measured.exact_acked,
                measured.unconfirmed_deliveries,
                measured.failed_operations,
                measured.active_operations,
            ),
        );
    }

    // Keep the measured exchange and its ordered qualification/cleanup observations together.
    #[allow(clippy::too_many_lines, reason = "async benchmark exchange keeps full-duplex stream lifecycle and SHA-256 verification inline")]
    async fn exchange(
        mut frontend: AsyncTcpStream,
        inputs: &SessionInputs,
    ) -> Option<Measurements> {
        let task_queue_us = inputs.accepted.elapsed().as_micros();
        let task_started = Instant::now();
        let mut sequence = None;
        let mut stage = "ipc-open";
        let mut parts = None;
        let mut packet_record = None;
        let mut qualification_session = None;
        let result = async {
            let (identity, shape) = open_frontend(&mut frontend, inputs, &mut sequence).await?;
            if let Some(qualification) = &inputs.qualification {
                qualification_session = Some(qualification.run.session(identity)?);
            }
            stage = "product-establish";
            let started = Instant::now();
            let destination = Destination::new(
                Network::Tcp,
                Host::Ip(inputs.target.ip()),
                inputs.target.port(),
            );
            let session = match &qualification_session {
                Some(qualification) => {
                    inputs
                        .endpoint
                        .experimental_establish_with_ack_qualification(
                            &destination,
                            started + IO_TIMEOUT,
                            &inputs.cancellation,
                            qualification.clone(),
                        )
                        .await
                }
                None => {
                    inputs
                        .endpoint
                        .establish(&destination, started + IO_TIMEOUT, &inputs.cancellation)
                        .await
                }
            }
            .map_err(|error| failure(format!("{error:?}")))?;
            let establish_us = started.elapsed().as_micros();
            let (reader, writer) = session.into_parts();
            let protocol_session_id = writer.session_id().to_owned();
            parts = Some(SessionParts { reader, writer });
            let current = parts
                .as_mut()
                .expect("native session parts were just installed");
            let first_byte_us = forward_ready(
                &mut frontend,
                &mut current.reader,
                &inputs.cancellation,
                inputs.context.fixture_io_timeout(),
                started,
                establish_us,
                &mut stage,
            )
            .await?;
            if let (Some(qualification), Some(session)) =
                (&inputs.qualification, &qualification_session)
            {
                qualification
                    .after_ready_async(session, identity, &inputs.cancellation)
                    .await?;
                ClientQualification::upload_started(session);
            }
            let (upload, upload_wait_count, upload_wait_us) = forward_upload(
                &mut frontend,
                &mut current.writer,
                inputs,
                shape,
                &mut stage,
            )
            .await?;
            let (response, exchange_us) =
                read_response(&mut current.reader, &upload, started, &mut stage).await?;
            if let (Some(qualification), Some(session)) =
                (&inputs.qualification, &qualification_session)
            {
                qualification
                    .before_close_async(session, identity, &inputs.cancellation)
                    .await?;
            }
            stage = "product-close";
            let close_started = Instant::now();
            // The synchronous control joins its ACK worker during Drop. Native
            // Close must likewise finish its owned retirement before terminal IPC.
            current.reader.close().await?;
            packet_record = Some((
                protocol_session_id.clone(),
                current.writer.packet_counters(),
            ));
            drop(parts.take());
            let close_us = close_started.elapsed().as_micros();
            if let (Some(qualification), Some(session)) =
                (&inputs.qualification, &qualification_session)
            {
                qualification.session_finished(session, identity);
            }
            stage = "ipc-response";
            let completed_at = forward_response(
                &mut frontend,
                &inputs.cancellation,
                inputs.context.fixture_io_timeout(),
                &response,
                exchange_us,
                close_us,
            )
            .await?;
            Ok(Measurements {
                sequence: identity,
                shape,
                establish_us,
                first_byte_us,
                exchange_us,
                close_us,
                e2e_us: completed_at.duration_since(task_started).as_micros(),
                thread_queue_us: 0,
                task_queue_us: Some(task_queue_us),
                upload_wait_count,
                upload_wait_us,
                payload_hash: common::hash(&response),
                protocol_session_id,
                completed_at,
                close_trace: None,
            })
        }
        .await;
        if result.is_err()
            && let Some(qualification) = &inputs.qualification
        {
            qualification.failed();
        }
        finish_packet_record(inputs, sequence, parts, packet_record);
        finish_client_exchange(&inputs.context, result, sequence, stage, task_started)
    }

    fn finish_packet_record(
        inputs: &SessionInputs,
        sequence: Option<usize>,
        parts: Option<SessionParts>,
        mut packet_record: Option<(String, VlessXhttpH1AsyncPacketCounters)>,
    ) {
        if packet_record.is_none()
            && let Some(current) = &parts
        {
            packet_record = Some((
                current.writer.session_id().to_owned(),
                current.writer.packet_counters(),
            ));
        }
        drop(parts);
        if let Some((session_id, counters)) = packet_record {
            record_packets(inputs, sequence, &session_id, counters);
        } else {
            emit(
                &inputs.context,
                "PACKET",
                &format!(
                    "sequence={}|protocol_session_id=unavailable|scope=unavailable_before_native_session_return|metrics_available=false",
                    sequence.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                ),
            );
        }
    }

    struct Workload {
        measurements: Vec<Measurements>,
        failures: usize,
        accepted: usize,
    }

    fn collect_job(
        context: &Context,
        result: Result<Option<Measurements>, tokio::task::JoinError>,
        gauge: &Gauge,
        output: &mut Workload,
    ) {
        match result {
            Ok(Some(measurement)) => output.measurements.push(measurement),
            Ok(None) => output.failures += 1,
            Err(error) => {
                output.failures += 1;
                emit(
                    context,
                    "ERROR",
                    &format!(
                        "stage=native-client-task-join|detail={}",
                        common::field(&error.to_string())
                    ),
                );
            }
        }
        gauge.joined();
    }

    struct RoundInputs<'a> {
        context: &'a Context,
        control: &'a Control,
        endpoint: &'a VlessXhttpH1AsyncClientEndpoint,
        target: SocketAddr,
        gauge: &'a Arc<Gauge>,
        seen: &'a Arc<Mutex<BTreeSet<usize>>>,
        packet_totals: &'a Arc<Mutex<PacketTotals>>,
        qualification: &'a Option<Arc<ClientQualification>>,
    }

    fn spawn_job(
        jobs: &mut JoinSet<Option<Measurements>>,
        socket: AsyncTcpStream,
        inputs: &RoundInputs<'_>,
    ) {
        let session = SessionInputs {
            context: inputs.context.clone(),
            endpoint: inputs.endpoint.clone(),
            target: inputs.target,
            seen: Arc::clone(inputs.seen),
            cancellation: inputs.control.abort.clone(),
            accepted: Instant::now(),
            packet_totals: Arc::clone(inputs.packet_totals),
            qualification: inputs.qualification.clone(),
        };
        let gauge = Arc::clone(inputs.gauge);
        jobs.spawn(async move {
            let _live = LiveGuard::new(gauge);
            exchange(socket, &session).await
        });
    }

    async fn run_jobs(listener: TcpListener, inputs: &RoundInputs<'_>) -> Workload {
        let mut jobs = JoinSet::new();
        let mut output = Workload {
            measurements: Vec::with_capacity(inputs.context.config.sessions()),
            failures: 0,
            accepted: 0,
        };
        let started = Instant::now();
        while output.accepted < inputs.context.config.sessions() {
            if jobs.len() >= common::NATIVE_CLIENT_SESSION_CAPACITY {
                if let Some(result) = jobs.join_next().await {
                    collect_job(inputs.context, result, inputs.gauge, &mut output);
                }
                continue;
            }
            tokio::select! {
                () = inputs.control.abort.cancelled() => break,
                () = inputs.control.drain.cancelled() => break,
                result = jobs.join_next(), if !jobs.is_empty() => {
                    if let Some(result) = result {
                        collect_job(inputs.context, result, inputs.gauge, &mut output);
                    }
                },
                result = listener.accept() => {
                    match result {
                        Ok((socket, _)) => {
                            output.accepted += 1;
                            spawn_job(&mut jobs, socket, inputs);
                        }
                        Err(error) => {
                            output.failures += 1;
                            report_failure(inputs.context, None, "ipc-accept", &error, started.elapsed());
                            break;
                        }
                    }
                },
            }
        }
        drop(listener);
        while let Some(result) = jobs.join_next().await {
            collect_job(inputs.context, result, inputs.gauge, &mut output);
        }
        output
    }

    struct PlatformFacts {
        native: NativeH1ConnectSnapshot,
        raw_begin_cancelled: usize,
        raw_finish_cancelled: usize,
        role_cancel_delta: Option<u64>,
        clean: bool,
    }

    fn native_roles_clean(
        snapshot: &NativeH1ConnectSnapshot,
        counters: &VlessXhttpH1AsyncCounters,
    ) -> bool {
        snapshot.roles.iter().enumerate().all(|(index, role)| {
            let cancelled = role.precheck.cancelled
                + role.begin.cancelled
                + role.finish_tokio.cancelled
                + role.finish_tokio.dropped;
            let errors = role.precheck.errors + role.begin.errors + role.finish_tokio.errors;
            let common = role.active == 0
                && role.started == role.terminal_count()
                && u64::try_from(role.started).ok() == Some(counters.role_connects[index])
                && role.precheck.dropped == 0
                && role.begin.dropped == 0
                && errors == 0;
            if index == NativeH1ConnectRole::Ack.index() {
                common
                    && u64::try_from(cancelled).ok()
                        == Some(counters.role_connect_cancellations[index])
                    && counters.role_connect_errors[index]
                        == counters.role_connect_cancellations[index]
            } else {
                common
                    && cancelled == 0
                    && role.completed == role.started
                    && counters.role_connect_errors[index] == 0
                    && counters.role_connect_cancellations[index] == 0
            }
        })
    }

    fn platform_facts(
        platform: &PlatformNetwork,
        counters: &VlessXhttpH1AsyncCounters,
    ) -> PlatformFacts {
        let report = platform.report();
        let native = platform.experimental_native_h1_connect_snapshot();
        let ack = native.roles[NativeH1ConnectRole::Ack.index()];
        let mut begin = 0;
        let mut finish = 0;
        let mut categories_valid = true;
        for (origin, category, count) in platform.experimental_failure_snapshot() {
            match (origin, category) {
                ("begin", "cancelled") => begin += count,
                ("finish_tokio", "cancelled") => finish += count,
                _ => categories_valid = false,
            }
        }
        let physical_cancelled = u64::try_from(begin + finish).ok();
        let role_cancel_delta = physical_cancelled
            .and_then(|count| counters.role_connect_cancellations[2].checked_sub(count));
        let clean = categories_valid
            && report.sockets_created() > 0
            && report.sockets_created() == report.policy_calls()
            && report.sockets_created() == report.connects_started() + begin
            && report.connects_started() == report.connects_completed() + finish
            && report.failures() == begin + finish
            && begin == ack.begin.cancelled
            && finish == ack.finish_tokio.cancelled + ack.finish_tokio.dropped
            && role_cancel_delta == u64::try_from(ack.precheck.cancelled).ok()
            && native_roles_clean(&native, counters)
            && native.trace_dropped == 0;
        PlatformFacts {
            native,
            raw_begin_cancelled: begin,
            raw_finish_cancelled: finish,
            role_cancel_delta,
            clean,
        }
    }

    fn platform_owner_fields(facts: &PlatformFacts) -> String {
        let mut fields = format!(
            "native_platform_clean={}|native_platform_raw_begin_cancelled={}|native_platform_raw_finish_tokio_cancelled={}|native_ack_cancel_role_minus_platform={}|native_platform_trace_capacity={}|native_platform_trace_events={}|native_platform_trace_dropped={}",
            facts.clean,
            facts.raw_begin_cancelled,
            facts.raw_finish_cancelled,
            facts
                .role_cancel_delta
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            facts.native.trace_capacity,
            facts.native.trace_events,
            facts.native.trace_dropped,
        );
        for (index, role) in ["packet", "downlink", "ack", "resume", "close"]
            .into_iter()
            .enumerate()
        {
            let counters = facts.native.roles[index];
            let _ = write!(
                fields,
                "|native_platform_{role}_started={}|native_platform_{role}_active={}|native_platform_{role}_completed={}|native_platform_{role}_terminal={}",
                counters.started,
                counters.active,
                counters.completed,
                counters.terminal_count(),
            );
            for (stage, counts) in [
                ("precheck", counters.precheck),
                ("begin", counters.begin),
                ("finish_tokio", counters.finish_tokio),
            ] {
                let _ = write!(
                    fields,
                    "|native_platform_{role}_{stage}_cancelled={}|native_platform_{role}_{stage}_errors={}|native_platform_{role}_{stage}_dropped={}",
                    counts.cancelled, counts.errors, counts.dropped,
                );
            }
        }
        fields
    }

    fn counter_fields(counters: &VlessXhttpH1AsyncCounters) -> String {
        let mut fields = format!(
            "packet_metrics_scope=explicit_native_session|packet_attempts={}|packet_retries={}|packet_exact_acked={}|packet_unconfirmed_deliveries={}|packet_failed_operations={}|packet_active_operations={}",
            counters.packet_attempts,
            counters.packet_retries,
            counters.packet_exact_acked,
            counters.packet_unconfirmed,
            counters.packet_failures,
            counters.packet_active,
        );
        for (index, role) in ["packet", "downlink", "ack", "resume", "close"]
            .into_iter()
            .enumerate()
        {
            let _ = write!(
                fields,
                "|native_{role}_connects={}|native_{role}_connect_errors={}|native_{role}_connect_cancellations={}|native_{role}_requests={}|native_{role}_responses={}",
                counters.role_connects[index],
                counters.role_connect_errors[index],
                counters.role_connect_cancellations[index],
                counters.role_requests[index],
                counters.role_responses[index],
            );
        }
        let _ = write!(
            fields,
            "|ack_checks={}|ack_timer_checks={}|ack_progress_checks={}|ack_decisions={}|ack_completions={}|ack_http_failures={}|ack_stopped={}|ack_trace_dropped={}",
            counters.ack_checks,
            counters.ack_timer_checks,
            counters.ack_progress_checks,
            counters.ack_decisions,
            counters.ack_completions,
            counters.ack_http_failures,
            counters.ack_stopped,
            counters.trace_dropped,
        );
        let _ = write!(
            fields,
            "|native_h1_preflight_failures={}|native_h1_committed_ambiguities={}|native_h1_cancellations={}|native_h1_deadlines={}|native_h1_stream_lifetime_expiries={}|native_h1_framing_failures={}|native_h1_early_closes={}|native_h1_deadline_policy=only_explicit_stream_lifetime_retirement",
            counters.h1_preflight_failures,
            counters.h1_committed_ambiguities,
            counters.h1_cancellations,
            counters.h1_deadlines,
            counters.h1_stream_lifetime_expiries,
            counters.h1_framing_failures,
            counters.h1_early_closes,
        );
        fields
    }

    fn driver_fields(report: VlessXhttpH1AsyncDriverReport, configured_workers: usize) -> String {
        let snapshot = report.snapshot;
        format!(
            "client_driver_worker_threads_configured={configured_workers}|client_driver_worker_threads_terminal={}|client_driver_session_capacity={}|client_driver_sessions_remaining={}|client_driver_tasks_remaining={}|client_driver_task_peak={}|client_driver_tasks_started={}|client_driver_tasks_finished={}|client_driver_cleanup_panics={}|client_driver_cleanup_failures={}|client_driver_shutdown_us={}|client_driver_external_shutdown_helper={}|client_timer_subscriptions_remaining={}|client_timer_peak={}|client_timer_registered={}|client_timer_completed={}|client_timer_cancelled={}|client_timer_helper_alive={}|client_timer_join_us={}|client_driver_admission_capacity={}|client_driver_admissions_remaining={}|client_driver_endpoint_capacity={}|client_driver_endpoints_remaining={}",
            snapshot.worker_threads,
            snapshot.session_capacity,
            snapshot.sessions,
            snapshot.tasks,
            snapshot.task_peak,
            snapshot.tasks_started,
            snapshot.tasks_finished,
            snapshot.cleanup_panics,
            snapshot.cleanup_failures,
            report.duration.as_micros(),
            report.external_shutdown_helper,
            snapshot.timer_subscriptions,
            snapshot.timer_peak,
            snapshot.timer_registered,
            snapshot.timer_completed,
            snapshot.timer_cancelled,
            snapshot.timer_helper_alive,
            report.timer_join_duration.as_micros(),
            snapshot.admission_capacity,
            snapshot.admissions,
            snapshot.endpoint_capacity,
            snapshot.endpoints,
        )
    }

    struct RoundOutput<'a> {
        context: &'a Context,
        control: &'a Control,
        work: &'a Workload,
        gauge: &'a Gauge,
        platform: &'a PlatformNetwork,
        endpoint: VlessXhttpH1AsyncEndpointReport,
        driver: VlessXhttpH1AsyncDriverReport,
        counters: VlessXhttpH1AsyncCounters,
        packet_totals: &'a Mutex<PacketTotals>,
        configured_workers: usize,
        shutdown_us: u128,
        rebind: bool,
    }

    fn summary(output: &RoundOutput<'_>) -> io::Result<RoundSummary> {
        let config = &output.context.config;
        let report = output.endpoint;
        let counters = output.counters;
        let driver = output.driver.snapshot;
        let packets = output
            .packet_totals
            .lock()
            .map_err(|_| failure("native packet metric owner poisoned"))?;
        let packets_match = packets.attempts == counters.packet_attempts
            && packets.retries == counters.packet_retries
            && packets.exact_acked == counters.packet_exact_acked
            && packets.unconfirmed == counters.packet_unconfirmed
            && packets.failed_operations == counters.packet_failures;
        let parent_clean = if config.profile == Profile::Churn {
            report.parent_pools_observed == config.sessions()
        } else {
            report.parent_pools_observed > 0 && report.parent_pools_observed <= config.parent_cap()
        };
        let platform = platform_facts(output.platform, &counters);
        let clean = !output.control.abort.is_cancelled()
            && output.work.measurements.len() == config.sessions()
            && output.work.failures == 0
            && output.work.accepted == config.sessions()
            && output.gauge.clean()
            && output.rebind
            && parent_clean
            && report.sessions_aborted == 0
            && report.sessions_remaining == 0
            && report.close_errors == 0
            && report.parent_pools_closed == report.parent_pools_observed
            && report.connections_remaining == 0
            && report.requests_remaining == 0
            && report.pool_shutdown_overruns == 0
            && report.packet_ack_capability == VlessXhttpPacketAckCapability::Supported
            && counters.packet_exact_acked > 0
            && counters.packet_unconfirmed == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0
            && packets_match
            && counters.ack_stopped == u64::try_from(config.sessions()).unwrap_or(u64::MAX)
            && counters.h1_deadlines == counters.h1_stream_lifetime_expiries
            && counters.h1_framing_failures == 0
            && driver.worker_threads == 0
            && driver.sessions == 0
            && driver.admissions == 0
            && driver.tasks == 0
            && driver.tasks_started == driver.tasks_finished
            && driver.cleanup_panics == 0
            && driver.cleanup_failures == 0
            && driver.timer_subscriptions == 0
            && !driver.timer_helper_alive
            && driver.timer_registered == driver.timer_completed + driver.timer_cancelled
            && !output.driver.external_shutdown_helper
            && platform.clean;
        let mut extra = format!(
            "{}|{}|bridge_threads_live=0|bridge_threads_peak=0|bridge_threads_started=0|bridge_threads_joined=0|{}|{}|{}|{}",
            measurement_fields(&output.work.measurements),
            output.gauge.fields("native_tasks"),
            common::platform_fields(output.platform),
            counter_fields(&counters),
            driver_fields(output.driver, output.configured_workers),
            platform_owner_fields(&platform),
        );
        let _ = write!(
            extra,
            "|accepted={}|shutdown_us={}|listener_rebind={}|parent_logical_limit={}|xmux_parent_cap={}|physical_pool_cap=6|parent_pools_observed={}|parent_pools_closed={}|client_live_connections={}|client_live_requests={}|client_sessions_aborted={}|client_sessions_remaining={}|client_pool_shutdown_overruns={}|client_close_errors={}|packet_ack={:?}|client_api=native-async-product|client_thread_stack_bytes=not_applicable|native_job_capacity={}|native_packet_totals_match={packets_match}",
            output.work.accepted,
            output.shutdown_us,
            output.rebind,
            config.profile.parent_logical_limit(),
            config.parent_cap(),
            report.parent_pools_observed,
            report.parent_pools_closed,
            report.connections_remaining,
            report.requests_remaining,
            report.sessions_aborted,
            report.sessions_remaining,
            report.pool_shutdown_overruns,
            report.close_errors,
            report.packet_ack_capability,
            common::NATIVE_CLIENT_SESSION_CAPACITY,
        );
        extra.push_str("|native_task_scope=frontend_and_business_job|client_driver_task_scope=owned_admission_io_ack_cleanup");
        Ok(RoundSummary {
            clean,
            success: output.work.measurements.len(),
            failure: output.work.failures,
            extra,
        })
    }

    // One round owner keeps the driver alive through workload, endpoint shutdown, and reporting.
    #[allow(clippy::too_many_lines, reason = "generator role runner orchestrates runtime setup, concurrency waves, and final summary reporting")]
    pub(super) fn run(
        context: &Context,
        control: &Control,
        ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
    ) -> io::Result<RoundSummary> {
        let target = context.require_address("target")?;
        let server = context.require_address("server")?;
        let platform = common::platform();
        let mut driver = VlessXhttpH1AsyncDriver::new(common::NATIVE_CLIENT_SESSION_CAPACITY)?;
        let configured_workers = driver.snapshot().worker_threads;
        if configured_workers != 2 {
            return Err(failure(
                "native driver worker count differs from the registered two-worker design",
            ));
        }
        let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
            &common::outbound(server, &context.config),
            platform.clone(),
            common::client_policy(),
        )
        .map_err(|error| failure(error.to_string()))?
        .spawn_async(&driver, server)
        .map_err(|error| failure(error.to_string()))?;
        let frontend = common::listener()?;
        let address = frontend.local_addr()?;
        let gauge = Arc::new(Gauge::default());
        let seen = Arc::new(Mutex::new(BTreeSet::new()));
        let packet_totals = Arc::new(Mutex::new(PacketTotals::default()));
        let qualification = ClientQualification::from_context(context)?;
        let work = driver.block_on(async {
            let listener = TcpListener::from_std(frontend)?;
            ready
                .send(Ok(address))
                .map_err(|_| failure("supervisor dropped ready receiver"))?;
            let coordinator = qualification.as_ref().map(|qualification| {
                let qualification = Arc::clone(qualification);
                let cancellation = control.abort.clone();
                tokio::spawn(async move { qualification.coordinate(&cancellation).await })
            });
            let mut work = run_jobs(
                listener,
                &RoundInputs {
                    context,
                    control,
                    endpoint: &endpoint,
                    target,
                    gauge: &gauge,
                    seen: &seen,
                    packet_totals: &packet_totals,
                    qualification: &qualification,
                },
            )
            .await;
            if let Some(coordinator) = coordinator {
                match coordinator.await {
                    Ok(Ok(())) => {}
                    result => {
                        work.failures += 1;
                        emit(
                            context,
                            "ERROR",
                            &format!(
                                "stage=ack-qualification-coordinate|detail={}",
                                common::field(&format!("{result:?}"))
                            ),
                        );
                    }
                }
            }
            emit(
                context,
                "WORKLOAD_DONE",
                &format!(
                    "success={}|failure={}|accepted={}",
                    work.measurements.len(),
                    work.failures,
                    work.accepted
                ),
            );
            control.drain.cancelled().await;
            Ok::<_, io::Error>(work)
        });
        let shutdown_started = Instant::now();
        let endpoint_report = driver.block_on(endpoint.shutdown());
        let driver_report = driver.shutdown();
        let counters = endpoint.counters();
        drop(endpoint);
        let driver_report = driver_report?;
        let mut work = work?;
        if let Some(qualification) = &qualification
            && let Err(error) = qualification.finish()
        {
            work.failures += 1;
            report_failure(
                context,
                None,
                "ack-qualification-finish",
                &error,
                shutdown_started.elapsed(),
            );
        }
        let shutdown_us = shutdown_started.elapsed().as_micros();
        summary(&RoundOutput {
            context,
            control,
            work: &work,
            gauge: &gauge,
            platform: &platform,
            endpoint: endpoint_report,
            driver: driver_report,
            counters,
            packet_totals: &packet_totals,
            configured_workers,
            shutdown_us,
            rebind: common::rebinds(address),
        })
    }
}

async fn bounded<T>(
    cancellation: &CancellationToken,
    fixture_timeout: Duration,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        () = cancellation.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "role aborted")),
        result = timeout(fixture_timeout, future) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("local IPC I/O exceeded {}s", fixture_timeout.as_secs())))?,
    }
}

async fn generator_exchange(
    context: &Context,
    cancellation: &CancellationToken,
    mut socket: AsyncTcpStream,
    sequence: usize,
    target: SocketAddr,
    gate: Arc<Barrier>,
) -> Option<Measurements> {
    gate.wait().await;
    let started = Instant::now();
    let fixture_timeout = context.fixture_io_timeout();
    let shape = Shape::for_sequence(context.config.profile, sequence);
    let mut stage = "ipc-open";
    let result = async {
        let payload = common::payload(sequence, context.config.payload_bytes, shape);
        let open = open_frame(sequence, shape, payload.len(), target)?;
        bounded(cancellation, fixture_timeout, socket.write_all(&open)).await?;
        bounded(cancellation, fixture_timeout, socket.flush()).await?;
        stage = "ipc-ready";
        let mut ready = [0_u8; READY_BYTES];
        bounded(cancellation, fixture_timeout, socket.read_exact(&mut ready)).await?;
        if ready[0] != b'R' || &ready[17..] != TARGET_READY {
            return Err(failure("invalid client establishment/readiness frame"));
        }
        let establish_us = read_time(&ready[1..9]);
        let first_byte_us = read_time(&ready[9..17]);
        let chunk_size = if shape.slow_upload() {
            SLOW_CHUNK
        } else {
            payload.len()
        };
        let mut upload_wait_us = 0_u128;
        let mut upload_wait_count = 0_usize;
        for chunk in payload.chunks(chunk_size) {
            stage = "ipc-upload";
            let write_started = Instant::now();
            bounded(cancellation, fixture_timeout, socket.write_all(chunk)).await?;
            bounded(cancellation, fixture_timeout, socket.flush()).await?;
            let mut ack = [0_u8; 1];
            bounded(cancellation, fixture_timeout, socket.read_exact(&mut ack)).await?;
            if ack != *b"A" {
                return Err(failure("missing product write/flush confirmation"));
            }
            upload_wait_us += write_started.elapsed().as_micros();
            upload_wait_count += 1;
            if shape.slow_upload() {
                sleep(SLOW_DELAY).await;
            }
        }
        stage = "ipc-response";
        let mut response = vec![0_u8; payload.len()];
        bounded(
            cancellation,
            fixture_timeout,
            socket.read_exact(&mut response),
        )
        .await?;
        if response != payload {
            return Err(failure("generator exact response mismatch"));
        }
        stage = "ipc-terminal";
        let mut terminal = [0_u8; TERMINAL_BYTES];
        bounded(
            cancellation,
            fixture_timeout,
            socket.read_exact(&mut terminal),
        )
        .await?;
        if terminal[0] != b'E' {
            return Err(failure("missing product EOF terminal frame"));
        }
        let mut eof = [0_u8; 1];
        if bounded(cancellation, fixture_timeout, socket.read(&mut eof)).await? != 0 {
            return Err(failure("unexpected IPC bytes after terminal frame"));
        }
        let completed_at = Instant::now();
        Ok(Measurements {
            sequence,
            shape,
            establish_us,
            first_byte_us,
            exchange_us: read_time(&terminal[1..9]),
            close_us: read_time(&terminal[9..17]),
            e2e_us: completed_at.duration_since(started).as_micros(),
            thread_queue_us: 0,
            task_queue_us: None,
            upload_wait_count,
            upload_wait_us,
            payload_hash: common::hash(&response),
            protocol_session_id: "unavailable".to_owned(),
            completed_at,
            close_trace: None,
        })
    }
    .await;
    match result {
        Ok(measurement) => {
            report_session(context, &measurement);
            Some(measurement)
        }
        Err(error) => {
            report_failure(context, Some(sequence), stage, &error, started.elapsed());
            None
        }
    }
}

async fn connect_generator_wave(
    context: &Context,
    control: &Control,
    client: SocketAddr,
    failures: &mut usize,
) -> Vec<AsyncTcpStream> {
    let mut sockets = Vec::with_capacity(context.config.concurrency);
    for _ in 0..context.config.concurrency {
        match bounded(&control.abort, IO_TIMEOUT, AsyncTcpStream::connect(client))
            .await
            .and_then(|socket| {
                socket.set_nodelay(true)?;
                Ok(socket)
            }) {
            Ok(socket) => sockets.push(socket),
            Err(error) => {
                *failures += 1;
                report_failure(context, None, "ipc-connect", &error, Duration::ZERO);
                break;
            }
        }
    }
    sockets
}

fn spawn_generator_wave(
    context: &Context,
    control: &Control,
    sockets: Vec<AsyncTcpStream>,
    wave: usize,
    target: SocketAddr,
    gate: &Arc<Barrier>,
    gauge: &Arc<Gauge>,
) -> JoinSet<Option<Measurements>> {
    let mut tasks = JoinSet::new();
    for (in_wave, socket) in sockets.into_iter().enumerate() {
        let task_context = context.clone();
        let cancellation = control.abort.clone();
        let task_gate = Arc::clone(gate);
        let task_gauge = Arc::clone(gauge);
        let sequence = wave * context.config.concurrency + in_wave;
        tasks.spawn(async move {
            let _live = LiveGuard::new(task_gauge);
            generator_exchange(
                &task_context,
                &cancellation,
                socket,
                sequence,
                target,
                task_gate,
            )
            .await
        });
    }
    tasks
}

async fn join_generator_wave(
    context: &Context,
    tasks: &mut JoinSet<Option<Measurements>>,
    gauge: &Gauge,
    measurements: &mut Vec<Measurements>,
    failures: &mut usize,
) {
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Some(measurement)) => measurements.push(measurement),
            Ok(None) => *failures += 1,
            Err(error) => {
                *failures += 1;
                emit(
                    context,
                    "ERROR",
                    &format!(
                        "stage=generator-task-join|detail={}",
                        common::field(&error.to_string())
                    ),
                );
            }
        }
        gauge.joined();
    }
}

pub fn run_generator(context: &Context, control: &Control) -> io::Result<RoundSummary> {
    let client = context.require_address("client")?;
    let target = context.require_address("target")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let gauge = Arc::new(Gauge::default());
    let mut measurements = Vec::with_capacity(context.config.sessions());
    let mut failures = 0_usize;
    let mut started = None;
    runtime.block_on(async {
        for wave in 0..context.config.waves {
            let sockets = connect_generator_wave(context, control, client, &mut failures).await;
            if sockets.len() != context.config.concurrency {
                break;
            }
            let gate = Arc::new(Barrier::new(context.config.concurrency + 1));
            let mut tasks =
                spawn_generator_wave(context, control, sockets, wave, target, &gate, &gauge);
            let round_started = *started.get_or_insert_with(Instant::now);
            emit(
                context,
                "WAVE",
                &format!(
                    "stage=start|wave={}|elapsed_us={}",
                    wave + 1,
                    round_started.elapsed().as_micros()
                ),
            );
            gate.wait().await;
            join_generator_wave(
                context,
                &mut tasks,
                &gauge,
                &mut measurements,
                &mut failures,
            )
            .await;
            emit(
                context,
                "WAVE",
                &format!(
                    "stage=complete|wave={}|success={}|failure={failures}|elapsed_us={}",
                    wave + 1,
                    measurements.len(),
                    round_started.elapsed().as_micros()
                ),
            );
            if failures > 0 || control.abort.is_cancelled() {
                break;
            }
        }
    });
    let elapsed_us = started.map_or(0, |started| {
        measurements
            .iter()
            .map(|value| {
                value
                    .completed_at
                    .saturating_duration_since(started)
                    .as_micros()
            })
            .max()
            .unwrap_or(0)
    });
    let shutdown_started = Instant::now();
    drop(runtime);
    let shutdown_us = shutdown_started.elapsed().as_micros();
    let count = measurements.len() as u128;
    let denominator = elapsed_us.max(1);
    let sessions_per_second_milli = count * 1_000_000_000 / denominator;
    let application_mib_per_second_milli =
        count * context.config.payload_bytes as u128 * 2 * 1_000_000_000
            / denominator
            / (1024 * 1024);
    Ok(RoundSummary {
        clean: !control.abort.is_cancelled()
            && failures == 0
            && measurements.len() == context.config.sessions()
            && gauge.clean(),
        success: measurements.len(),
        failure: failures,
        extra: format!(
            "{}|{}|elapsed_us={elapsed_us}|shutdown_us={shutdown_us}|sessions_per_second_milli={sessions_per_second_milli}|application_mib_per_second_milli={application_mib_per_second_milli}|application_bytes={}|target_ready_bytes={}|payload_exact={}|timing_scope=first_wave_release_to_final_exact_eof",
            measurement_fields(&measurements),
            gauge.fields("generator_tasks"),
            count * context.config.payload_bytes as u128 * 2,
            count * 8,
            failures == 0 && measurements.len() == context.config.sessions()
        ),
    })
}
