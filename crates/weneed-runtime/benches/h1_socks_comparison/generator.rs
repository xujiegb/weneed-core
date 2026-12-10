// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Standard SOCKS5 data plane; no fixture-specific open/ready/ACK/terminal frames.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use weneed_runtime::CancellationToken;

use super::ack_qualification::{CoreSocksAckControl, GeneratorAckAction};
use super::common::{
    self, Context, Control, Gauge, IO_TIMEOUT, LiveGuard, RoundSummary, SLOW_CHUNK, SLOW_DELAY,
    Shape, TARGET_READY, emit, failure,
};

struct Connection {
    socket: TcpStream,
    local_addr: SocketAddr,
    started: Instant,
    connected: Instant,
}

struct Measurement {
    qualified_cancel: bool,
    sequence: usize,
    shape: Shape,
    local_addr: SocketAddr,
    tcp_connect_us: u128,
    cohort_wait_us: u128,
    method_us: u128,
    connect_request_us: u128,
    establish_us: u128,
    first_byte_us: u128,
    all_data_confirmed_us: u128,
    eof_us: u128,
    socket_shutdown_us: u128,
    e2e_us: u128,
    upload_write_count: usize,
    upload_socket_write_us: u128,
    payload_hash: String,
    upload_hash: Option<String>,
    completed_at: Instant,
}

/// Failure-only context. Counts include successful operations, never guessed
/// partial progress inside an unsuccessful `read_exact` or `write_all`.
#[derive(Default)]
struct ExchangeProgress {
    step: &'static str,
    read_exact_expected: Option<usize>,
    completed_read_bytes: usize,
    ready_completed_bytes: usize,
    upload_completed_bytes: usize,
    echo_completed_bytes: usize,
}

impl ExchangeProgress {
    fn step(&mut self, step: &'static str) {
        self.step = step;
        self.read_exact_expected = None;
    }

    fn reading_exact(&mut self, step: &'static str, expected: usize) {
        self.step = step;
        self.read_exact_expected = Some(expected);
    }

    fn read_completed(&mut self, bytes: usize) {
        self.completed_read_bytes += bytes;
        self.read_exact_expected = None;
    }

    fn fields(&self, local_addr: SocketAddr) -> String {
        format!(
            "|socks_local_addr={local_addr}|exchange_step={}|read_exact_expected={}|successful_read_operation_bytes={}|ready_completed_bytes={}|upload_socket_write_all_completed_bytes={}|echo_completed_bytes={}|partial_failed_operation_bytes=unavailable|byte_count_scope=successful_operations_only_not_total_partial_progress",
            self.step,
            self.read_exact_expected
                .map_or_else(|| "not_active".to_owned(), |value| value.to_string()),
            self.completed_read_bytes,
            self.ready_completed_bytes,
            self.upload_completed_bytes,
            self.echo_completed_bytes,
        )
    }
}

async fn bounded<T>(
    cancellation: &CancellationToken,
    budget: Duration,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        result = timeout(budget, future) => result.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "SOCKS generator fixture I/O deadline")
        })?,
    }
}

async fn socks_connect(
    socket: &mut TcpStream,
    target: SocketAddr,
    cancellation: &CancellationToken,
    budget: Duration,
    progress: &mut ExchangeProgress,
) -> io::Result<(u128, u128)> {
    let method_started = Instant::now();
    progress.step("socks_method_write");
    bounded(cancellation, budget, socket.write_all(&[5, 1, 0])).await?;
    let mut method = [0_u8; 2];
    progress.reading_exact("socks_method_read", method.len());
    bounded(cancellation, budget, socket.read_exact(&mut method)).await?;
    progress.read_completed(method.len());
    if method != [5, 0] {
        return Err(failure("SOCKS NoAuth method reply differs from 05 00"));
    }
    let method_us = method_started.elapsed().as_micros();
    let IpAddr::V4(ip) = target.ip() else {
        return Err(failure("SOCKS comparison target must be IPv4"));
    };
    let mut request = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
    request[4..8].copy_from_slice(&ip.octets());
    request[8..].copy_from_slice(&target.port().to_be_bytes());
    let connect_started = Instant::now();
    progress.step("socks_connect_write");
    bounded(cancellation, budget, socket.write_all(&request)).await?;
    let mut reply = [0_u8; 4];
    progress.reading_exact("socks_connect_reply_head", reply.len());
    bounded(cancellation, budget, socket.read_exact(&mut reply)).await?;
    progress.read_completed(reply.len());
    if reply[..3] != [5, 0, 0] {
        return Err(failure(format!(
            "SOCKS CONNECT was not successful: {reply:?}"
        )));
    }
    let address_bytes = match reply[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0_u8; 1];
            progress.reading_exact("socks_connect_reply_domain_length", length.len());
            bounded(cancellation, budget, socket.read_exact(&mut length)).await?;
            progress.read_completed(length.len());
            if length[0] == 0 {
                return Err(failure("SOCKS reply has an empty domain address"));
            }
            usize::from(length[0]) + 2
        }
        _ => return Err(failure("SOCKS reply has an invalid address type")),
    };
    let mut address = vec![0_u8; address_bytes];
    progress.reading_exact("socks_connect_reply_address", address.len());
    bounded(cancellation, budget, socket.read_exact(&mut address)).await?;
    progress.read_completed(address.len());
    Ok((method_us, connect_started.elapsed().as_micros()))
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the SOCKS, real target readiness, payload and exact EOF boundaries in one ordered fixture exchange"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "Borrow failure context without changing the existing ordered exchange inputs or I/O futures"
)]
async fn exchange(
    context: &Context,
    cancellation: &CancellationToken,
    connection: Connection,
    sequence: usize,
    target: SocketAddr,
    gate: &Barrier,
    ack_control: Option<&CoreSocksAckControl>,
    progress: &mut ExchangeProgress,
) -> io::Result<Measurement> {
    progress.step("cohort_wait");
    gate.wait().await;
    let released = Instant::now();
    let Connection {
        mut socket,
        local_addr,
        started,
        connected,
    } = connection;
    let budget = context.fixture_io_timeout();
    let shape = Shape::for_sequence(context.config.profile, sequence);
    let payload = common::payload(sequence, context.config.payload_bytes, shape);
    let (method_us, connect_request_us) =
        socks_connect(&mut socket, target, cancellation, budget, progress).await?;
    let establish_us = started.elapsed().as_micros();
    let mut ready = [0_u8; 8];
    progress.reading_exact("target_ready_first_byte", 1);
    bounded(cancellation, budget, socket.read_exact(&mut ready[..1])).await?;
    progress.read_completed(1);
    progress.ready_completed_bytes = 1;
    let first_byte_us = started.elapsed().as_micros();
    progress.reading_exact("target_ready_remaining_bytes", ready.len() - 1);
    bounded(cancellation, budget, socket.read_exact(&mut ready[1..])).await?;
    progress.read_completed(ready.len() - 1);
    progress.ready_completed_bytes = ready.len();
    if &ready != TARGET_READY {
        return Err(failure("target application readiness bytes differ"));
    }
    progress.step("ack_qualification_ready");
    if let Some(ack) = ack_control
        && matches!(
            ack.generator_ready(sequence, local_addr, cancellation)
                .await?,
            GeneratorAckAction::ExpectCoreCancellation
        )
    {
        let mut tail = [0_u8; 1];
        progress.step("qualified_cancel_eof");
        let tail_bytes = bounded(cancellation, budget, socket.read(&mut tail)).await?;
        progress.read_completed(tail_bytes);
        if tail_bytes != 0 {
            return Err(failure(
                "application bytes followed a zero-payload Core cancellation",
            ));
        }
        let eof_us = started.elapsed().as_micros();
        let shutdown_started = Instant::now();
        progress.step("qualified_cancel_socket_shutdown");
        bounded(cancellation, budget, socket.shutdown()).await?;
        drop(socket);
        let completed_at = Instant::now();
        return Ok(Measurement {
            qualified_cancel: true,
            sequence,
            shape,
            local_addr,
            tcp_connect_us: connected.duration_since(started).as_micros(),
            cohort_wait_us: released.saturating_duration_since(connected).as_micros(),
            method_us,
            connect_request_us,
            establish_us,
            first_byte_us,
            all_data_confirmed_us: 0,
            eof_us,
            socket_shutdown_us: completed_at.duration_since(shutdown_started).as_micros(),
            e2e_us: completed_at.duration_since(started).as_micros(),
            upload_write_count: 0,
            upload_socket_write_us: 0,
            payload_hash: "not_applicable".to_owned(),
            upload_hash: None,
            completed_at,
        });
    }
    let chunk_size = if shape.slow_upload() {
        SLOW_CHUNK
    } else {
        payload.len()
    };
    let mut upload_socket_write_us = 0;
    let mut upload_write_count = 0;
    for chunk in payload.chunks(chunk_size) {
        let write_started = Instant::now();
        progress.step("application_upload_write_all");
        bounded(cancellation, budget, socket.write_all(chunk)).await?;
        progress.upload_completed_bytes += chunk.len();
        progress.step("application_upload_flush");
        bounded(cancellation, budget, socket.flush()).await?;
        upload_socket_write_us += write_started.elapsed().as_micros();
        upload_write_count += 1;
        if shape.slow_upload() {
            sleep(SLOW_DELAY).await;
        }
    }
    let mut response = vec![0_u8; context.config.download_bytes];
    progress.reading_exact("application_exact_echo", response.len());
    bounded(cancellation, budget, socket.read_exact(&mut response)).await?;
    progress.read_completed(response.len());
    progress.echo_completed_bytes = response.len();
    let asymmetric = context.config.download_bytes != context.config.payload_bytes;
    let expected_response =
        asymmetric.then(|| common::payload(sequence, context.config.download_bytes, shape));
    if response != *expected_response.as_ref().unwrap_or(&payload) {
        return Err(failure("SOCKS generator exact echo mismatch"));
    }
    let all_data_confirmed_us = started.elapsed().as_micros();
    let mut tail = [0_u8; 1];
    progress.step("product_eof_after_exact_echo");
    let tail_bytes = bounded(cancellation, budget, socket.read(&mut tail)).await?;
    progress.read_completed(tail_bytes);
    if tail_bytes != 0 {
        return Err(failure("unexpected bytes after the complete target echo"));
    }
    let eof_us = started.elapsed().as_micros();
    let shutdown_started = Instant::now();
    progress.step("generator_socket_shutdown");
    bounded(cancellation, budget, socket.shutdown()).await?;
    drop(socket);
    let completed_at = Instant::now();
    Ok(Measurement {
        qualified_cancel: false,
        sequence,
        shape,
        local_addr,
        tcp_connect_us: connected.duration_since(started).as_micros(),
        cohort_wait_us: released.saturating_duration_since(connected).as_micros(),
        method_us,
        connect_request_us,
        establish_us,
        first_byte_us,
        all_data_confirmed_us,
        eof_us,
        socket_shutdown_us: completed_at.duration_since(shutdown_started).as_micros(),
        e2e_us: completed_at.duration_since(started).as_micros(),
        upload_write_count,
        upload_socket_write_us,
        payload_hash: common::hash(&response),
        upload_hash: asymmetric.then(|| common::hash(&payload)),
        completed_at,
    })
}

fn report_session(context: &Context, measurement: &Measurement) {
    let confirmed = if measurement.qualified_cancel {
        "not_applicable".to_owned()
    } else {
        measurement.all_data_confirmed_us.to_string()
    };
    let bytes = if measurement.qualified_cancel {
        0
    } else {
        context.config.payload_bytes
    };
    let bytes_down = if measurement.qualified_cancel {
        0
    } else {
        context.config.download_bytes
    };
    let hashes = measurement
        .upload_hash
        .as_ref()
        .map_or_else(String::new, |hash| {
            format!(
                "|upload_sha256={hash}|download_sha256={}",
                measurement.payload_hash
            )
        });
    emit(
        context,
        "SESSION",
        &format!(
            "entry=corehost_socks|sequence={}|wave={}|shape={}|clean={}|socks_local_addr={}|socks_connect_us={}|cohort_wait_us={}|socks_method_us={}|socks_password_us=not_applicable|socks_connect_request_us={}|socks_success_us={}|establish_us={}|first_byte_us={}|all_data_confirmed_us={confirmed}|product_eof_us={}|generator_socket_shutdown_us={}|e2e_us={}|upload_socket_write_count={}|upload_socket_write_us={}|upload_completion_scope=local_socket_write_only|bytes_up={bytes}|bytes_down={bytes_down}|payload_sha256={}|product_eof=true|cancelled={}|qualification_cancel_observed={}|timing_origin=generator_socket_connect_invoked|protocol_session_id=unavailable{hashes}",
            measurement.sequence,
            context.config.sequence_wave(measurement.sequence),
            measurement.shape.name(),
            !measurement.qualified_cancel,
            measurement.local_addr,
            measurement.tcp_connect_us,
            measurement.cohort_wait_us,
            measurement.method_us,
            measurement.connect_request_us,
            measurement.establish_us,
            measurement.establish_us,
            measurement.first_byte_us,
            measurement.eof_us,
            measurement.socket_shutdown_us,
            measurement.e2e_us,
            measurement.upload_write_count,
            measurement.upload_socket_write_us,
            measurement.payload_hash,
            measurement.qualified_cancel,
            measurement.qualified_cancel,
        ),
    );
}

fn report_failure(context: &Context, sequence: Option<usize>, stage: &str, error: &io::Error) {
    report_failure_context(context, sequence, stage, error, "");
}

fn report_failure_context(
    context: &Context,
    sequence: Option<usize>,
    stage: &str,
    error: &io::Error,
    extra: &str,
) {
    emit(
        context,
        "SESSION",
        &format!(
            "entry=corehost_socks|sequence={}|clean=false|stage={stage}|io_kind={:?}|raw_os_error={}|detail={}{extra}",
            sequence.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
            error.kind(),
            error
                .raw_os_error()
                .map_or_else(|| "none".to_owned(), |value| value.to_string()),
            common::field(&error.to_string()),
        ),
    );
}

/// Standard SOCKS has no per-session marker, so per-session correlation keys on the
/// generator local tuple. The OS hands out ephemeral ports at random and the product
/// side closes first, freeing generator ports immediately; at C1000 the same port is
/// reissued to a later session (observed in d-formal02-p07-short-c1000-r1-sync), which
/// the no-guess validator must reject. Reserve one deterministic local port per
/// (round, sequence) outside the OS dynamic range so tuples are unique by
/// construction; every port is pre-bound and held at round start, so a conflicting
/// static third-party listener (observed 127.0.0.1:24748) fails the span fast and the
/// next candidate span is tried instead of colliding mid-round. No `SO_REUSEADDR`:
/// `TIME_WAIT` protection stays intact.
static GENERATOR_ROUND: AtomicUsize = AtomicUsize::new(0);

const GENERATOR_PORT_BASES: [u32; 5] = [20000, 26000, 32000, 38000, 44000];
const GENERATOR_PORT_SPAN: u32 = 6000;

fn reserve_round_sockets(context: &Context, round: usize) -> io::Result<VecDeque<TcpSocket>> {
    let sessions = context.config.sessions();
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reserved generator local-port span exceeded for this round",
        )
    };
    if sessions == 0 || sessions > GENERATOR_PORT_SPAN as usize {
        return Err(invalid());
    }
    let mut last_error = None;
    for offset in 0..GENERATOR_PORT_BASES.len() {
        let base = GENERATOR_PORT_BASES[(round + offset) % GENERATOR_PORT_BASES.len()];
        match reserve_span(base, sessions) {
            Ok(sockets) => return Ok(sockets),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(invalid))
}

fn reserve_span(base: u32, sessions: usize) -> io::Result<VecDeque<TcpSocket>> {
    let mut sockets = VecDeque::with_capacity(sessions);
    for sequence in 0..sessions {
        let sequence = u32::try_from(sequence).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reserved generator sequence out of range",
            )
        })?;
        let port = u16::try_from(base + sequence).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reserved generator local port out of range",
            )
        })?;
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
        sockets.push_back(socket);
    }
    Ok(sockets)
}

async fn connect_wave(
    _context: &Context,
    control: &Control,
    client: SocketAddr,
    reserved: &mut VecDeque<TcpSocket>,
    concurrency: usize,
) -> io::Result<Vec<Connection>> {
    let mut connections = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let socket = reserved.pop_front().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reserved generator sockets exhausted",
            )
        })?;
        let started = Instant::now();
        let socket = bounded(&control.abort, IO_TIMEOUT, socket.connect(client)).await?;
        let connected = Instant::now();
        socket.set_nodelay(true)?;
        let local_addr = socket.local_addr()?;
        connections.push(Connection {
            socket,
            local_addr,
            started,
            connected,
        });
    }
    Ok(connections)
}

#[derive(Clone, Copy)]
struct WaveInputs<'a> {
    context: &'a Context,
    control: &'a Control,
    target: SocketAddr,
    gate: &'a Arc<Barrier>,
    gauge: &'a Arc<Gauge>,
    ack_control: Option<&'a Arc<CoreSocksAckControl>>,
}

fn spawn_wave(
    inputs: WaveInputs<'_>,
    connections: Vec<Connection>,
    wave: usize,
) -> JoinSet<Option<Measurement>> {
    let mut tasks = JoinSet::new();
    for (index, connection) in connections.into_iter().enumerate() {
        let context = inputs.context.clone();
        let cancellation = inputs.control.abort.clone();
        let gate = Arc::clone(inputs.gate);
        let gauge = Arc::clone(inputs.gauge);
        let ack_control = inputs.ack_control.cloned();
        let target = inputs.target;
        let sequence = context.config.wave_start(wave) + index;
        tasks.spawn(async move {
            let _live = LiveGuard::new(gauge);
            let local_addr = connection.local_addr;
            let mut progress = ExchangeProgress::default();
            match exchange(
                &context,
                &cancellation,
                connection,
                sequence,
                target,
                &gate,
                ack_control.as_deref(),
                &mut progress,
            )
            .await
            {
                Ok(measurement) => {
                    report_session(&context, &measurement);
                    Some(measurement)
                }
                Err(error) => {
                    report_failure_context(
                        &context,
                        Some(sequence),
                        "socks-exchange",
                        &error,
                        &progress.fields(local_addr),
                    );
                    None
                }
            }
        });
    }
    tasks
}

fn measurement_fields(measurements: &[Measurement]) -> String {
    let populations = [
        (
            "socks_connect",
            measurements
                .iter()
                .map(|m| m.tcp_connect_us)
                .collect::<Vec<_>>(),
        ),
        (
            "socks_method",
            measurements.iter().map(|m| m.method_us).collect(),
        ),
        (
            "socks_success",
            measurements.iter().map(|m| m.establish_us).collect(),
        ),
        (
            "first_byte",
            measurements.iter().map(|m| m.first_byte_us).collect(),
        ),
        (
            "all_data_confirmed",
            measurements
                .iter()
                .filter(|m| !m.qualified_cancel)
                .map(|m| m.all_data_confirmed_us)
                .collect(),
        ),
        ("e2e", measurements.iter().map(|m| m.e2e_us).collect()),
        (
            "generator_socket_shutdown",
            measurements.iter().map(|m| m.socket_shutdown_us).collect(),
        ),
    ];
    populations.into_iter().map(|(name, values)| {
        if values.is_empty() { format!("{name}_n=0|{name}_p50_us=unavailable|{name}_p95_us=unavailable|{name}_p99_us=unavailable") }
        else { common::latency_fields(name, &values) }
    }).collect::<Vec<_>>().join("|")
}

#[allow(
    clippy::too_many_lines,
    reason = "Own all bounded waves and runtime teardown in the same role supervisor"
)]
pub fn run_generator(
    context: &Context,
    control: &Control,
    ack_control: Option<&Arc<CoreSocksAckControl>>,
) -> io::Result<RoundSummary> {
    let client = context.require_address("client")?;
    let target = context.require_address("target")?;
    let started = Instant::now();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let gauge = Arc::new(Gauge::default());
    let round = GENERATOR_ROUND.fetch_add(1, Ordering::SeqCst);
    let mut reserved = reserve_round_sockets(context, round)?;
    let mut measurements = Vec::with_capacity(context.config.sessions());
    let mut failures = 0;
    runtime.block_on(async {
        for wave in 0..context.config.waves {
            emit(context, "WAVE", &format!("stage=start|wave={}|elapsed_us={}", wave + 1, started.elapsed().as_micros()));
            let concurrency = context.config.wave_concurrency(wave);
            let connections = match connect_wave(context, control, client, &mut reserved, concurrency).await {
                Ok(connections) => connections,
                Err(error) => { failures += 1; report_failure(context, None, "socks-tcp-connect", &error); break; }
            };
            let gate = Arc::new(Barrier::new(concurrency + 1));
            let mut tasks = spawn_wave(WaveInputs { context, control, target, gate: &gate, gauge: &gauge, ack_control }, connections, wave);
            gate.wait().await;
            while let Some(joined) = tasks.join_next().await {
                match joined {
                    Ok(Some(measurement)) => measurements.push(measurement),
                    Ok(None) => failures += 1,
                    Err(error) => { failures += 1; emit(context, "ERROR", &format!("stage=generator-task-join|detail={}", common::field(&error.to_string()))); }
                }
                gauge.joined();
            }
            emit(context, "WAVE", &format!("stage=complete|wave={}|success={}|qualified_cancellations={}|failure={failures}|elapsed_us={}", wave + 1, measurements.iter().filter(|m| !m.qualified_cancel).count(), measurements.iter().filter(|m| m.qualified_cancel).count(), started.elapsed().as_micros()));
            if failures != 0 || control.abort.is_cancelled() { break; }
            if common::memory_experiment::enabled(context) {
                let stage = common::memory_experiment::segment_stage(wave, "complete");
                let observed = format!("segment={}|segment_sessions={concurrency}|completed={}|active_tasks={}|exact_data=true|product_eof=true", wave + 1, measurements.len(), gauge.live.load(Ordering::SeqCst));
                let result = async {
                    common::memory_experiment::Gate::new(context, &stage, &observed)?.wait_async(context, control).await
                }.await;
                if let Err(error) = result { failures += 1; report_failure(context, None, "memory-gate", &error); break; }
            }
        }
    });
    let elapsed_us = measurements
        .iter()
        .map(|value| {
            value
                .completed_at
                .saturating_duration_since(started)
                .as_micros()
        })
        .max()
        .unwrap_or(0);
    let shutdown_started = Instant::now();
    drop(runtime);
    let shutdown_us = shutdown_started.elapsed().as_micros();
    let business_count = measurements.iter().filter(|m| !m.qualified_cancel).count();
    let qualified_cancel_count = measurements.len() - business_count;
    let count = business_count as u128;
    let rate = count * 1_000_000_000 / elapsed_us.max(1);
    let throughput = count
        * (context.config.payload_bytes + context.config.download_bytes) as u128
        * 1_000_000_000
        / elapsed_us.max(1)
        / (1024 * 1024);
    let clean = failures == 0
        && !control.abort.is_cancelled()
        && business_count == context.config.sessions()
        && gauge.clean();
    Ok(RoundSummary {
        clean,
        success: business_count,
        failure: failures,
        extra: format!(
            "entry=corehost_socks|{}|{}|elapsed_us={elapsed_us}|shutdown_us={shutdown_us}|sessions_per_second_milli={rate}|application_mib_per_second_milli={throughput}|application_bytes={}|target_ready_bytes={}|payload_exact={clean}|qualified_cancellations={qualified_cancel_count}|observed_sessions={}|timing_scope=generator_runtime_start_to_final_exact_echo_eof_and_socket_shutdown|socks_auth=noauth|generator_runtime=current_thread|business_end=target_and_generator_byte_equality_then_eof",
            gauge.fields("tasks"),
            measurement_fields(&measurements),
            business_count * (context.config.payload_bytes + context.config.download_bytes),
            measurements.len() * TARGET_READY.len(),
            measurements.len(),
        ),
    })
}
