// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes};
use h2::Reason;
use http::header::CONTENT_LENGTH;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Barrier, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use weneed_config_adapter::parse_xhttp_json;
use weneed_runtime::{
    CancellationToken, XhttpH2ApplicationSession, XhttpH2ConnectionError, XhttpH2ConnectionPolicy,
    XhttpH2ConnectionReport, XhttpH2ConnectionService, XhttpH2LegacyRequest,
};

mod runner_compat;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_OWNER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENCY: usize = 4_096;
const LISTENER_BACKLOG: u32 = 4_096;

/// Bench-specific options taking a value, mirrored from `Args::parse` so the
/// standard libtest argument extractor can forward them untouched.
const BENCH_VALUE_OPTIONS: &[&str] = &[
    "--concurrency",
    "--rounds",
    "--warmup",
    "--payload-bytes",
    "--requests-per-connection",
];

#[derive(Clone, Copy, Debug)]
struct Args {
    concurrency: usize,
    rounds: usize,
    warmup: usize,
    payload_bytes: usize,
    requests_per_connection: usize,
}

impl Args {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut parsed = Self {
            concurrency: 1,
            rounds: 1,
            warmup: 1,
            payload_bytes: 1_024,
            requests_per_connection: 1,
        };
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--concurrency" => &mut parsed.concurrency,
                "--rounds" => &mut parsed.rounds,
                "--warmup" => &mut parsed.warmup,
                "--payload-bytes" => &mut parsed.payload_bytes,
                "--requests-per-connection" => &mut parsed.requests_per_connection,
                _ => return Err(format!("unknown argument: {argument}")),
            };
            let value = arguments
                .next()
                .ok_or_else(|| format!("missing value after {argument}"))?;
            *target = value
                .parse::<usize>()
                .map_err(|_| format!("invalid integer for {argument}: {value}"))?;
        }
        if parsed.concurrency == 0 || parsed.concurrency > MAX_CONCURRENCY {
            return Err(format!(
                "concurrency must be in 1..={MAX_CONCURRENCY}, got {}",
                parsed.concurrency
            ));
        }
        if parsed.rounds == 0 {
            return Err("rounds must be non-zero".to_owned());
        }
        if parsed.payload_bytes == 0 || parsed.payload_bytes > 1024 * 1024 {
            return Err(format!(
                "payload bytes must be in 1..=1048576, got {}",
                parsed.payload_bytes
            ));
        }
        if parsed.requests_per_connection == 0 || parsed.requests_per_connection > 10_000 {
            return Err(format!(
                "requests per connection must be in 1..=10000, got {}",
                parsed.requests_per_connection
            ));
        }
        Ok(parsed)
    }
}

#[derive(Debug)]
struct ClientSuccess {
    tcp_connect: Duration,
    h2_ready: Duration,
    total: Duration,
    bytes: usize,
}

type ClientResult = Result<ClientSuccess, &'static str>;

struct ClientAttempt {
    result: ClientResult,
    driver: Option<JoinHandle<Result<(), h2::Error>>>,
}

#[derive(Clone, Debug, Default)]
struct ServerResult {
    accepted: usize,
    connections: usize,
    requests: usize,
    completed: usize,
    legacy: usize,
    graceful: usize,
    connection_errors: usize,
    cancelled_handshakes: usize,
    handshake_timeouts: usize,
    first_settings_timeouts: usize,
    handshake_errors: usize,
    established_connection_errors: usize,
    task_panics: usize,
    request_failures: usize,
}

#[derive(Debug)]
struct RoundResult {
    elapsed: Duration,
    shutdown: Duration,
    successes: Vec<ClientSuccess>,
    failures: BTreeMap<&'static str, usize>,
    server: ServerResult,
    drivers_joined: usize,
    driver_errors: usize,
    listener_rebind: bool,
}

fn main() {
    let raw_arguments: Vec<String> = std::env::args().skip(1).collect();
    let (standard, bench_arguments) =
        runner_compat::extract(&raw_arguments, BENCH_VALUE_OPTIONS, false).unwrap_or_else(
            |error| {
                eprintln!("h2-concurrency argument error: {error}");
                std::process::exit(2);
            },
        );
    if standard.list {
        runner_compat::print_listing(&["h2_concurrency"], &standard);
        return;
    }
    let args = Args::parse(&bench_arguments).unwrap_or_else(|error| {
        eprintln!("h2-concurrency argument error: {error}");
        std::process::exit(2);
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap_or_else(|error| {
            eprintln!("h2-concurrency runtime failed: {error}");
            std::process::exit(3);
        });

    println!(
        "H2_CONCURRENCY_START|concurrency={}|warmup={}|rounds={}|payload_bytes={}|requests_per_connection={}|listener_backlog={LISTENER_BACKLOG}|runtime_threads=1|transport=loopback-tcp|route=xhttp-legacy",
        args.concurrency,
        args.warmup,
        args.rounds,
        args.payload_bytes,
        args.requests_per_connection
    );
    let mut clean = true;
    for index in 0..args.warmup {
        let result = runtime.block_on(run_round(args));
        clean &= print_round("warmup", index + 1, args, &result);
    }
    for index in 0..args.rounds {
        let result = runtime.block_on(run_round(args));
        clean &= print_round("measure", index + 1, args, &result);
    }
    drop(runtime);

    println!(
        "H2_CONCURRENCY_FINAL|concurrency={}|clean={clean}|expected_connections={}|expected_requests={}|listener_backlog={LISTENER_BACKLOG}",
        args.concurrency,
        args.concurrency,
        logical_requests(args)
    );
    if !clean {
        std::process::exit(4);
    }
}

async fn run_round(args: Args) -> RoundResult {
    let listener = bind_benchmark_listener().expect("bind H2 benchmark listener");
    let address = listener.local_addr().expect("read H2 listener address");
    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(1).expect("one is non-zero"),
        IO_TIMEOUT,
        IO_TIMEOUT,
        SHUTDOWN_TIMEOUT,
        Duration::from_millis(1),
    )
    .expect("valid H2 benchmark policy");
    let plan = parse_xhttp_json(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "uplinkDataPlacement":"body",
            "scMaxEachPostBytes":1048576, "scMaxBufferedPosts":4
        }"#,
    )
    .expect("valid H2 benchmark XHTTP plan");
    let service = XhttpH2ConnectionService::spawn_with_policy(&plan, cancellation.clone(), policy)
        .expect("build H2 benchmark service");
    let server_progress = Arc::new(Mutex::new(ServerResult::default()));
    let server = tokio::spawn(run_server(
        listener,
        service,
        args.concurrency,
        Arc::clone(&server_progress),
    ));

    let barrier = Arc::new(Barrier::new(args.concurrency + 1));
    let payload: Arc<[u8]> = vec![0x5a; args.payload_bytes].into();
    let mut clients = JoinSet::new();
    for _ in 0..args.concurrency {
        let barrier = Arc::clone(&barrier);
        let payload = Arc::clone(&payload);
        clients.spawn(async move {
            barrier.wait().await;
            run_client(address, payload, args.requests_per_connection).await
        });
    }

    let started = Instant::now();
    barrier.wait().await;
    let mut successes = Vec::with_capacity(args.concurrency);
    let mut failures = BTreeMap::new();
    let mut drivers = Vec::with_capacity(args.concurrency);
    while let Some(joined) = clients.join_next().await {
        match joined {
            Ok(attempt) => {
                if let Some(driver) = attempt.driver {
                    drivers.push(driver);
                }
                match attempt.result {
                    Ok(success) => successes.push(success),
                    Err(category) => *failures.entry(category).or_insert(0) += 1,
                }
            }
            Err(_) => *failures.entry("client-task-panic").or_insert(0) += 1,
        }
    }

    let shutdown_started = Instant::now();
    cancellation.cancel();
    let server = join_server_owner(server, &server_progress, &mut failures).await;
    let mut drivers_joined = 0;
    let mut driver_errors = 0;
    let driver_deadline = tokio::time::Instant::now() + SHUTDOWN_TIMEOUT;
    for mut driver in drivers {
        match tokio::time::timeout_at(driver_deadline, &mut driver).await {
            Ok(Ok(Ok(()))) => drivers_joined += 1,
            Ok(Ok(Err(_)) | Err(_)) => {
                drivers_joined += 1;
                driver_errors += 1;
            }
            Err(_) => {
                driver.abort();
                let _ = driver.await;
                driver_errors += 1;
            }
        }
    }
    let listener_rebind = StdTcpListener::bind(address).is_ok();
    let shutdown = shutdown_started.elapsed();

    RoundResult {
        elapsed: started.elapsed(),
        shutdown,
        successes,
        failures,
        server,
        drivers_joined,
        driver_errors,
        listener_rebind,
    }
}

fn bind_benchmark_listener() -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    socket.listen(LISTENER_BACKLOG)
}

async fn join_server_owner(
    mut server: JoinHandle<ServerResult>,
    progress: &Mutex<ServerResult>,
    failures: &mut BTreeMap<&'static str, usize>,
) -> ServerResult {
    match timeout(SERVER_OWNER_TIMEOUT, &mut server).await {
        Ok(Ok(server)) => server,
        Ok(Err(_)) => {
            *failures.entry("server-owner-panic").or_insert(0) += 1;
            server_snapshot(progress)
        }
        Err(_) => {
            server.abort();
            let _ = server.await;
            *failures.entry("server-owner-timeout").or_insert(0) += 1;
            server_snapshot(progress)
        }
    }
}

async fn run_server(
    listener: TcpListener,
    service: XhttpH2ConnectionService,
    expected: usize,
    progress: Arc<Mutex<ServerResult>>,
) -> ServerResult {
    let (applications, mut application_receiver) = mpsc::channel::<XhttpH2ApplicationSession>(1);
    let application_owner = tokio::spawn(async move {
        while let Some(application) = application_receiver.recv().await {
            let _ = application.close().await;
        }
    });
    let mut connections = JoinSet::new();
    let mut result = ServerResult::default();
    for _ in 0..expected {
        let (socket, _) = timeout(IO_TIMEOUT, listener.accept())
            .await
            .expect("H2 listener accept timed out")
            .expect("H2 listener accept failed");
        result.accepted += 1;
        *progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = result.clone();
        let service = service.clone();
        let applications = applications.clone();
        connections.spawn(async move {
            service
                .serve(socket, echo_legacy_request, applications)
                .await
        });
    }
    drop(listener);
    drop(applications);

    while let Some(joined) = connections.join_next().await {
        record_server_join(&mut result, joined);
        *progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = result.clone();
    }
    let _ = application_owner.await;
    result
}

fn server_snapshot(progress: &Mutex<ServerResult>) -> ServerResult {
    progress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn record_server_join(
    result: &mut ServerResult,
    joined: Result<Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>, tokio::task::JoinError>,
) {
    result.connections += 1;
    match joined {
        Ok(Ok(report)) => record_server_report(result, &report),
        Ok(Err(XhttpH2ConnectionError::CancelledDuringHandshake)) => {
            result.connection_errors += 1;
            result.cancelled_handshakes += 1;
        }
        Ok(Err(XhttpH2ConnectionError::HandshakeTimedOut)) => {
            result.connection_errors += 1;
            result.handshake_timeouts += 1;
        }
        Ok(Err(XhttpH2ConnectionError::FirstSettingsTimedOut)) => {
            result.connection_errors += 1;
            result.first_settings_timeouts += 1;
        }
        Ok(Err(XhttpH2ConnectionError::Handshake(_))) => {
            result.connection_errors += 1;
            result.handshake_errors += 1;
        }
        Ok(Err(XhttpH2ConnectionError::Connection { report, .. }
            | XhttpH2ConnectionError::NormalCloseTimedOut { report, .. })) => {
            result.connection_errors += 1;
            result.established_connection_errors += 1;
            record_server_report(result, &report);
        }
        Err(_) => result.task_panics += 1,
    }
}

fn record_server_report(result: &mut ServerResult, report: &XhttpH2ConnectionReport) {
    result.requests += report.accepted_requests();
    result.completed += report.completed_requests();
    result.legacy += report.legacy_requests();
    result.graceful += report.graceful_shutdowns();
    result.request_failures += report.route_failures()
        + report.legacy_failures()
        + report.application_dispatch_failures()
        + report.request_panics()
        + report.requests_aborted()
        + report.drain_timeouts();
}

async fn echo_legacy_request(legacy: XhttpH2LegacyRequest) -> Result<(), String> {
    let (_, mut request, mut respond, response_headers) = legacy.into_parts();
    let mut payload = Vec::new();
    while let Some(next) = request.body_mut().data().await {
        let bytes = next.map_err(|error| error.to_string())?;
        let length = bytes.len();
        request
            .body_mut()
            .flow_control()
            .release_capacity(length)
            .map_err(|error| error.to_string())?;
        payload.extend_from_slice(&bytes);
    }
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|error| error.to_string())?;
    response.headers_mut().clone_from(&response_headers);
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&payload.len().to_string()).map_err(|error| error.to_string())?,
    );
    let end_stream = payload.is_empty();
    let mut body = respond
        .send_response(response, end_stream)
        .map_err(|error| error.to_string())?;
    if !end_stream {
        body.send_data(Bytes::from(payload), true)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn run_client(
    address: SocketAddr,
    payload: Arc<[u8]>,
    requests_per_connection: usize,
) -> ClientAttempt {
    let started = Instant::now();
    let socket = match await_io(
        timeout(IO_TIMEOUT, TcpStream::connect(address)),
        "tcp-connect-timeout",
        "tcp-connect-io",
    )
    .await
    {
        Ok(socket) => socket,
        Err(category) => {
            return ClientAttempt {
                result: Err(category),
                driver: None,
            };
        }
    };
    let tcp_connect = started.elapsed();
    let _ = socket.set_nodelay(true);
    let (sender, connection) = match timeout(IO_TIMEOUT, h2::client::handshake(socket)).await {
        Ok(Ok(parts)) => parts,
        Ok(Err(_)) => {
            return ClientAttempt {
                result: Err("h2-handshake"),
                driver: None,
            };
        }
        Err(_) => {
            return ClientAttempt {
                result: Err("h2-handshake-timeout"),
                driver: None,
            };
        }
    };
    let driver = tokio::spawn(connection);
    let result = run_exchange(
        sender,
        payload,
        requests_per_connection,
        started,
        tcp_connect,
    )
    .await;
    ClientAttempt {
        result,
        driver: Some(driver),
    }
}

async fn run_exchange(
    mut sender: h2::client::SendRequest<Bytes>,
    payload: Arc<[u8]>,
    requests_per_connection: usize,
    started: Instant,
    tcp_connect: Duration,
) -> ClientResult {
    let mut h2_ready = None;
    let mut total_bytes = 0_usize;
    for sequence in 0..requests_per_connection {
        sender = match timeout(IO_TIMEOUT, sender.ready()).await {
            Ok(Ok(sender)) => sender,
            Ok(Err(_)) => return Err("h2-ready"),
            Err(_) => return Err("h2-ready-timeout"),
        };
        h2_ready.get_or_insert_with(|| started.elapsed());
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/xhttp/bench-{sequence}?x_padding={}",
                "X".repeat(100)
            ))
            .header(CONTENT_LENGTH, payload.len())
            .body(())
            .map_err(|_| "request-build")?;
        let (response, stream) = sender
            .send_request(request, false)
            .map_err(|_| "request-send")?;
        send_body(stream, Bytes::copy_from_slice(payload.as_ref()))
            .await
            .map_err(|_| "request-body")?;
        let mut response = match timeout(IO_TIMEOUT, response).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err("response-head"),
            Err(_) => return Err("response-head-timeout"),
        };
        if response.status() != StatusCode::OK {
            return Err("response-status");
        }
        let mut received = Vec::with_capacity(payload.len());
        loop {
            let next = timeout(IO_TIMEOUT, response.body_mut().data()).await;
            match next {
                Ok(Some(Ok(bytes))) => {
                    let length = bytes.len();
                    response
                        .body_mut()
                        .flow_control()
                        .release_capacity(length)
                        .map_err(|_| "response-flow")?;
                    received.extend_from_slice(&bytes);
                }
                Ok(Some(Err(_))) => return Err("response-body"),
                Ok(None) => break,
                Err(_) => return Err("response-body-timeout"),
            }
        }
        if received.as_slice() != payload.as_ref() {
            return Err("payload-mismatch");
        }
        total_bytes = total_bytes.saturating_add(received.len());
    }
    Ok(ClientSuccess {
        tcp_connect,
        h2_ready: h2_ready.expect("non-zero request count records H2 readiness"),
        total: started.elapsed(),
        bytes: total_bytes,
    })
}

async fn send_body(mut stream: h2::SendStream<Bytes>, mut body: Bytes) -> Result<(), h2::Error> {
    while body.has_remaining() {
        stream.reserve_capacity(body.remaining());
        let capacity = std::future::poll_fn(|context| stream.poll_capacity(context))
            .await
            .ok_or_else(|| h2::Error::from(Reason::STREAM_CLOSED))??;
        let length = capacity.min(body.remaining());
        let chunk = body.split_to(length);
        stream.send_data(chunk, body.is_empty())?;
    }
    Ok(())
}

async fn await_io<T>(
    future: impl Future<Output = Result<io::Result<T>, tokio::time::error::Elapsed>>,
    timeout_category: &'static str,
    io_category: &'static str,
) -> Result<T, &'static str> {
    match future.await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(io_category),
        Err(_) => Err(timeout_category),
    }
}

fn print_round(phase: &str, round: usize, args: Args, result: &RoundResult) -> bool {
    let mut tcp_connect = result
        .successes
        .iter()
        .map(|success| success.tcp_connect.as_micros())
        .collect::<Vec<_>>();
    let mut h2_ready = result
        .successes
        .iter()
        .map(|success| success.h2_ready.as_micros())
        .collect::<Vec<_>>();
    let mut total = result
        .successes
        .iter()
        .map(|success| success.total.as_micros())
        .collect::<Vec<_>>();
    tcp_connect.sort_unstable();
    h2_ready.sort_unstable();
    total.sort_unstable();
    let successful_bytes = result
        .successes
        .iter()
        .map(|success| success.bytes)
        .sum::<usize>();
    let elapsed_micros = result.elapsed.as_micros().max(1);
    let success_count = u128::try_from(result.successes.len()).expect("success count fits u128");
    let successful_requests = success_count.saturating_mul(
        u128::try_from(args.requests_per_connection).expect("request count fits u128"),
    );
    let successful_bytes = u128::try_from(successful_bytes).expect("byte count fits u128");
    let sessions_per_second_milli = success_count.saturating_mul(1_000_000_000) / elapsed_micros;
    let requests_per_second_milli =
        successful_requests.saturating_mul(1_000_000_000) / elapsed_micros;
    let application_mib_per_second_milli =
        successful_bytes.saturating_mul(2_000_000_000) / elapsed_micros / (1024 * 1024);
    let clean = result.successes.len() == args.concurrency
        && result.failures.is_empty()
        && result.server.accepted == args.concurrency
        && result.server.connections == args.concurrency
        && result.server.requests == logical_requests(args)
        && result.server.completed == logical_requests(args)
        && result.server.legacy == logical_requests(args)
        && result.server.graceful <= args.concurrency
        && result.server.connection_errors == 0
        && result.server.cancelled_handshakes == 0
        && result.server.handshake_timeouts == 0
        && result.server.first_settings_timeouts == 0
        && result.server.handshake_errors == 0
        && result.server.established_connection_errors == 0
        && result.server.task_panics == 0
        && result.server.request_failures == 0
        && result.drivers_joined == args.concurrency
        && result.driver_errors == 0
        && result.listener_rebind;
    println!(
        "H2_CONCURRENCY_ROUND|phase={phase}|round={round}|concurrency={}|requests_per_connection={}|logical_requests={}|listener_backlog={LISTENER_BACKLOG}|success={}|failure={}|elapsed_us={}|shutdown_us={}|connections_per_second_milli={sessions_per_second_milli}|requests_per_second_milli={requests_per_second_milli}|application_mib_per_second_milli={application_mib_per_second_milli}|tcp_connect_p50_us={}|tcp_connect_p95_us={}|tcp_connect_p99_us={}|h2_ready_p50_us={}|h2_ready_p95_us={}|h2_ready_p99_us={}|total_p50_us={}|total_p95_us={}|total_p99_us={}|server_accepted={}|server_connections={}|server_requests={}|server_completed={}|server_legacy={}|server_graceful={}|server_connection_errors={}|server_cancelled_handshakes={}|server_handshake_timeouts={}|server_first_settings_timeouts={}|server_handshake_errors={}|server_established_connection_errors={}|server_task_panics={}|server_request_failures={}|drivers_joined={}|driver_errors={}|listener_rebind={}|clean={clean}|failures={}",
        args.concurrency,
        args.requests_per_connection,
        logical_requests(args),
        result.successes.len(),
        args.concurrency.saturating_sub(result.successes.len()),
        result.elapsed.as_micros(),
        result.shutdown.as_micros(),
        percentile(&tcp_connect, 50),
        percentile(&tcp_connect, 95),
        percentile(&tcp_connect, 99),
        percentile(&h2_ready, 50),
        percentile(&h2_ready, 95),
        percentile(&h2_ready, 99),
        percentile(&total, 50),
        percentile(&total, 95),
        percentile(&total, 99),
        result.server.accepted,
        result.server.connections,
        result.server.requests,
        result.server.completed,
        result.server.legacy,
        result.server.graceful,
        result.server.connection_errors,
        result.server.cancelled_handshakes,
        result.server.handshake_timeouts,
        result.server.first_settings_timeouts,
        result.server.handshake_errors,
        result.server.established_connection_errors,
        result.server.task_panics,
        result.server.request_failures,
        result.drivers_joined,
        result.driver_errors,
        result.listener_rebind,
        format_failures(&result.failures),
    );
    clean
}

fn logical_requests(args: Args) -> usize {
    args.concurrency
        .saturating_mul(args.requests_per_connection)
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
