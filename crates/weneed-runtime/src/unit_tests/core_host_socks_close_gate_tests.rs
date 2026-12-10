// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A real Close HTTP response gate observes the actual transport owner, not
//! merely the frontend's `close_write` return. All fixture workers are joined.

#[path = "core_host_sync_packet_eof_cap_tests.rs"]
mod natural_eof_cap;

use super::super::core_host_native as core_fixture;
use super::*;
use crate::{CoreInstanceBuilder, CoreSocksExecutionMode, H1AckQualification};
use weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME;

#[derive(Clone, Debug, Default)]
struct GateReport {
    accepted: usize,
    joined: usize,
    close_requests: usize,
    close_received: Option<Instant>,
    response_ready: Option<Instant>,
    response_write_started: Option<Instant>,
    response_forwarded: Option<Instant>,
    errors: Vec<io::ErrorKind>,
    panics: usize,
}

struct GateState {
    report: Mutex<GateReport>,
    ready: Mutex<Option<mpsc::SyncSender<()>>>,
    release: CancellationToken,
}

struct CloseProxy {
    address: SocketAddr,
    stop: CancellationToken,
    shared: Arc<GateState>,
    ready: mpsc::Receiver<()>,
    worker: Option<JoinHandle<io::Result<GateReport>>>,
}

impl CloseProxy {
    fn start(upstream: SocketAddr, hold: bool) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let (ready_tx, ready) = mpsc::sync_channel(1);
        let release = CancellationToken::new();
        if !hold {
            release.cancel();
        }
        let shared = Arc::new(GateState {
            report: Mutex::new(GateReport::default()),
            ready: Mutex::new(Some(ready_tx)),
            release,
        });
        let owned_shared = Arc::clone(&shared);
        let stop = CancellationToken::new();
        let owned_stop = stop.clone();
        let worker = thread::Builder::new().name("core-socks-close-gate".to_owned()).spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut tasks = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        () = owned_stop.cancelled() => break,
                        Some(result) = tasks.join_next(), if !tasks.is_empty() => gate_joined(&owned_shared, result),
                        accepted = listener.accept() => {
                            let (socket, _) = accepted?;
                            {
                                let mut report = owned_shared.report.lock().unwrap();
                                require(report.accepted < 8 && tasks.len() < 8, "Close gate connection bound exceeded")?;
                                report.accepted += 1;
                            }
                            let shared = Arc::clone(&owned_shared);
                            let stop = owned_stop.clone();
                            tasks.spawn(async move {
                                tokio::select! {
                                    biased;
                                    () = stop.cancelled() => Ok(()),
                                    result = gate_connection(socket, upstream, shared) => result,
                                }
                            });
                        }
                    }
                }
                drop(listener);
                while let Some(result) = tasks.join_next().await { gate_joined(&owned_shared, result); }
                Ok(owned_shared.report.lock().unwrap().clone())
            })
        })?;
        Ok(Self {
            address,
            stop,
            shared,
            ready,
            worker: Some(worker),
        })
    }
    fn release(&self) {
        self.shared.release.cancel();
    }
    fn finish(mut self) -> io::Result<GateReport> {
        self.release();
        self.stop.cancel();
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| failure("Close gate owner panic"))?
    }
}
impl Drop for CloseProxy {
    fn drop(&mut self) {
        self.release();
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn gate_joined(shared: &GateState, result: Result<io::Result<()>, tokio::task::JoinError>) {
    let mut report = shared.report.lock().unwrap();
    report.joined += 1;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => report.errors.push(error.kind()),
        Err(_) => report.panics += 1,
    }
}

async fn gate_connection(
    socket: tokio::net::TcpStream,
    upstream: SocketAddr,
    shared: Arc<GateState>,
) -> io::Result<()> {
    let mut client = BufReader::new(socket);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("Close gate request decode"));
        };
        require(
            consumed == wire.len(),
            "Close gate request framing mismatch",
        )?;
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(n) => n,
            _ => return Err(failure("Close gate request body framing")),
        };
        require(length <= 131_072, "Close gate request cap")?;
        let mut body = vec![0; length];
        client.read_exact(&mut body).await?;
        let close = head.headers().iter().any(|header| {
            header
                .name()
                .eq_ignore_ascii_case(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        });
        if close {
            let mut report = shared.report.lock().unwrap();
            report.close_requests += 1;
            require(report.close_requests == 1, "duplicate Close request")?;
            report.close_received = Some(Instant::now());
        }
        server.get_mut().write_all(&wire).await?;
        server.get_mut().write_all(&body).await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("Close gate upstream response absent"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("Close gate response decode"));
        };
        require(
            consumed == response_wire.len(),
            "Close gate response framing mismatch",
        )?;
        if close {
            require(
                response.status() == 200,
                "real Close was not acknowledged by default server",
            )?;
            shared.report.lock().unwrap().response_ready = Some(Instant::now());
            shared
                .ready
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("duplicate Close readiness"))?
                .try_send(())
                .map_err(failure)?;
            shared.release.cancelled().await;
        }
        if close {
            shared.report.lock().unwrap().response_write_started = Some(Instant::now());
        }
        client.get_mut().write_all(&response_wire).await?;
        let reusable =
            proxy_response_body(&mut server, client.get_mut(), response.framing()).await?;
        if close {
            shared.report.lock().unwrap().response_forwarded = Some(Instant::now());
        }
        if !reusable {
            break;
        }
    }
    Ok(())
}

struct GateTarget {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<()>>>,
}
impl GateTarget {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = CancellationToken::new();
        let owned_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("core-close-gate-target".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + BUDGET;
                let mut socket = loop {
                    if owned_stop.is_cancelled() || Instant::now() >= deadline {
                        return Err(failure("Close gate target admission stopped"));
                    }
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => return Err(e),
                    }
                };
                socket.set_read_timeout(Some(Duration::from_millis(20)))?;
                socket.set_write_timeout(Some(BUDGET))?;
                let mut payload = [0; 512];
                let mut offset = 0;
                while offset < payload.len() {
                    let count =
                        target_read(&mut socket, &mut payload[offset..], &owned_stop, deadline)?;
                    require(count > 0, "Close gate target received early upload EOF")?;
                    offset += count;
                }
                require(payload == [0x5a; 512], "Close gate target payload mismatch")?;
                std::io::Write::write_all(&mut socket, &[0xa5; 512])?;
                require(
                    target_read(&mut socket, &mut [0; 1], &owned_stop, deadline)? == 0,
                    "Close gate target duplicate payload",
                )
            })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }
    fn finish(mut self) -> io::Result<()> {
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| failure("Close gate target panic"))?
    }
}
impl Drop for GateTarget {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn target_read(
    socket: &mut TcpStream,
    bytes: &mut [u8],
    stop: &CancellationToken,
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        if stop.is_cancelled() || Instant::now() >= deadline {
            return Err(failure("Close gate target I/O stopped"));
        }
        match std::io::Read::read(socket, bytes) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            result => return result,
        }
    }
}

#[test]
#[ignore = "actual Close HTTP gate on Sync Core/SOCKS; three control and three 25ms-held responses"]
fn core_socks_sync_eof_waits_for_the_actual_close_http_owner() -> io::Result<()> {
    for repeat in 0..3 {
        for hold in [false, true] {
            run_gate(repeat, hold)?;
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the real HTTP gate and all four owned fixture cleanup/results in one bounded transaction"
)]
fn run_gate(repeat: usize, hold: bool) -> io::Result<()> {
    let target = GateTarget::start()?;
    let server = DefaultServer::new(target.address)?;
    let proxy = CloseProxy::start(server.address, hold)?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let address = reservation.local_addr()?;
    let config = core_fixture::config_json(
        address,
        proxy.address,
        core_fixture::Authentication::NoAuth,
        false,
    );
    let qualification = H1AckQualification::new(1, 150, 128)?;
    let core = CoreInstanceBuilder::new(
        parse_core_config_json(&config).map_err(failure)?,
        LiteralResolver,
        FirstAddress,
        core_fixture::platform(),
        core_fixture::policy(),
    )
    .with_vless_client(
        core_fixture::client_config().with_h1_ack_qualification(qualification.clone()),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
    .prepare()
    .map_err(failure)?;
    drop(reservation);
    let core = core.start().map_err(failure)?;
    let mut client = core_fixture::client_socket(address)?;
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&core_fixture::connect_request(target.address));
    std::io::Write::write_all(&mut client, &request)?;
    core_fixture::read_two(&mut client, [5, 0])?;
    core_fixture::read_connect_reply(&mut client, 0)?;
    std::io::Write::write_all(&mut client, &[0x5a; 512])?;
    let mut download = [0; 512];
    std::io::Read::read_exact(&mut client, &mut download)?;
    require(
        download == [0xa5; 512],
        "Close gate SOCKS downlink mismatch",
    )?;
    client.shutdown(std::net::Shutdown::Write)?;
    proxy
        .ready
        .recv_timeout(Duration::from_secs(2))
        .map_err(failure)?;
    let pending = if hold {
        client.set_read_timeout(Some(Duration::from_millis(25)))?;
        Some(std::io::Read::read(&mut client, &mut [0; 1]).map_err(|e| e.kind()))
    } else {
        None
    };
    let released = Instant::now();
    proxy.release();
    client.set_read_timeout(Some(BUDGET))?;
    let eof = std::io::Read::read(&mut client, &mut [0; 1]);
    let eof_at = Instant::now();
    let report = core.shutdown().map_err(failure)?;
    let target = target.finish();
    let proxy = proxy.finish();
    let server = server.finish();
    eprintln!(
        "CORE_SOCKS_CLOSE_GATE repeat={repeat} hold={hold} pending={pending:?} released={released:?} eof={eof:?} eof_at={eof_at:?} core={report:?} target={target:?} proxy={proxy:?} server={server:?} events={:?}",
        qualification.snapshot()
    );
    if hold {
        require(
            matches!(
                pending,
                Some(Err(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
            ),
            "SOCKS EOF escaped while the actual Close response remained gated",
        )?;
    }
    require(eof? == 0, "Close gate trailing SOCKS data")?;
    target?;
    let proxy = proxy?;
    require(
        proxy.accepted == proxy.joined
            && proxy.panics == 0
            && proxy.close_requests == 1
            && proxy.response_ready.is_some_and(|at| at <= released)
            && proxy
                .response_write_started
                .is_some_and(|at| at <= eof_at && (!hold || released <= at))
            && proxy.response_forwarded.is_some(),
        "Close gate owner accounting/order mismatch",
    )?;
    require(
        proxy.errors.iter().all(|kind| {
            matches!(
                kind,
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            )
        }),
        "Close gate had an unrelated proxy error",
    )?;
    require(
        report.is_clean()
            && report.listeners()[0].report().report().failed() == 0
            && report.listeners()[0].report().report().completed() == 1,
        "Close gate Core business/cleanup failed",
    )?;
    let server = server?;
    require(
        server.application.map_err(failure)? == XhttpVlessApplicationTermination::EndOfStream,
        "Close gate default server application failure",
    )?;
    require(
        server.shutdown.map_err(failure)?.live_sessions() == 0,
        "Close gate default server retained session",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}
