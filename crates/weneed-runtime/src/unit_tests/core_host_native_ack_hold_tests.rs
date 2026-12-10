// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of the recovery root (sibling of `core_socks`), so the existing
//! four-POST-recovery filter keeps its identity. Apply the small test-fixture
//! seam patch first. One ignored test x3: original seq=1/4096, real exact ACK
//! held, independently released target echo/natural EOF, 25ms no-EOF hold.
//! Fixture 8s, Packet ACK 15s and Core H4/A8/3s/20s are unchanged.

#[path = "core_host_sync_packet_eof_ack_tests.rs"]
mod sync_packet_eof;
#[path = "core_host_sync_packet_eof_branch_tests.rs"]
mod sync_packet_eof_branches;

use super::super::core_host_native as core_helpers;
use super::*;
use crate::{
    AsyncSocksSessionTermination, CoreControl, CoreSocksExecutionMode, SocksRelayDirection,
};
use std::io::{Read as _, Write as _};

const ACK_HOLD_READY: &[u8] = b"core-recovery-ready";
const HOLD: Duration = Duration::from_millis(25);

#[derive(Debug)]
struct EchoOutcome {
    bytes: usize,
    received_at: Instant,
    echo_done: Instant,
    eof_invoked: Instant,
}

async fn echo_target(
    listener: tokio::net::TcpListener,
    payload: Vec<u8>,
    echo: oneshot::Receiver<()>,
) -> io::Result<EchoOutcome> {
    let (mut socket, _) = listener.accept().await?;
    socket.write_all(ACK_HOLD_READY).await?;
    socket.flush().await?;
    let mut received = vec![0; payload.len()];
    socket.read_exact(&mut received).await?;
    require(
        received == payload,
        "ACK hold target received another payload",
    )?;
    let received_at = Instant::now();
    // This independent fixture control establishes held_at <= natural EOF;
    // target scheduling or sleeps are not used to guess ACK arrival.
    echo.await.map_err(failure)?;
    socket.write_all(&received).await?;
    socket.flush().await?;
    let echo_done = Instant::now();
    let eof_invoked = Instant::now();
    socket.shutdown().await?;
    Ok(EchoOutcome {
        bytes: received.len(),
        received_at,
        echo_done,
        eof_invoked,
    })
}

struct AckHarness {
    runtime: tokio::runtime::Runtime,
    proxy: Option<FaultProxy>,
    target: Option<tokio::task::JoinHandle<io::Result<EchoOutcome>>>,
    ready: Option<oneshot::Receiver<()>>,
    ack: Option<oneshot::Sender<()>>,
    echo: Option<oneshot::Sender<()>>,
    held_at: Arc<std::sync::OnceLock<Instant>>,
    close_requests: Arc<AtomicUsize>,
}

impl AckHarness {
    fn new(
        target: TcpListener,
        proxy: TcpListener,
        server: SocketAddr,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (echo, echo_rx) = oneshot::channel();
        let (proxy, fault, target) = runtime.block_on(async {
            let target = tokio::net::TcpListener::from_std(target)?;
            let proxy = tokio::net::TcpListener::from_std(proxy)?;
            let (proxy, fault) = FaultProxy::start(proxy, server, FaultCase::HoldResponse);
            let target = tokio::spawn(async move {
                tokio::time::timeout_at(deadline.into(), echo_target(target, payload, echo_rx))
                    .await
                    .map_err(failure)
                    .and_then(std::convert::identity)
            });
            Ok::<_, io::Error>((proxy, fault, target))
        })?;
        Ok(Self {
            runtime,
            proxy: Some(proxy),
            target: Some(target),
            ready: Some(fault.ready),
            ack: Some(fault.release),
            echo: Some(echo),
            held_at: fault.held_at,
            close_requests: fault.close_requests,
        })
    }

    fn await_held(&mut self, deadline: Instant) -> io::Result<Instant> {
        let ready = self
            .ready
            .take()
            .ok_or_else(|| failure("ACK held gate already consumed"))?;
        self.runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), ready)
                .await
                .map_err(failure)?
                .map_err(failure)
        })?;
        self.held_at
            .get()
            .copied()
            .ok_or_else(|| failure("actual ACK held timestamp missing"))
    }

    fn release_echo(&mut self) -> io::Result<()> {
        self.echo
            .take()
            .ok_or_else(|| failure("echo gate already consumed"))?
            .send(())
            .map_err(|()| failure("target echo gate disappeared"))
    }

    fn release_ack(&mut self) -> io::Result<()> {
        self.ack
            .take()
            .ok_or_else(|| failure("ACK release already consumed"))?
            .send(())
            .map_err(|()| failure("held exact ACK disappeared"))
    }

    fn finish(mut self) -> (io::Result<EchoOutcome>, io::Result<ProxyReport>) {
        if let Some(echo) = self.echo.take() {
            let _ = echo.send(());
        }
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(());
        }
        let target = self.target.take();
        let proxy = self.proxy.take();
        self.runtime.block_on(async {
            let target = match target {
                Some(target) => target
                    .await
                    .map_err(failure)
                    .and_then(std::convert::identity),
                None => Err(failure("target already joined")),
            };
            let proxy = match proxy {
                Some(proxy) => proxy.finish().await,
                None => Err(failure("proxy already joined")),
            };
            (target, proxy)
        })
    }
}

impl Drop for AckHarness {
    fn drop(&mut self) {
        if let Some(echo) = self.echo.take() {
            let _ = echo.send(());
        }
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(());
        }
        let target = self.target.take();
        let proxy = self.proxy.take();
        self.runtime.block_on(async {
            if let Some(target) = target {
                target.abort();
                let _joined = target.await;
            }
            if let Some(proxy) = proxy {
                let _joined = proxy.finish().await;
            }
        });
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| failure("ACK hold fixture's original 8s expired"))
}

fn send(socket: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_write_timeout(Some(time_left(deadline)?))?;
        let count = socket.write(bytes)?;
        require(count != 0, "ACK hold socket write made zero progress")?;
        bytes = &bytes[count..];
    }
    Ok(())
}

fn exact(socket: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_read_timeout(Some(time_left(deadline)?))?;
        let count = socket.read(bytes)?;
        require(
            count != 0,
            "ACK hold socket ended before its expected application prefix",
        )?;
        bytes = &mut bytes[count..];
    }
    Ok(())
}

#[derive(Debug)]
struct GateOutcome {
    peer: SocketAddr,
    held: Instant,
    echo_released: Instant,
    eof_observed: Instant,
    hold_begin: Instant,
    hold_end: Instant,
    ack_released: Instant,
    client_eof: Instant,
    blocked_kind: io::ErrorKind,
    closes_before_release: usize,
}

fn gate_exchange(
    listener: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
    control: &CoreControl,
    harness: &mut AckHarness,
    deadline: Instant,
) -> io::Result<GateOutcome> {
    let mut socket = TcpStream::connect_timeout(&listener, time_left(deadline)?.min(START_BUDGET))?;
    socket.set_nodelay(true)?;
    let peer = socket.local_addr()?;
    send(&mut socket, &[5, 1, 0], deadline)?;
    let mut method = [0; 2];
    exact(&mut socket, &mut method, deadline)?;
    require(method == [5, 0], "ACK hold SOCKS method changed")?;
    send(
        &mut socket,
        &core_helpers::connect_request(target),
        deadline,
    )?;
    let mut success = [0; 10];
    exact(&mut socket, &mut success, deadline)?;
    require(success[..4] == [5, 0, 0, 1], "ACK hold CONNECT failed")?;
    let mut ready = vec![0; ACK_HOLD_READY.len()];
    exact(&mut socket, &mut ready, deadline)?;
    require(
        ready == ACK_HOLD_READY,
        "ACK hold VLESS response/readiness prefix changed",
    )?;
    send(&mut socket, payload, deadline)?;
    let held = harness.await_held(deadline)?;
    let echo_released = Instant::now();
    harness.release_echo()?;
    let mut received = vec![0; payload.len()];
    exact(&mut socket, &mut received, deadline)?;
    require(received == payload, "ACK hold echo changed")?;
    loop {
        time_left(deadline)?;
        let state = control
            .native_socks_snapshot()
            .ok_or_else(|| failure("ACK hold native observer missing"))?;
        if state.downlink_eofs == 1 {
            require(
                state.active == 1 && state.reports_completed == 0,
                "natural EOF retired the session while its original ACK remained held",
            )?;
            break;
        }
        require(
            state.downlink_eofs == 0 && state.owner_alive,
            "ACK hold observed an unexpected EOF/owner terminal",
        )?;
        thread::sleep(Duration::from_millis(1));
    }
    let eof_observed = Instant::now();
    require(
        harness.close_requests.load(Ordering::SeqCst) == 0,
        "Close HTTP started before the in-flight Packet ACK completed",
    )?;
    require(
        time_left(deadline)? > HOLD,
        "original fixture window cannot contain the registered hold",
    )?;
    socket.set_read_timeout(Some(HOLD))?;
    let hold_begin = Instant::now();
    let blocked = socket.read(&mut [0; 1]).map_err(|error| error.kind());
    let hold_end = Instant::now();
    let blocked_kind = match blocked {
        Err(kind @ (io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)) => kind,
        result => {
            return Err(failure(format!(
                "SOCKS EOF/data escaped before exact ACK release: {result:?}"
            )));
        }
    };
    let state = control
        .native_socks_snapshot()
        .ok_or_else(|| failure("ACK hold final live observer missing"))?;
    let closes_before_release = harness.close_requests.load(Ordering::SeqCst);
    require(
        state.downlink_eofs == 1
            && state.active == 1
            && state.reports_completed == 0
            && closes_before_release == 0,
        "the original upload was abandoned or Close began inside the real ACK hold",
    )?;
    let ack_released = Instant::now();
    harness.release_ack()?;
    socket.set_read_timeout(Some(time_left(deadline)?))?;
    require(
        socket.read(&mut [0; 1])? == 0,
        "ACK release produced a second reply or unexpected application suffix",
    )?;
    let client_eof = Instant::now();
    Ok(GateOutcome {
        peer,
        held,
        echo_released,
        eof_observed,
        hold_begin,
        hold_end,
        ack_released,
        client_eof,
        blocked_kind,
        closes_before_release,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep all actual ACK/EOF gate evidence until every fixture and Core owner is joined"
)]
fn run_gate(repeat: usize) -> io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let target = TcpListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let target_addr = target.local_addr()?;
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    let proxy_addr = proxy.local_addr()?;
    let server = DefaultServer::new(target_addr)?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let payload = payload(4096, 11 + repeat);
    let mut harness = AckHarness::new(target, proxy, server_addr, payload.clone(), deadline)?;
    let closes = Arc::clone(&harness.close_requests);
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = core_helpers::prepare(
        &core_helpers::config_json(
            listener,
            proxy_addr,
            core_helpers::Authentication::NoAuth,
            false,
        ),
        Some(CoreSocksExecutionMode::NativeH1Experimental),
        false,
        core_helpers::platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let gate = gate_exchange(
        listener,
        target_addr,
        &payload,
        &control,
        &mut harness,
        deadline,
    );
    let core_stop_begin = Instant::now();
    let report = core.shutdown().map_err(failure);
    let core_stop_end = Instant::now();
    let records = control.drain_native_socks_sessions();
    let (target, proxy) = harness.finish();
    let server = server.finish();
    let proxy_summary = proxy.as_ref().map(|proxy| {
        (
            proxy.accepted,
            proxy.completed,
            proxy.faults,
            proxy.late_ack_releases,
            &proxy.errors,
            proxy
                .posts
                .iter()
                .map(|post| {
                    (
                        post.sequence,
                        &post.session,
                        post.upstream_status,
                        &post.upstream_acks,
                        observation(&post.payload),
                    )
                })
                .collect::<Vec<_>>(),
        )
    });
    eprintln!(
        "CORE_SOCKS_DOWNLINK_EOF_ACK_HOLD repeat={repeat} gate={gate:?} target={target:?} proxy={proxy_summary:?} core={report:?} records={records:?} server={server:?} close_requests={} core_stop_begin={core_stop_begin:?} core_stop_end={core_stop_end:?}",
        closes.load(Ordering::SeqCst)
    );
    let gate = gate?;
    let target = target?;
    let proxy = proxy?;
    let report = report?;
    let server = server?;
    core_helpers::assert_native_cleanup(&report)?;
    require(
        report.is_clean(),
        "ACK hold recovery did not leave a clean Core",
    )?;
    let [record] = records.as_slice() else {
        return Err(failure("ACK hold exact session record missing"));
    };
    require(
        record.peer_addr == gate.peer
            && matches!(
                record.report.result,
                Ok(AsyncSocksSessionTermination::PacketClosed {
                    direction: SocksRelayDirection::Downlink
                })
            ),
        "ACK hold did not preserve the actual natural downlink EOF cause",
    )?;
    let progress = record
        .report
        .payload_progress
        .ok_or_else(|| failure("ACK hold actual progress missing"))?;
    let packet = record
        .report
        .packet
        .ok_or_else(|| failure("ACK hold actual packet result missing"))?;
    require(
        progress.submitted() == 4096
            && progress.acknowledged() == 4096
            && progress.uncertain() == 0
            && packet.attempts == 2
            && packet.exact_acked == 2
            && packet.retries == 0
            && packet.failed_operations == 0
            && packet.active_operations == 0,
        "natural EOF damaged the original exact-ACK write or created a retry/uncertain delivery",
    )?;
    require(
        record.report.counters.uplink.committed_bytes == 4096
            && record.report.counters.downlink.committed_bytes
                == (ACK_HOLD_READY.len() + 4096) as u64
            && record.report.close_error.is_none()
            && record.report.timings.cancellation_observed.is_none(),
        "ACK hold lost committed bytes or was relabelled as caller cancellation",
    )?;
    let at = |duration: Option<Duration>| -> io::Result<Instant> {
        record
            .admitted_at
            .checked_add(duration.ok_or_else(|| failure("ACK hold timing phase missing"))?)
            .ok_or_else(|| failure("ACK hold timestamp overflow"))
    };
    let eof = at(record.report.timings.downlink_eof)?;
    let ack = at(record.report.timings.first_upload_exact_acked)?;
    let close_finished_at = at(record.report.timings.close_finished)?;
    require(
        gate.held <= gate.echo_released
            && gate.echo_released <= target.echo_done
            && target.eof_invoked <= eof
            && gate.held <= eof
            && eof <= gate.eof_observed
            && gate.eof_observed <= gate.hold_begin
            && gate.hold_begin <= gate.hold_end
            && gate.hold_end <= gate.ack_released
            && gate.ack_released <= ack
            && ack <= close_finished_at
            && close_finished_at <= gate.client_eof
            && gate.client_eof <= core_stop_begin
            && core_stop_begin <= core_stop_end,
        "actual held/echo/EOF/release/exact-ACK/Close milestones changed order",
    )?;
    require(
        matches!(
            gate.blocked_kind,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) && gate.closes_before_release == 0,
        "the registered 25ms negative observation was absent",
    )?;
    require(
        target.bytes == 4096
            && target.received_at <= target.echo_done
            && proxy.faults == 1
            && proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.posts.len() == 2
            && proxy.posts[0].sequence == 0
            && proxy.posts[1].sequence == 1
            && proxy.posts[1].payload == payload,
        "ACK hold did not use the original single 4096-byte Packet operation",
    )?;
    require(
        closes.load(Ordering::SeqCst) <= 1
            && dials.load(Ordering::SeqCst) == 1
            && calls.load(Ordering::SeqCst) == 0,
        "ACK hold duplicated Close/target ownership or entered DNS",
    )?;
    require(
        server.application.map_err(failure)? == XhttpVlessApplicationTermination::EndOfStream,
        "ACK hold target did not naturally complete",
    )?;
    let shutdown = server.shutdown.map_err(failure)?;
    let state = shutdown.transport().snapshot();
    require(
        shutdown.live_sessions() == 0
            && state.live_connections() == 0
            && state.live_requests() == 0
            && state.live_workers() == 0,
        "ACK hold left default-server owners alive",
    )?;
    drop(TcpListener::bind(listener)?);
    drop(TcpListener::bind(proxy_addr)?);
    drop(TcpListener::bind(server_addr)?);
    drop(TcpListener::bind(target_addr)?);
    Ok(())
}

#[test]
#[ignore = "actual seq1 exact ACK held before independently gated target EOF; 25ms no EOF/Close; three repetitions"]
fn core_socks_downlink_eof_drains_the_original_ack_before_full_close() -> io::Result<()> {
    for repeat in 0..3 {
        run_gate(repeat)?;
    }
    Ok(())
}
