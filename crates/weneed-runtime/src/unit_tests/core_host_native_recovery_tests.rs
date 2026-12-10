// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Standard CoreHost/SOCKS Packet recovery qualifications. This is a child of
//! the existing native recovery fixture module and reuses its unchanged proxy.
//!
//! First run registration: four ignored tests, three repeats each. Original
//! 4096-byte payloads use salts 11+repeat / 89+repeat. Proxy limits remain eight
//! physical connections/eight POST records/131072-byte request bodies. Successful
//! `DropResponse` and `TimeoutResponse` add one application barrier byte *after*
//! the real fault/4096-byte receipt gates; its seq=2 delivery proves that the
//! preceding SOCKS upload completed its Packet ACK/R4 operation. Failed cases
//! send no barrier. This byte belongs to the fixture application, not SOCKS.
//! The timeout case retains the old 25s fixture window and the unchanged 15s
//! Packet response timeout. Other fixture windows remain 8s; Core H4/A8 and
//! establishment3s/shutdown20s come from the shared Core test helper.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::sync::mpsc as sync_mpsc;

use super::super::core_host_native as core_helpers;
use super::*;
use crate::{
    AsyncSocksSessionError, AsyncSocksSessionTermination, CoreControl,
    CoreNativeSocksSessionRecord, CoreRunReport, CoreSocksExecutionMode, VlessPayloadDisposition,
};

const CORE_RECOVERY_READY: &[u8] = b"core-recovery-ready";
const APPLICATION_BARRIER: u8 = 0xa7;

struct FixtureSetup {
    deadline: Instant,
    release_fault: oneshot::Sender<()>,
    finish_target: oneshot::Sender<bool>,
}

#[derive(Debug)]
struct CoreRecoveryTargetOutcome {
    bytes: Vec<u8>,
    barrier: bool,
    close_error: Option<io::ErrorKind>,
    closure_required: bool,
}

struct CoreRecoveryFixtureOutcome {
    target: io::Result<CoreRecoveryTargetOutcome>,
    proxy: io::Result<ProxyReport>,
    fault_ready: io::Result<()>,
    completion_gate: Option<io::Result<()>>,
}

/// The separate fixture thread keeps real proxy/target I/O progressing while
/// the caller invokes the synchronous Core start/shutdown APIs. Its runtime is
/// a test role and never hosts a Core session or substitutes for its driver.
struct CoreRecoveryFixture {
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<CoreRecoveryFixtureOutcome>>>,
    deadline: Instant,
    fault_ready: sync_mpsc::Receiver<io::Result<Instant>>,
    target_received: sync_mpsc::Receiver<Instant>,
    barrier_received: sync_mpsc::Receiver<Instant>,
    application_done: sync_mpsc::Receiver<()>,
    release_fault: Option<oneshot::Sender<()>>,
    finish_target: Option<oneshot::Sender<bool>>,
}

impl CoreRecoveryFixture {
    #[allow(
        clippy::too_many_arguments,
        reason = "One bounded fixture owns the existing proxy and one target"
    )]
    fn start(
        target_listener: TcpListener,
        proxy_listener: TcpListener,
        server: SocketAddr,
        case: FaultCase,
        upload: Vec<u8>,
        download: Vec<u8>,
        budget: Duration,
    ) -> io::Result<Self> {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let (setup, started) = sync_mpsc::sync_channel(1);
        let (fault_ready_tx, fault_ready) = sync_mpsc::sync_channel(1);
        let (target_received_tx, target_received) = sync_mpsc::sync_channel(1);
        let (barrier_received_tx, barrier_received) = sync_mpsc::sync_channel(1);
        let (application_done_tx, application_done) = sync_mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("core-socks-recovery-fixture".to_owned())
            .spawn(move || {
                run_core_fixture(
                    target_listener,
                    proxy_listener,
                    server,
                    case,
                    &upload,
                    &download,
                    budget,
                    &worker_stop,
                    &setup,
                    &fault_ready_tx,
                    target_received_tx,
                    barrier_received_tx,
                    &application_done_tx,
                )
            })?;
        let mut owner = Self {
            stop,
            worker: Some(worker),
            deadline: Instant::now(),
            fault_ready,
            target_received,
            barrier_received,
            application_done,
            release_fault: None,
            finish_target: None,
        };
        let setup = started.recv_timeout(START_BUDGET).map_err(failure)??;
        owner.deadline = setup.deadline;
        owner.release_fault = Some(setup.release_fault);
        owner.finish_target = Some(setup.finish_target);
        Ok(owner)
    }

    fn release(&mut self) -> io::Result<()> {
        self.release_fault
            .take()
            .ok_or_else(|| failure("fault release already consumed"))?
            .send(())
            .map_err(|()| failure("real fault ACK gate disappeared"))
    }

    fn finish_application(&mut self, successful: bool) -> io::Result<()> {
        self.finish_target
            .take()
            .ok_or_else(|| failure("target finish already consumed"))?
            .send(successful)
            .map_err(|_| failure("recovery target finish gate disappeared"))
    }

    fn finish(
        mut self,
        require_application_completion: bool,
    ) -> io::Result<CoreRecoveryFixtureOutcome> {
        // A successful SOCKS EOF does not guarantee that the target's existing
        // 20ms no-redial observation has completed. Join that finite work before
        // stopping the proxy; otherwise cleanup itself would cancel the target.
        let completed =
            require_application_completion.then(|| match self.application_done.try_recv() {
                Ok(()) => Ok(()),
                Err(sync_mpsc::TryRecvError::Disconnected) => {
                    Err(failure("target completion observer disappeared"))
                }
                Err(sync_mpsc::TryRecvError::Empty) => {
                    recv_gate(&self.application_done, self.deadline)
                }
            });
        self.stop.cancel();
        let mut outcome = self
            .worker
            .take()
            .ok_or_else(|| failure("recovery fixture already joined"))?
            .join()
            .map_err(|_| failure("recovery fixture panicked"))??;
        outcome.completion_gate = completed;
        Ok(outcome)
    }
}

impl Drop for CoreRecoveryFixture {
    fn drop(&mut self) {
        // Release every finite gate before stopping, even after an assertion or
        // setup failure. The thread drains the proxy before dropping its runtime.
        if let Some(release) = self.release_fault.take() {
            let _ = release.send(());
        }
        if let Some(finish) = self.finish_target.take() {
            let _ = finish.send(false);
        }
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _joined = worker.join();
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Explicit transfer of all fixture gate and I/O owners"
)]
fn run_core_fixture(
    target_listener: TcpListener,
    proxy_listener: TcpListener,
    server: SocketAddr,
    case: FaultCase,
    upload: &[u8],
    download: &[u8],
    budget: Duration,
    stop: &CancellationToken,
    setup: &sync_mpsc::SyncSender<io::Result<FixtureSetup>>,
    fault_ready: &sync_mpsc::SyncSender<io::Result<Instant>>,
    target_received: sync_mpsc::SyncSender<Instant>,
    barrier_received: sync_mpsc::SyncSender<Instant>,
    application_done: &sync_mpsc::SyncSender<()>,
) -> io::Result<CoreRecoveryFixtureOutcome> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let deadline = Instant::now() + budget;
        let (proxy, fault) = FaultProxy::start(proxy_listener, server, case);
        let (finish_target, target_finishing) = oneshot::channel();
        if setup.send(Ok(FixtureSetup { deadline, release_fault: fault.release, finish_target })).is_err() {
            let _proxy = proxy.finish().await;
            return Err(failure("Core recovery caller disappeared before setup"));
        }
        let target = async {
            tokio::select! {
                biased;
                () = stop.cancelled() => Err(failure("target fixture stopped")),
                result = tokio::time::timeout_at(deadline.into(), core_recovery_target(
                    target_listener, upload, download, case, target_received,
                    barrier_received, target_finishing,
                )) => result.map_err(failure).and_then(std::convert::identity),
            }
        };
        let ready = async {
            let result = tokio::select! {
                biased;
                () = stop.cancelled() => Err(failure("fault observation stopped")),
                result = tokio::time::timeout_at(deadline.into(), fault.ready) => {
                    result.map_err(failure).and_then(|ready| ready.map_err(failure)).map(|()| Instant::now())
                }
            };
            let ok = result.is_ok();
            fault_ready.send(result).map_err(failure)?;
            require(ok, "real seq=1 fault gate did not complete")
        };
        let (target, fault_ready) = tokio::join!(target, ready);
        let _caller_gone = application_done.send(());
        // Keep the existing proxy alive through Core's protocol-owner drain.
        stop.cancelled().await;
        let proxy = proxy.finish().await;
        Ok(CoreRecoveryFixtureOutcome { target, proxy, fault_ready, completion_gate: None })
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "One target owns finite application and fault barriers"
)]
async fn core_recovery_target(
    listener: tokio::net::TcpListener,
    upload: &[u8],
    download: &[u8],
    case: FaultCase,
    received: sync_mpsc::SyncSender<Instant>,
    barrier_received: sync_mpsc::SyncSender<Instant>,
    finish: oneshot::Receiver<bool>,
) -> io::Result<CoreRecoveryTargetOutcome> {
    let (mut socket, _) = listener.accept().await?;
    // Consuming this banner through SOCKS proves that the VLESS response
    // validator has finished before the 15s Packet timeout fault is armed.
    socket.write_all(CORE_RECOVERY_READY).await?;
    socket.flush().await?;
    let mut bytes = vec![0_u8; upload.len()];
    socket.read_exact(&mut bytes).await?;
    require(
        bytes == upload,
        "Core recovery changed the original target payload",
    )?;
    received.send(Instant::now()).map_err(failure)?;
    let barrier = if case.retries() {
        let mut byte = [0_u8; 1];
        socket.read_exact(&mut byte).await?;
        require(
            byte == [APPLICATION_BARRIER],
            "Core recovery duplicated payload before its application barrier",
        )?;
        barrier_received.send(Instant::now()).map_err(failure)?;
        true
    } else {
        false
    };
    let send_response = finish.await.map_err(failure)?;
    require(
        send_response == case.retries(),
        "target finish gate disagreed with its registered fault",
    )?;
    if send_response {
        socket.write_all(download).await?;
        socket.flush().await?;
    }
    // Caller/Core cancellation withdraws Close authority. Preserve the old
    // CancelWrite fixture boundary: exact receipt, then explicitly retire the
    // target; do not claim a remotely acknowledged Close in that case.
    let closure_required = case != FaultCase::CancelWrite;
    let close_error = if closure_required {
        let mut extra = [0_u8; 1];
        match socket.read(&mut extra).await {
            Ok(0) => None,
            Ok(_) => {
                return Err(failure(
                    "Core recovery replayed or appended unregistered application bytes",
                ));
            }
            Err(error)
                if !case.retries()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) =>
            {
                Some(error.kind())
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    drop(socket);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "Core recovery redialled its target",
    )?;
    Ok(CoreRecoveryTargetOutcome {
        bytes,
        barrier,
        close_error,
        closure_required,
    })
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| failure("Core recovery fixture deadline expired"))
}

fn recv_gate<T>(receiver: &sync_mpsc::Receiver<T>, deadline: Instant) -> io::Result<T> {
    receiver.recv_timeout(remaining(deadline)?).map_err(failure)
}

fn read_exact_before(
    socket: &mut TcpStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        match socket.read(bytes) {
            Ok(0) => return Err(failure("SOCKS ended before the expected recovery bytes")),
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_before(socket: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        match socket.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn socks_ready(
    listener: SocketAddr,
    target: SocketAddr,
    deadline: Instant,
) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect_timeout(&listener, remaining(deadline)?.min(START_BUDGET))?;
    socket.set_nodelay(true)?;
    write_all_before(&mut socket, &[5, 1, 0], deadline)?;
    let mut method = [0_u8; 2];
    read_exact_before(&mut socket, &mut method, deadline)?;
    require(method == [5, 0], "recovery SOCKS selected another method")?;
    write_all_before(
        &mut socket,
        &core_helpers::connect_request(target),
        deadline,
    )?;
    let mut success = [0_u8; 10];
    read_exact_before(&mut socket, &mut success, deadline)?;
    require(
        success[..4] == [5, 0, 0, 1],
        "recovery SOCKS did not establish successfully",
    )?;
    let mut ready = vec![0_u8; CORE_RECOVERY_READY.len()];
    read_exact_before(&mut socket, &mut ready, deadline)?;
    require(
        ready == CORE_RECOVERY_READY,
        "recovery request began before real VLESS response validation",
    )?;
    Ok(socket)
}

#[derive(Debug)]
struct CoreRecoveryClientOutcome {
    peer: SocketAddr,
    fault_ready: Instant,
    target_received: Instant,
    barrier_received: Option<Instant>,
    cancellation_invoked: Option<Instant>,
    cancellation_completed: Option<Instant>,
    socket_ended: Instant,
    socket_error: Option<io::ErrorKind>,
    download: Vec<u8>,
}

fn core_recovery_client(
    listener: SocketAddr,
    target: SocketAddr,
    upload: &[u8],
    download: &[u8],
    case: FaultCase,
    control: &CoreControl,
    fixture: &mut CoreRecoveryFixture,
) -> io::Result<CoreRecoveryClientOutcome> {
    let deadline = fixture.deadline;
    let mut socket = socks_ready(listener, target, deadline)?;
    let peer = socket.local_addr()?;
    write_all_before(&mut socket, upload, deadline)?;
    let fault_ready = recv_gate(&fixture.fault_ready, deadline)??;
    let target_received = recv_gate(&fixture.target_received, deadline)?;
    let mut barrier_received = None;
    let mut cancellation_invoked = None;
    let mut cancellation_completed = None;
    if case.retries() {
        if case == FaultCase::DropResponse {
            fixture.release()?;
        }
        // This byte is offered only after the first packet's actual upstream
        // ACK and original target receipt, preventing coalescing into seq=1.
        write_all_before(&mut socket, &[APPLICATION_BARRIER], deadline)?;
        barrier_received = Some(recv_gate(&fixture.barrier_received, deadline)?);
        if case == FaultCase::TimeoutResponse {
            fixture.release()?;
        }
        fixture.finish_application(true)?;
    } else if case == FaultCase::CancelWrite {
        cancellation_invoked = Some(Instant::now());
        control.request_shutdown();
        // The original ACK remains withheld until Core's actual protocol and
        // frontend owners have retired. Releasing immediately after cancel()
        // would race a legal ACK completion against cancellation observation.
        control.wait().map_err(failure)?;
        cancellation_completed = Some(Instant::now());
        fixture.release()?;
        fixture.finish_application(false)?;
    } else {
        require(
            case == FaultCase::WrongAck,
            "unregistered Core fault variant",
        )?;
        fixture.release()?;
        fixture.finish_application(false)?;
    }
    let mut received = Vec::new();
    if case.retries() {
        received.resize(download.len(), 0);
        read_exact_before(&mut socket, &mut received, deadline)?;
        require(
            received == download,
            "Core recovery downlink changed or replayed",
        )?;
        socket.shutdown(Shutdown::Write)?;
    }
    socket.set_read_timeout(Some(remaining(deadline)?))?;
    let end = socket.read(&mut [0_u8; 1]);
    let socket_ended = Instant::now();
    let socket_error = match end {
        Ok(0) => None,
        Ok(_) => {
            return Err(failure(
                "post-success packet failure injected a second SOCKS reply or payload",
            ));
        }
        Err(error)
            if !case.retries()
                && matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
        {
            Some(error.kind())
        }
        Err(error) => return Err(error),
    };
    Ok(CoreRecoveryClientOutcome {
        peer,
        fault_ready,
        target_received,
        barrier_received,
        cancellation_invoked,
        cancellation_completed,
        socket_ended,
        socket_error,
        download: received,
    })
}

fn check_recovery_wire(proxy: &ProxyReport, upload: &[u8], case: FaultCase) -> io::Result<()> {
    require(
        proxy.errors.is_empty() && proxy.accepted == proxy.completed && proxy.faults == 1,
        "Core recovery proxy failed or did not join its exact one-fault workload",
    )?;
    let initial = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 0)
        .collect::<Vec<_>>();
    let business = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 1)
        .collect::<Vec<_>>();
    let barrier = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 2)
        .collect::<Vec<_>>();
    require(
        initial.len() == 1,
        "Core recovery repeated its VLESS header",
    )?;
    require(
        business.len() == if case.retries() { 2 } else { 1 },
        "Core recovery changed the registered business attempt count",
    )?;
    require(
        business
            .iter()
            .all(|post| post.session == initial[0].session && post.payload == upload),
        "Core packet segmentation or recovery did not cover the registered exact 4096-byte operation",
    )?;
    if case.retries() {
        require(
            business[0].head == business[1].head
                && business[0].connection != business[1].connection,
            "Core R4 changed immutable request bytes or reused the failed parent",
        )?;
        require(
            barrier.len() == 1
                && barrier[0].session == initial[0].session
                && barrier[0].payload == [APPLICATION_BARRIER]
                && proxy.posts.len() == 4,
            "Core successful recovery lost its separate seq=2 barrier or added a replay",
        )?;
    } else {
        require(
            barrier.is_empty() && proxy.posts.len() == 2,
            "failed Core session accepted a new packet or replayed the submitted operation",
        )?;
    }
    require(
        proxy.late_ack_releases
            == usize::from(case == FaultCase::TimeoutResponse || case == FaultCase::CancelWrite),
        "Core recovery late ACK gate count changed",
    )
}

fn check_recovery_record(record: &CoreNativeSocksSessionRecord, case: FaultCase) -> io::Result<()> {
    let report = &record.report;
    let packet = report
        .packet
        .ok_or_else(|| failure("Core recovery packet owner report missing"))?;
    let progress = report
        .payload_progress
        .ok_or_else(|| failure("Core recovery exact payload progress missing"))?;
    require(
        packet.active_operations == 0 && packet.unconfirmed_deliveries == 0,
        "Core recovery retained a live packet or fabricated legacy delivery",
    )?;
    if case.retries() {
        require(
            matches!(
                report.result,
                Ok(AsyncSocksSessionTermination::PacketClosed { .. })
            ) && report.close_error.is_none(),
            "successful Core recovery did not close its packet session normally",
        )?;
        require(
            packet.attempts == 4
                && packet.retries == 1
                && packet.exact_acked == 3
                && packet.failed_operations == 0,
            "Core retry counters did not match seq=0/1/1/2 wire attempts",
        )?;
        require(
            progress.submitted() == RECOVERY_PAYLOAD_BYTES + 1
                && progress.acknowledged() == RECOVERY_PAYLOAD_BYTES + 1
                && progress.uncertain() == 0,
            "Core recovery did not confirm the original application plus separate barrier",
        )?;
    } else {
        require(
            packet.attempts == 2
                && packet.retries == 0
                && packet.exact_acked == 1
                && packet.failed_operations == 1,
            "terminal Core packet fault changed initial ACK or performed an outer retry",
        )?;
        require(
            progress.submitted() == 0
                && progress.acknowledged() == 0
                && progress.uncertain() == RECOVERY_PAYLOAD_BYTES,
            "terminal Core fault lost its actual 4096-byte Uncertain range",
        )?;
        if case == FaultCase::WrongAck {
            require(
                matches!(report.result, Err(AsyncSocksSessionError::Session(_))),
                "wrong exact ACK did not produce a typed frontend session error",
            )?;
            let failure = report
                .counters
                .uplink
                .first_write_failure
                .ok_or_else(|| failure("wrong-ACK typed payload failure missing"))?;
            require(
                failure.disposition() == VlessPayloadDisposition::Uncertain,
                "wrong-ACK source error lost its Uncertain disposition",
            )?;
        } else {
            require(
                report.timings.cancellation_observed.is_some(),
                "Core cancellation phase was not observed",
            )?;
            // The outer cancellation select can drop the write before it
            // returns an io::Error. Do not manufacture a typed source then.
            if let Some(failure) = report.counters.uplink.first_write_failure {
                require(
                    failure.disposition() == VlessPayloadDisposition::Uncertain,
                    "returned cancellation write error was misclassified",
                )?;
            }
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Retire Core, proxy, target and server before checking retained fault evidence"
)]
fn run_core_fault(case: FaultCase, repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_addr = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_addr = proxy_listener.local_addr()?;
    let budget = if case == FaultCase::TimeoutResponse {
        Duration::from_secs(25)
    } else {
        BUDGET
    };
    let server = DefaultServer::with_budget(target_addr, budget)?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let upload = payload(RECOVERY_PAYLOAD_BYTES, 11 + repeat);
    let download = payload(RECOVERY_PAYLOAD_BYTES, 89 + repeat);
    let mut fixture = CoreRecoveryFixture::start(
        target_listener,
        proxy_listener,
        server_addr,
        case,
        upload.clone(),
        download.clone(),
        budget,
    )?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let socks_addr = reservation.local_addr()?;
    let json = core_helpers::config_json(
        socks_addr,
        proxy_addr,
        core_helpers::Authentication::NoAuth,
        false,
    );
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let prepared = core_helpers::prepare(
        &json,
        Some(CoreSocksExecutionMode::NativeH1Experimental),
        false,
        core_helpers::platform(),
        &resolver_calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let client = core_recovery_client(
        socks_addr,
        target_addr,
        &upload,
        &download,
        case,
        &control,
        &mut fixture,
    );
    let core_report = core.shutdown().map_err(failure);
    let records = control.drain_native_socks_sessions();
    let fixture_report = fixture.finish(client.is_ok());
    let server_report = server.finish();
    let proxy_summary = fixture_report
        .as_ref()
        .ok()
        .and_then(|fixture| fixture.proxy.as_ref().ok())
        .map(|proxy| {
            (
                proxy.accepted,
                proxy.completed,
                proxy.faults,
                proxy.late_ack_releases,
                &proxy.expected_disconnects,
                &proxy.errors,
                proxy
                    .posts
                    .iter()
                    .map(|post| {
                        (
                            post.connection,
                            &post.session,
                            post.sequence,
                            observation(&post.payload),
                            post.head.len(),
                            post.upstream_status,
                            &post.upstream_acks,
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        });
    let target_summary = fixture_report.as_ref().ok().map(|fixture| {
        fixture.target.as_ref().map(|target| {
            (
                observation(&target.bytes),
                target.barrier,
                target.close_error,
                target.closure_required,
            )
        })
    });
    let fixture_error = fixture_report.as_ref().err().map(ToString::to_string);
    let completion_gate = fixture_report
        .as_ref()
        .ok()
        .map(|fixture| &fixture.completion_gate);
    eprintln!(
        "CORE_SOCKS_PACKET_FAULT case={case:?} repeat={repeat} budget={budget:?} client={client:?} target={target_summary:?} proxy={proxy_summary:?} fixture_error={fixture_error:?} completion_gate={completion_gate:?} core={core_report:?} records={records:?} server={server_report:?} dials={} resolver_calls={}",
        dials.load(Ordering::SeqCst),
        resolver_calls.load(Ordering::SeqCst)
    );
    let client = client?;
    let report: Arc<CoreRunReport> = core_report?;
    let fixture = fixture_report?;
    let server = server_report?;
    fixture
        .completion_gate
        .ok_or_else(|| failure("successful Core fixture completion observation missing"))??;
    fixture.fault_ready?;
    let target = fixture.target?;
    let proxy = fixture.proxy?;
    core_helpers::assert_native_cleanup(&report)?;
    require(
        report.start_failure().is_none() && report.runtime_failure().is_none(),
        "isolated Packet fault became an unrelated Core startup/runtime failure",
    )?;
    require(
        records.len() == 1 && records[0].peer_addr == client.peer,
        "Core recovery record did not identify its real SOCKS peer",
    )?;
    check_recovery_wire(&proxy, &upload, case)?;
    check_recovery_record(&records[0], case)?;
    require(
        target.bytes == upload && target.barrier == case.retries(),
        "Core recovery target bytes or barrier changed",
    )?;
    require(
        client.download == if case.retries() { download } else { Vec::new() },
        "Core fault delivered unexpected application data",
    )?;
    require(
        client.barrier_received.is_some() == case.retries(),
        "Core ACK-completion application barrier missing",
    )?;
    require(
        client.socket_ended >= client.fault_ready && client.socket_ended >= client.target_received,
        "Core fault gates did not precede connection completion",
    )?;
    if let Some(cancelled) = client.cancellation_invoked {
        let completed = client
            .cancellation_completed
            .ok_or_else(|| failure("Core cancellation completion gate missing"))?;
        require(
            cancelled >= client.fault_ready
                && cancelled >= client.target_received
                && completed >= cancelled
                && client.socket_ended >= completed,
            "Core cancellation was not injected after actual packet submission/target receipt",
        )?;
    }
    eprintln!(
        "CORE_SOCKS_FAULT_END case={case:?} socket_error={:?} target_close_error={:?} target_closure_required={}",
        client.socket_error, target.close_error, target.closure_required
    );
    require(
        dials.load(Ordering::SeqCst) == 1 && resolver_calls.load(Ordering::SeqCst) == 0,
        "Core fault redialled its target or entered DNS",
    )?;
    let application = server.application.map_err(failure)?;
    require(
        application == XhttpVlessApplicationTermination::EndOfStream
            || (!case.retries() && application == XhttpVlessApplicationTermination::Cancelled),
        "Core fault left an unexpected default application termination",
    )?;
    let shutdown = server.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let snapshot = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "Core fault left live default-server owners",
    )?;
    drop(TcpListener::bind(socks_addr)?);
    drop(TcpListener::bind(proxy_addr)?);
    drop(TcpListener::bind(server_addr)?);
    drop(TcpListener::bind(target_addr)?);
    Ok(())
}

#[test]
#[ignore = "bounded real CoreHost/SOCKS response-loss recovery; explicit local TCP qualification"]
fn core_socks_recovery_dropped_response_retries_original_packet_without_replay() -> io::Result<()> {
    for repeat in 0..REPEATS {
        run_core_fault(FaultCase::DropResponse, repeat)?;
    }
    Ok(())
}

#[test]
#[ignore = "unchanged 15s Packet ACK timeout and old 25s fixture; explicit local TCP qualification"]
fn core_socks_recovery_response_timeout_retries_original_packet_without_replay() -> io::Result<()> {
    for repeat in 0..REPEATS {
        run_core_fault(FaultCase::TimeoutResponse, repeat)?;
    }
    Ok(())
}

#[test]
#[ignore = "bounded real CoreHost/SOCKS wrong exact ACK; explicit local TCP qualification"]
fn core_socks_recovery_wrong_ack_preserves_uncertain_and_sends_no_second_reply() -> io::Result<()> {
    for repeat in 0..REPEATS {
        run_core_fault(FaultCase::WrongAck, repeat)?;
    }
    Ok(())
}

#[test]
#[ignore = "bounded real CoreHost cancellation after submitted packet; explicit local TCP qualification"]
fn core_socks_recovery_core_cancel_after_submission_preserves_uncertain() -> io::Result<()> {
    for repeat in 0..REPEATS {
        run_core_fault(FaultCase::CancelWrite, repeat)?;
    }
    Ok(())
}
