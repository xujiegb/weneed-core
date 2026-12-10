// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow Sync branch qualifications. Run each ignored function externally
//! three times; the stop-buffer function covers prefix and socket-buffer cases.
//! Existing ACK/target protocol helpers and 8s/20s/15s budgets remain unchanged.

use super::*;
use crate::socks_session::packet_eof_test_hooks::{self, BeforeWritePoint, Point};

#[derive(Debug)]
struct CancelPhase {
    held: Instant,
    waiting: packet_eof_test_hooks::Snapshot,
    cancel_invoked: Instant,
    cancel_returned: Instant,
}

#[test]
#[ignore = "Sync packet stop/join with actual seq1 ACK held then Core caller cancellation; external three repetitions"]
fn sync_packet_eof_waiting_for_ack_is_reclaimed_by_core_caller_cancel() -> io::Result<()> {
    run_cancel_wait(true)
}

#[test]
#[ignore = "original real ACK-held caller cancellation retains typed listener error with detailed sinks disabled; three repetitions"]
fn sync_packet_caller_cancel_retains_typed_error_without_diagnostics() -> io::Result<()> {
    for _ in 0..3 {
        run_cancel_wait(false)?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep actual caller cancellation, held ACK and all final owner reports in one bounded fixture"
)]
fn run_cancel_wait(attach_diagnostics: bool) -> io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let relay_diagnostics = crate::H1ClientDiagnostics::new(32)?;
    let target = TcpListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let target_addr = target.local_addr()?;
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    let proxy_addr = proxy.local_addr()?;
    let server = DefaultServer::new(target_addr)?;
    let bytes = payload(4096, 79);
    let mut harness = AckHarness::new(target, proxy, server.address, bytes.clone(), deadline)?;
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
        Some(CoreSocksExecutionMode::Sync),
        false,
        if attach_diagnostics {
            core_helpers::platform().with_h1_diagnostics(Arc::clone(&relay_diagnostics))
        } else {
            core_helpers::platform()
        },
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let mut client = None;
    let mut registration = None;
    let mut probe = None;
    let phase = (|| -> io::Result<CancelPhase> {
        client = Some(core_helpers::client_socket(listener)?);
        let socket = client
            .as_mut()
            .ok_or_else(|| failure("caller socket absent"))?;
        let installed = packet_eof_test_hooks::install(socket.local_addr()?, false, deadline)?;
        let current = installed.probe();
        probe = Some(Arc::clone(&current));
        registration = Some(installed);
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&core_helpers::connect_request(target_addr));
        send(socket, &request, deadline)?;
        core_helpers::read_two(socket, [5, 0])?;
        core_helpers::read_connect_reply(socket, 0)?;
        let mut banner = vec![0; ACK_HOLD_READY.len()];
        exact(socket, &mut banner, deadline)?;
        require(banner == ACK_HOLD_READY, "caller-cancel banner mismatch")?;
        send(socket, &bytes, deadline)?;
        let held = harness.await_held(deadline)?;
        harness.release_echo()?;
        let mut echo = vec![0; bytes.len()];
        exact(socket, &mut echo, deadline)?;
        require(echo == bytes, "caller-cancel target echo mismatch")?;
        let waiting = current.wait(Point::StopJoinWaiting)?;
        require(
            waiting.natural_eof.is_some()
                && waiting.upload_calls == 1
                && waiting.upload_completed.is_none()
                && waiting.upload_error.is_none(),
            "caller cancellation missed the actual pending Packet Write",
        )?;
        let cancel_invoked = Instant::now();
        control.request_shutdown();
        let cancel_returned = Instant::now();
        Ok(CancelPhase {
            held,
            waiting,
            cancel_invoked,
            cancel_returned,
        })
    })();
    // A setup failure does not justify holding unknown work. For the qualified
    // branch, the real ACK remains held through actual Core completion.
    if phase.is_err() {
        let _ = harness.release_echo();
        let _ = harness.release_ack();
    }
    let core_report = core.shutdown().map_err(failure);
    let core_finished = Instant::now();
    let after_core = probe.as_ref().map(|probe| probe.snapshot());
    let ack_still_owned = harness.ack.is_some();
    let ack_release_invoked = Instant::now();
    let ack_release = harness.release_ack();
    let _ = harness.release_echo();
    if let Some(probe) = &probe {
        probe.release();
    }
    let client_terminal = client.as_mut().map(|socket| {
        socket
            .set_read_timeout(Some(Duration::from_millis(25)))
            .and_then(|()| socket.read(&mut [0; 1]))
            .map_err(|error| error.kind())
    });
    let expected_relay_peer = client.as_ref().and_then(|socket| socket.local_addr().ok());
    let expected_relay_local = listener;
    drop(client);
    let (target_report, proxy_report) = harness.finish();
    let server_report = server.finish();
    drop(registration);
    let relay_source_report = relay_diagnostics.take_report();
    eprintln!("SYNC_RELAY_RAW_CONTROL report={relay_source_report:?}");
    eprintln!(
        "SYNC_PACKET_STOP_CALLER_CANCEL phase={phase:?} after_core={after_core:?} core_finished={core_finished:?} ack_still_owned={ack_still_owned} ack_release_invoked={ack_release_invoked:?} ack_release={ack_release:?} client_terminal={client_terminal:?} core={core_report:?} target={target_report:?} complete_business=false"
    );
    let phase = phase?;
    let after_core = after_core.ok_or_else(|| failure("caller-cancel source probe missing"))?;
    let core_report = core_report?;
    let target_report = target_report?;
    let proxy_report = proxy_report?;
    let server_report = server_report?;
    ack_release?;
    require(
        ack_still_owned && core_finished < deadline && core_finished <= ack_release_invoked,
        "Core cancellation required releasing the held ACK or exceeded the original fixture",
    )?;
    require(
        phase
            .waiting
            .stop_join_waiting
            .is_some_and(|at| phase.held <= at && at <= phase.cancel_invoked)
            && phase.cancel_invoked <= phase.cancel_returned,
        "caller cancellation was not inside the real packet stop/join wait",
    )?;
    require(
        after_core.upload_error == Some(io::ErrorKind::ConnectionAborted)
            && after_core.upload_caller_cancelled == Some(true)
            && after_core.upload_bytes_completed == 0
            && after_core.upload_calls == 1
            && after_core
                .upload_completed
                .is_some_and(|at| phase.cancel_invoked <= at && at <= core_finished)
            && after_core
                .stop_join_finished
                .is_some_and(|at| phase.cancel_invoked <= at && at <= core_finished)
            && after_core
                .target_released
                .is_some_and(|at| at <= core_finished),
        "original caller-cancelled Write or stop/join did not complete before Core returned",
    )?;
    let listener = core_report.listeners()[0].report().report();
    // The original synchronous write error wins over terminal cancellation.
    // Keep that failed session; this is not normal business or the zero-payload exception.
    require(
        listener.failed() == 1
            && listener.completed() == 0
            && listener.cancelled() == 0
            && listener.panicked() == 0
            && listener.active() == 0,
        "Sync caller cancellation was relabelled or retained a session",
    )?;
    require(
        core_report.h1_client_resources() == Some(crate::VlessXhttpH1ResourceSnapshot::default())
            && !core_report.shutdown_bound_exceeded(),
        "caller-cancelled Core retained local owners",
    )?;
    require(
        target_report.bytes == 4096 && closes.load(Ordering::SeqCst) == 0,
        "caller-cancel test changed its real nonzero payload or added Close HTTP",
    )?;
    require(
        proxy_report.posts.len() == 2
            && proxy_report.posts[0].sequence == 0
            && proxy_report.posts[1].sequence == 1
            && proxy_report.posts[1].payload == bytes
            && proxy_report.faults == 1
            && proxy_report.late_ack_releases == 0
            && proxy_report.accepted == proxy_report.completed
            && proxy_report.errors.is_empty(),
        "caller-cancel ACK fixture retried or did not join",
    )?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream,
        "remote target did not close naturally before caller cancellation",
    )?;
    let remote = server_report.shutdown.map_err(failure)?;
    require(
        remote.live_sessions() == 0
            && remote.transport().snapshot().live_connections() == 0
            && remote.transport().snapshot().forced_aborts() == 0,
        "nonzero-payload cancellation used remote forced retirement or left an owner",
    )?;
    require(
        listener.first_failure_session_error()
            == Some(crate::SocksSessionError::RelayIo {
                direction: crate::SocksRelayDirection::Uplink,
                operation: crate::SocksRelayOperation::Write,
                kind: io::ErrorKind::ConnectionAborted,
            }),
        "Listener lost or changed the actual first typed session failure",
    )?;
    let compact = listener.first_failure_relay_io().ok_or_else(|| {
        failure("Listener lost the actual hard relay source with diagnostics disabled")
    })?;
    require(
        compact.stage == crate::SocksRelayIoStage::Write
            && compact.direction == crate::SocksRelayDirection::Uplink
            && compact.operation == crate::SocksRelayOperation::Write
            && compact.kind == io::ErrorKind::ConnectionAborted
            && compact.raw_os_error.is_none()
            && compact.socks_peer == expected_relay_peer
            && compact.socks_peer.is_some()
            && compact.socks_local == Some(expected_relay_local)
            && compact.caller_cancelled
            && compact.packet_stop
            && phase.cancel_invoked <= compact.observed_at
            && compact.observed_at <= core_finished,
        "Compact source lost the actual error, same-session tuple or caller-time observation",
    )?;
    if !attach_diagnostics {
        require(
            relay_source_report.observed == 0
                && relay_source_report.dropped == 0
                && relay_source_report.records.is_empty(),
            "Detailed diagnostics were not disabled",
        )?;
        return Ok(());
    }
    require(
        relay_source_report.dropped == 0,
        "Sync relay observation overflow",
    )?;
    let source = relay_source_report
        .records
        .iter()
        .filter_map(|record| match &record.event {
            crate::H1ClientDiagnosticEvent::SyncRelayFailure(source)
                if source.kind == crate::h1_client_diagnostics::H1SyncRelayRecordKind::IoError
                    && source.position.stage == "write"
                    && source.position.direction == Some(crate::SocksRelayDirection::Uplink) =>
            {
                Some(source)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    require(
        source.len() == 1,
        "Expected exactly one original Sync Write IO failure",
    )?;
    let source = source[0];
    require(
        source.relay_id != 0
            && source.context.core_session.is_none()
            && source.context.native_session.is_none()
            && !source.context.protocol_session_omitted
            && source.context.protocol_session() == Some(proxy_report.posts[1].session.as_str())
            && source.socks_peer == expected_relay_peer
            && source.socks_peer.is_some()
            && source.socks_local == Some(expected_relay_local),
        "Sync relay source identity/peer mismatch",
    )?;
    require(
        source.io_kind == Some(io::ErrorKind::ConnectionAborted)
            && source.flags.caller_cancelled
            && source.flags.relay_aborted == Some(false)
            && source.flags.packet_stop == Some(true)
            && !source.cause_truncated
            && !source.source_chain_truncated
            && source.cause_debug.contains("ConnectionAborted")
            && source.position.offered == Some(4096)
            && source.position.committed == Some(0)
            && source.initial_prefix_bytes == 0
            && source.uplink.read_returned_bytes == 4096
            && source.uplink.write_calls == 1
            && source.uplink.write_returned_bytes == 0
            && phase.cancel_invoked <= source.at
            && source.at <= core_finished,
        "Sync raw Write cause or caller/commit accounting changed",
    )?;
    Ok(())
}

#[derive(Debug)]
struct NoUploadOutcome {
    received: Vec<u8>,
    eof_invoked: Instant,
    peer_eof: Instant,
}

struct NoUploadTarget {
    address: SocketAddr,
    stop: CancellationToken,
    release_eof: Option<mpsc::SyncSender<()>>,
    worker: Option<JoinHandle<io::Result<NoUploadOutcome>>>,
}

impl NoUploadTarget {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let (release_eof, eof) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("sync-eof-unsubmitted-target".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + BUDGET;
                let mut socket = loop {
                    if stopped.is_cancelled() {
                        return Err(failure("unsubmitted target stopped"));
                    }
                    require(
                        Instant::now() < deadline,
                        "unsubmitted target accept expired",
                    )?;
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => return Err(error),
                    }
                };
                socket.set_read_timeout(Some(Duration::from_millis(20)))?;
                socket.set_write_timeout(Some(time_left(deadline)?))?;
                socket.write_all(ACK_HOLD_READY)?;
                eof.recv_timeout(time_left(deadline)?).map_err(failure)?;
                let eof_invoked = Instant::now();
                socket.shutdown(std::net::Shutdown::Write)?;
                let mut received = Vec::new();
                let mut buffer = [0; 64];
                loop {
                    if stopped.is_cancelled() {
                        return Err(failure("unsubmitted target cancelled during cleanup"));
                    }
                    require(
                        Instant::now() < deadline,
                        "unsubmitted target close expired",
                    )?;
                    match socket.read(&mut buffer) {
                        Ok(0) => {
                            return Ok(NoUploadOutcome {
                                received,
                                eof_invoked,
                                peer_eof: Instant::now(),
                            });
                        }
                        Ok(count) => {
                            received.extend_from_slice(&buffer[..count]);
                            require(
                                received.len() <= 64,
                                "unsubmitted target exceeded fixed offered bytes",
                            )?;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(error) => return Err(error),
                    }
                }
            })?;
        Ok(Self {
            address,
            stop,
            release_eof: Some(release_eof),
            worker: Some(worker),
        })
    }

    fn release_eof(&mut self) {
        if let Some(release) = self.release_eof.take() {
            let _ = release.send(());
        }
    }

    fn finish(mut self) -> io::Result<NoUploadOutcome> {
        self.release_eof();
        self.worker
            .take()
            .ok_or_else(|| failure("unsubmitted target already joined"))?
            .join()
            .map_err(|_| failure("unsubmitted target panicked"))?
    }
}

impl Drop for NoUploadTarget {
    fn drop(&mut self) {
        self.stop.cancel();
        self.release_eof();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Debug)]
struct StopBufferOutcome {
    peer: SocketAddr,
    held: packet_eof_test_hooks::Snapshot,
    stopped: packet_eof_test_hooks::Snapshot,
    client_eof: Instant,
}

#[test]
#[ignore = "Sync natural EOF stops actual nonempty prefix and read-before-write buffer; two cases, external three repetitions"]
fn sync_packet_natural_eof_leaves_held_prefix_and_suffix_unsubmitted() -> io::Result<()> {
    for point in [
        BeforeWritePoint::InitialPrefix,
        BeforeWritePoint::SocketBuffer,
    ] {
        run_stop_buffer(point)?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep actual buffer and EOF controls separate and release/join all owners before assertions"
)]
fn run_stop_buffer(point: BeforeWritePoint) -> io::Result<()> {
    const OFFERED: [u8; 32] = [0x73; 32];
    let deadline = Instant::now() + BUDGET;
    let mut target = NoUploadTarget::start()?;
    let server = DefaultServer::new(target.address)?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = core_helpers::prepare(
        &core_helpers::config_json(
            listener,
            server.address,
            core_helpers::Authentication::NoAuth,
            false,
        ),
        Some(CoreSocksExecutionMode::Sync),
        false,
        core_helpers::platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let mut registration = None;
    let mut probe = None;
    let observed = (|| -> io::Result<StopBufferOutcome> {
        let mut client = core_helpers::client_socket(listener)?;
        let peer = client.local_addr()?;
        let installed = packet_eof_test_hooks::install_before_write(peer, point, deadline)?;
        let current = installed.probe();
        probe = Some(Arc::clone(&current));
        registration = Some(installed);
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&core_helpers::connect_request(target.address));
        if point == BeforeWritePoint::InitialPrefix {
            request.extend_from_slice(&OFFERED);
        }
        send(&mut client, &request, deadline)?;
        core_helpers::read_two(&mut client, [5, 0])?;
        core_helpers::read_connect_reply(&mut client, 0)?;
        let mut banner = vec![0; ACK_HOLD_READY.len()];
        exact(&mut client, &mut banner, deadline)?;
        require(
            banner == ACK_HOLD_READY,
            "unsubmitted target banner mismatch",
        )?;
        if point == BeforeWritePoint::SocketBuffer {
            send(&mut client, &OFFERED, deadline)?;
        }
        let held = current.wait(Point::BeforeWrite)?;
        require(
            held.held_buffer == Some(point) && held.held_buffer_bytes > 0,
            "nonempty actual buffer gate was not covered",
        )?;
        if point == BeforeWritePoint::InitialPrefix {
            require(
                held.initial_prefix_bytes.is_some_and(|n| n > 0),
                "combined socket write did not produce a real initial prefix",
            )?;
        }
        target.release_eof();
        let stopped = current.wait(Point::StopJoinWaiting)?;
        current.release_write();
        client.set_read_timeout(Some(time_left(deadline)?))?;
        require(
            client.read(&mut [0; 1])? == 0,
            "unsubmitted test produced new application bytes",
        )?;
        let client_eof = Instant::now();
        let _ = client.shutdown(std::net::Shutdown::Both);
        Ok(StopBufferOutcome {
            peer,
            held,
            stopped,
            client_eof,
        })
    })();
    if let Some(probe) = &probe {
        probe.release();
    }
    target.release_eof();
    if observed.is_err() {
        target.stop.cancel();
    }
    let core_report = core.shutdown().map_err(failure);
    let server_report = server.finish();
    let target_report = target.finish();
    let after = probe.as_ref().map(|probe| probe.snapshot());
    drop(registration);
    eprintln!(
        "SYNC_PACKET_STOP_BUFFER point={point:?} offered={} observed={observed:?} after={after:?} target={target_report:?} core={core_report:?} complete_business=false",
        OFFERED.len()
    );
    let observed = observed?;
    let after = after.ok_or_else(|| failure("unsubmitted source probe absent"))?;
    let core_report = core_report?;
    let target_report = target_report?;
    let server_report = server_report?;
    require(
        observed.peer.port() != 0
            && observed.held.held_buffer_bytes <= OFFERED.len()
            && observed.stopped.natural_eof.is_some()
            && observed.stopped.stop_join_waiting.is_some(),
        "real prefix/suffix or stop wait missing",
    )?;
    require(
        observed
            .held
            .buffer_held_at
            .is_some_and(|at| at <= target_report.eof_invoked)
            && after.write_released_at.is_some_and(|at| {
                observed
                    .stopped
                    .stop_join_waiting
                    .is_some_and(|stopped| stopped <= at)
            })
            && after.unsubmitted_at.is_some_and(|at| {
                after
                    .write_released_at
                    .is_some_and(|released| released <= at)
            }),
        "write gate was released before the actual natural EOF stop",
    )?;
    let unsubmitted = match point {
        BeforeWritePoint::InitialPrefix => after.unsubmitted_prefix_bytes,
        BeforeWritePoint::SocketBuffer => {
            require(
                after.initial_prefix_bytes == Some(0),
                "socket suffix case unexpectedly used a prefix",
            )?;
            after.unsubmitted_socket_bytes
        }
    };
    require(
        unsubmitted == observed.held.held_buffer_bytes
            && unsubmitted > 0
            && after.upload_calls == 0
            && after.initial_prefix_write_calls == 0
            && after.upload_bytes_completed == 0
            && after.upload_error.is_none()
            && target_report.received.is_empty(),
        "natural EOF submitted held bytes or fabricated successful delivery",
    )?;
    require(
        after.stop_join_finished.is_some()
            && !after.gate_timed_out
            && after
                .target_released
                .is_some_and(|at| at <= observed.client_eof)
            && target_report.eof_invoked <= target_report.peer_eof,
        "unsubmitted test retained an owner or used a gate timeout",
    )?;
    require(
        core_report.is_clean()
            && core_report.listeners()[0].report().report().failed() == 0
            && core_report.h1_client_resources()
                == Some(crate::VlessXhttpH1ResourceSnapshot::default()),
        "unsubmitted test did not reclaim local owners",
    )?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream
            && server_report.shutdown.map_err(failure)?.live_sessions() == 0,
        "unsubmitted target/server did not close naturally",
    )?;
    Ok(())
}
