// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded real SOCKS write backpressure. One ignored test, three native Core
//! repeats; no proxy or new transport.
//!
//! Registered workload: 4096 upload bytes (original generator salt 11+repeat),
//! 2MiB offered downlink (salt 89+repeat), requested generator `SO_RCVBUF=8192`,
//! 16KiB producer/relay observation bound. Core retains H4/A8, establishment3s,
//! listener drain3s and total shutdown20s; the fixture uses one absolute 8s
//! business deadline. Existing H1 metadata, 131072 POST cap and four-post inbox
//! remain unchanged. This is an intentional full-Close interruption and does
//! not require the entire offered downlink to reach the generator.

use super::*;
use crate::xhttp_vless_application::controlled_close_observation::ControlledCloseGate;

const BP_UPLOAD_BYTES: usize = 4096;
const BP_DOWNLOAD_BYTES: usize = 2 * 1024 * 1024;
const BP_RECEIVE_BUFFER: usize = 8192;
const BP_CHUNK_BYTES: usize = 16 * 1024;
const BP_READY: &[u8] = b"core-backpressure-ready";
const BP_REPEATS: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProducerEnd {
    PeerEof,
    Io {
        phase: &'static str,
        kind: io::ErrorKind,
    },
    FixtureStopped {
        phase: &'static str,
    },
    Watchdog {
        phase: &'static str,
    },
    BadUpload,
    ExtraUpload,
}

#[derive(Clone, Copy, Debug, Default)]
struct ProducerProgress {
    started: Option<Instant>,
    accepted: Option<Instant>,
    ready_sent: Option<Instant>,
    upload_received: usize,
    upload_verified: Option<Instant>,
    offered: usize,
    written: usize,
    write_calls: usize,
    write_waits: usize,
    finished: Option<Instant>,
    end: Option<ProducerEnd>,
}

type SharedProducerProgress = Arc<Mutex<ProducerProgress>>;

fn bp_update(progress: &SharedProducerProgress, update: impl FnOnce(&mut ProducerProgress)) {
    update(
        &mut progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
}

fn bp_snapshot(progress: &SharedProducerProgress) -> ProducerProgress {
    *progress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct BackpressureTarget {
    address: SocketAddr,
    stop: CancellationToken,
    progress: SharedProducerProgress,
    worker: Option<JoinHandle<ProducerEnd>>,
}

impl BackpressureTarget {
    fn start(upload: Vec<u8>, download: Arc<Vec<u8>>, deadline: Instant) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let progress = Arc::new(Mutex::new(ProducerProgress {
            offered: download.len(),
            ..ProducerProgress::default()
        }));
        let worker_progress = Arc::clone(&progress);
        let worker = thread::Builder::new()
            .name("core-socks-backpressure-target".to_owned())
            .spawn(move || {
                let end = bp_produce(
                    &listener,
                    &upload,
                    &download,
                    deadline,
                    &worker_stop,
                    &worker_progress,
                );
                bp_update(&worker_progress, |progress| {
                    progress.end = Some(end);
                    progress.finished = Some(Instant::now());
                });
                end
            })?;
        Ok(Self {
            address,
            stop,
            progress,
            worker: Some(worker),
        })
    }

    fn finish(mut self) -> io::Result<ProducerEnd> {
        self.worker
            .take()
            .ok_or_else(|| failure("backpressure target already joined"))?
            .join()
            .map_err(|_| failure("backpressure target panicked"))
    }
}

impl Drop for BackpressureTarget {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _joined = worker.join();
        }
    }
}

fn bp_target_lifetime(
    stop: &CancellationToken,
    deadline: Instant,
    phase: &'static str,
) -> Result<(), ProducerEnd> {
    if stop.is_cancelled() {
        return Err(ProducerEnd::FixtureStopped { phase });
    }
    if Instant::now() >= deadline {
        return Err(ProducerEnd::Watchdog { phase });
    }
    Ok(())
}

fn bp_target_read(
    socket: &mut TcpStream,
    output: &mut [u8],
    deadline: Instant,
    stop: &CancellationToken,
    phase: &'static str,
) -> Result<usize, ProducerEnd> {
    loop {
        bp_target_lifetime(stop, deadline, phase)?;
        match socket.read(output) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => {
                return Err(ProducerEnd::Io {
                    phase,
                    kind: error.kind(),
                });
            }
            Ok(count) => return Ok(count),
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Only the target's body writes enter its exact byte accounting"
)]
fn bp_target_write(
    socket: &mut TcpStream,
    mut input: &[u8],
    deadline: Instant,
    stop: &CancellationToken,
    progress: &SharedProducerProgress,
    phase: &'static str,
    body: bool,
) -> Result<(), ProducerEnd> {
    while !input.is_empty() {
        bp_target_lifetime(stop, deadline, phase)?;
        let offered = input.len().min(BP_CHUNK_BYTES);
        match socket.write(&input[..offered]) {
            Ok(0) => {
                return Err(ProducerEnd::Io {
                    phase,
                    kind: io::ErrorKind::WriteZero,
                });
            }
            Ok(count) => {
                if body {
                    bp_update(progress, |progress| {
                        progress.written += count;
                        progress.write_calls += 1;
                    });
                }
                input = &input[count..];
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                if body {
                    bp_update(progress, |progress| progress.write_waits += 1);
                }
            }
            Err(error) => {
                return Err(ProducerEnd::Io {
                    phase,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(())
}

fn bp_produce(
    listener: &TcpListener,
    upload: &[u8],
    download: &[u8],
    deadline: Instant,
    stop: &CancellationToken,
    progress: &SharedProducerProgress,
) -> ProducerEnd {
    bp_update(progress, |progress| progress.started = Some(Instant::now()));
    let result = (|| -> Result<(), ProducerEnd> {
        let mut socket = loop {
            bp_target_lifetime(stop, deadline, "accept")?;
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
                Err(error) => {
                    return Err(ProducerEnd::Io {
                        phase: "accept",
                        kind: error.kind(),
                    });
                }
            }
        };
        bp_update(progress, |progress| {
            progress.accepted = Some(Instant::now());
        });
        socket
            .set_read_timeout(Some(TARGET_CLOSE_POLL))
            .and_then(|()| socket.set_write_timeout(Some(TARGET_CLOSE_POLL)))
            .map_err(|error| ProducerEnd::Io {
                phase: "socket-policy",
                kind: error.kind(),
            })?;
        bp_target_write(
            &mut socket,
            BP_READY,
            deadline,
            stop,
            progress,
            "ready",
            false,
        )?;
        bp_update(progress, |progress| {
            progress.ready_sent = Some(Instant::now());
        });
        let mut received = vec![0_u8; upload.len()];
        let mut offset = 0;
        while offset < received.len() {
            let count = bp_target_read(
                &mut socket,
                &mut received[offset..],
                deadline,
                stop,
                "upload",
            )?;
            if count == 0 {
                return Err(ProducerEnd::Io {
                    phase: "upload",
                    kind: io::ErrorKind::UnexpectedEof,
                });
            }
            offset += count;
            bp_update(progress, |progress| progress.upload_received = offset);
        }
        if received != upload {
            return Err(ProducerEnd::BadUpload);
        }
        bp_update(progress, |progress| {
            progress.upload_verified = Some(Instant::now());
        });
        bp_target_write(
            &mut socket,
            download,
            deadline,
            stop,
            progress,
            "downlink",
            true,
        )?;
        // If the whole offer fit in intermediate buffers, remain open. The
        // generator's write EOF must still cause the registered full Close.
        if bp_target_read(&mut socket, &mut [0_u8; 1], deadline, stop, "close")? != 0 {
            return Err(ProducerEnd::ExtraUpload);
        }
        Ok(())
    })();
    match result {
        Ok(()) => ProducerEnd::PeerEof,
        Err(end) => end,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct BackpressureClientTimeline {
    peer: Option<SocketAddr>,
    requested_receive_buffer: usize,
    effective_receive_buffer: Option<usize>,
    ready_received: Option<Instant>,
    banner_write_quiescent: Option<Instant>,
    upload_sent: Option<Instant>,
    pending_seen: Option<Instant>,
    pending_snapshot: Option<CoreNativeSocksSnapshot>,
    write_eof_sent: Option<Instant>,
    drained: usize,
    socket_ended: Option<Instant>,
    socket_error: Option<io::ErrorKind>,
    core_stop_begin: Option<Instant>,
    core_stop_end: Option<Instant>,
}

struct BackpressureDiagnostics {
    repeat: usize,
    origin: Instant,
    deadline: Instant,
    producer: Option<SharedProducerProgress>,
    client: BackpressureClientTimeline,
}

impl BackpressureDiagnostics {
    fn new(repeat: usize) -> Self {
        let origin = Instant::now();
        Self {
            repeat,
            origin,
            deadline: origin + BUDGET,
            producer: None,
            client: BackpressureClientTimeline {
                requested_receive_buffer: BP_RECEIVE_BUFFER,
                ..BackpressureClientTimeline::default()
            },
        }
    }
}

impl Drop for BackpressureDiagnostics {
    fn drop(&mut self) {
        let producer = self.producer.as_ref().map(bp_snapshot);
        eprintln!(
            "CORE_SOCKS_BACKPRESSURE_TIMELINE repeat={} origin={:?} deadline={:?} producer={producer:?} client={:?} full_2mib_delivery_required=false",
            self.repeat, self.origin, self.deadline, self.client
        );
    }
}

fn bp_remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| failure("backpressure fixture's original 8s deadline expired"))
}

fn bp_read_exact(
    socket: &mut TcpStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_read_timeout(Some(bp_remaining(deadline)?))?;
        match socket.read(bytes) {
            Ok(0) => {
                return Err(failure(
                    "backpressure SOCKS ended before its expected prefix",
                ));
            }
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn bp_write_all(socket: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_write_timeout(Some(bp_remaining(deadline)?))?;
        match socket.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn bp_wait_snapshot(
    control: &CoreControl,
    deadline: Instant,
    predicate: impl Fn(CoreNativeSocksSnapshot) -> bool,
) -> io::Result<CoreNativeSocksSnapshot> {
    loop {
        bp_remaining(deadline)?;
        let snapshot = control
            .native_socks_snapshot()
            .ok_or_else(|| failure("native backpressure observation owner missing"))?;
        if predicate(snapshot) {
            return Ok(snapshot);
        }
        if !snapshot.owner_alive || !snapshot.listener_alive {
            return Err(failure(
                "native owner exited before the real socket Pending gate",
            ));
        }
        // This merely samples the real poll-level gauge; elapsed sleep is never
        // treated as evidence of Pending or used to advance an I/O phase.
        thread::sleep(Duration::from_millis(1));
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture keeps immutable traffic, Core control and independent observations explicit"
)]
fn bp_client(
    listener: SocketAddr,
    target: SocketAddr,
    upload: &[u8],
    download: &[u8],
    control: &CoreControl,
    deadline: Instant,
    timeline: &mut BackpressureClientTimeline,
    close_gate: &ControlledCloseGate,
) -> io::Result<()> {
    let mut socket =
        TcpStream::connect_timeout(&listener, bp_remaining(deadline)?.min(PHASE_BUDGET))?;
    socket.set_nodelay(true)?;
    timeline.peer = Some(socket.local_addr()?);
    {
        let reference = socket2::SockRef::from(&socket);
        reference.set_recv_buffer_size(BP_RECEIVE_BUFFER)?;
        timeline.effective_receive_buffer = Some(reference.recv_buffer_size()?);
    }
    bp_write_all(&mut socket, &[5, 1, 0], deadline)?;
    let mut method = [0_u8; 2];
    bp_read_exact(&mut socket, &mut method, deadline)?;
    require(
        method == [5, 0],
        "backpressure SOCKS changed its NoAuth method",
    )?;
    bp_write_all(&mut socket, &connect_request(target), deadline)?;
    let mut success = [0_u8; 10];
    bp_read_exact(&mut socket, &mut success, deadline)?;
    require(
        success[..4] == [5, 0, 0, 1],
        "backpressure SOCKS CONNECT did not succeed",
    )?;
    let mut ready = vec![0_u8; BP_READY.len()];
    bp_read_exact(&mut socket, &mut ready, deadline)?;
    require(
        ready == BP_READY,
        "backpressure target-ready prefix changed",
    )?;
    timeline.ready_received = Some(Instant::now());
    // Drain the banner's own pending-I/O accounting before enabling body
    // production, so it cannot satisfy the later backpressure gate.
    bp_wait_snapshot(control, deadline, |state| {
        state.relay_socket_writes_pending == 0
    })?;
    timeline.banner_write_quiescent = Some(Instant::now());
    bp_write_all(&mut socket, upload, deadline)?;
    timeline.upload_sent = Some(Instant::now());
    // Deliberately do not read any body bytes before this real product gauge.
    let pending = bp_wait_snapshot(control, deadline, |state| {
        state.active == 1 && state.handshakes == 0 && state.relay_socket_writes_pending > 0
    })?;
    timeline.pending_seen = Some(Instant::now());
    timeline.pending_snapshot = Some(pending);
    close_gate.open_after_pending(pending.relay_socket_writes_pending, Instant::now())?;
    socket.shutdown(Shutdown::Write)?;
    timeline.write_eof_sent = Some(Instant::now());
    let mut buffer = [0_u8; BP_CHUNK_BYTES];
    loop {
        socket.set_read_timeout(Some(bp_remaining(deadline)?))?;
        let result = socket.read(&mut buffer);
        match result {
            Ok(0) => {
                timeline.socket_ended = Some(Instant::now());
                return Ok(());
            }
            Ok(count) => {
                let end = timeline
                    .drained
                    .checked_add(count)
                    .ok_or_else(|| failure("backpressure receive count overflow"))?;
                require(
                    end <= download.len() && buffer[..count] == download[timeline.drained..end],
                    "full Close changed, duplicated or appended the delivered downlink prefix",
                )?;
                timeline.drained = end;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                timeline.socket_ended = Some(Instant::now());
                timeline.socket_error = Some(error.kind());
                return Err(error);
            }
        }
    }
}

fn bp_check_record(
    record: &CoreNativeSocksSessionRecord,
    client: &BackpressureClientTimeline,
) -> io::Result<()> {
    let report = &record.report;
    require(
        client.peer == Some(record.peer_addr),
        "backpressure record belongs to another SOCKS peer",
    )?;
    require(
        matches!(
            report.result,
            Ok(AsyncSocksSessionTermination::PacketClosed { .. })
        ) && report.close_error.is_none(),
        "backpressure did not finish through the approved full packet-session Close",
    )?;
    let counters = report.counters;
    require(
        counters.uplink.read_bytes == BP_UPLOAD_BYTES as u64
            && counters.uplink.committed_bytes == BP_UPLOAD_BYTES as u64,
        "backpressure discarded or duplicated the already accepted upload",
    )?;
    require(
        counters.downlink.pending_writes > 0
            && counters.downlink.buffered_bytes_peak <= BP_CHUNK_BYTES,
        "backpressure did not observe a real socket write Pending or exceeded its registered relay buffer",
    )?;
    require(
        counters.downlink.read_bytes >= counters.downlink.committed_bytes,
        "downlink committed more bytes than its owner read",
    )?;
    let local_suffix = counters.downlink.read_bytes - counters.downlink.committed_bytes;
    require(
        local_suffix <= BP_CHUNK_BYTES as u64,
        "cancelled downlink suffix escaped its single bounded relay chunk",
    )?;
    require(
        counters.downlink.committed_bytes == (BP_READY.len() + client.drained) as u64,
        "SOCKS EOF lost bytes previously returned as committed by the native socket writer",
    )?;
    require(
        client.drained > 0 && client.drained <= BP_DOWNLOAD_BYTES,
        "backpressure fixture did not cover body data after its banner",
    )?;
    let progress = report
        .payload_progress
        .ok_or_else(|| failure("backpressure payload progress missing"))?;
    require(
        progress.submitted() == BP_UPLOAD_BYTES
            && progress.acknowledged() == BP_UPLOAD_BYTES
            && progress.uncertain() == 0,
        "full Close changed exact upload confirmation or invented uncertain upload bytes",
    )?;
    let close = record
        .admitted_at
        .checked_add(
            report
                .timings
                .close_finished
                .ok_or_else(|| failure("backpressure Close completion missing"))?,
        )
        .ok_or_else(|| failure("backpressure Close timestamp overflow"))?;
    let eof = client
        .socket_ended
        .ok_or_else(|| failure("backpressure client EOF timestamp missing"))?;
    require(
        close <= eof,
        "backpressure client observed EOF before native Close completed",
    )?;
    eprintln!(
        "CORE_SOCKS_BACKPRESSURE_SUFFIX peer={:?} read={} committed={} local_unwritten_suffix={} offered_body={} generator_received_body={} offered_body_not_received={} payload_progress={progress:?}",
        record.peer_addr,
        counters.downlink.read_bytes,
        counters.downlink.committed_bytes,
        local_suffix,
        BP_DOWNLOAD_BYTES,
        client.drained,
        BP_DOWNLOAD_BYTES - client.drained
    );
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep every real owner result until all fixture and Core resources are joined"
)]
fn run_backpressure(repeat: usize) -> io::Result<()> {
    let mut diagnostics = BackpressureDiagnostics::new(repeat);
    let upload = super::super::payload(BP_UPLOAD_BYTES, 11 + repeat);
    let download = Arc::new(super::super::payload(BP_DOWNLOAD_BYTES, 89 + repeat));
    let target =
        BackpressureTarget::start(upload.clone(), Arc::clone(&download), diagnostics.deadline)?;
    let target_addr = target.address;
    diagnostics.producer = Some(Arc::clone(&target.progress));
    let close_gate = ControlledCloseGate::default();
    let server = DefaultServer::with_controlled_close(target_addr, close_gate.clone())?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let json = config_json(listener, server_addr, Authentication::NoAuth, false);
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let prepared = prepare(
        &json,
        Some(CoreSocksExecutionMode::NativeH1Experimental),
        false,
        platform(),
        &resolver_calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let business = bp_client(
        listener,
        target_addr,
        &upload,
        &download,
        &control,
        diagnostics.deadline,
        &mut diagnostics.client,
        &close_gate,
    );
    if business.is_err() {
        target.stop.cancel();
    }
    // The normal branch initiates Core stop only after draining the real socket
    // to EOF; no parent cancellation is used to manufacture the Pending exit.
    diagnostics.client.core_stop_begin = Some(Instant::now());
    let core_report = core.shutdown().map_err(failure);
    diagnostics.client.core_stop_end = Some(Instant::now());
    let records = control.drain_native_socks_sessions();
    let target_report = target.finish();
    let server_report = server.finish();
    let producer = diagnostics
        .producer
        .as_ref()
        .map(bp_snapshot)
        .ok_or_else(|| failure("producer progress owner missing"))?;
    let body_summary = super::super::observation(&download[..diagnostics.client.drained]);
    eprintln!(
        "CORE_SOCKS_BACKPRESSURE repeat={repeat} business={business:?} received_prefix={body_summary:?} target={target_report:?} producer={producer:?} core={core_report:?} records={records:?} server={server_report:?} dials={} resolver_calls={}",
        dials.load(Ordering::SeqCst),
        resolver_calls.load(Ordering::SeqCst)
    );
    business?;
    let target_end = target_report?;
    let report = core_report?;
    let server = server_report?;
    assert_native_cleanup(&report)?;
    require(
        report.is_clean(),
        "backpressure interruption became an unrelated Core failure",
    )?;
    require(
        records.len() == 1,
        "backpressure lost its exact one-session final record",
    )?;
    bp_check_record(&records[0], &diagnostics.client)?;
    let state = report
        .native_socks()
        .ok_or_else(|| failure("backpressure native report missing"))?
        .snapshot;
    require(
        state.relay_socket_writes_pending_peak > 0
            && state.relay_socket_writes_pending == 0
            && state.relay_socket_reads_pending == 0,
        "real socket Pending ownership did not finish after full Close",
    )?;
    let client = diagnostics.client;
    let ready = client
        .ready_received
        .ok_or_else(|| failure("ready observation missing"))?;
    let quiescent = client
        .banner_write_quiescent
        .ok_or_else(|| failure("banner Pending quiescence missing"))?;
    let uploaded = client
        .upload_sent
        .ok_or_else(|| failure("upload observation missing"))?;
    let pending = client
        .pending_seen
        .ok_or_else(|| failure("real write Pending observation missing"))?;
    let write_eof = client
        .write_eof_sent
        .ok_or_else(|| failure("generator write EOF missing"))?;
    let eof = client
        .socket_ended
        .ok_or_else(|| failure("generator read EOF missing"))?;
    let core_begin = client
        .core_stop_begin
        .ok_or_else(|| failure("Core stop begin missing"))?;
    let core_end = client
        .core_stop_end
        .ok_or_else(|| failure("Core stop end missing"))?;
    require(
        ready <= quiescent
            && quiescent <= uploaded
            && uploaded <= pending
            && pending <= write_eof
            && write_eof <= eof
            && eof <= core_begin
            && core_begin <= core_end,
        "backpressure shutdown phase ordering changed",
    )?;
    require(
        client.requested_receive_buffer == BP_RECEIVE_BUFFER
            && client.effective_receive_buffer.is_some_and(|size| size > 0)
            && client
                .pending_snapshot
                .is_some_and(|snapshot| snapshot.relay_socket_writes_pending > 0)
            && client.socket_error.is_none(),
        "backpressure socket buffer or actual Pending gate was not observed",
    )?;
    require(
        producer.started.is_some()
            && producer.accepted.is_some()
            && producer.ready_sent.is_some()
            && producer.upload_verified.is_some()
            && producer.upload_received == BP_UPLOAD_BYTES
            && producer.offered == BP_DOWNLOAD_BYTES
            && producer.written <= producer.offered
            && producer.write_calls > 0
            && producer.finished.is_some_and(|at| at >= write_eof)
            && producer.end == Some(target_end),
        "backpressure target ended before generator full Close or lost its byte accounting",
    )?;
    require(
        matches!(
            target_end,
            ProducerEnd::PeerEof
                | ProducerEnd::Io {
                    phase: "downlink" | "close",
                    kind: io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                }
        ),
        "backpressure target required fixture stop/watchdog or returned an unrelated I/O error",
    )?;
    require(
        dials.load(Ordering::SeqCst) == 1 && resolver_calls.load(Ordering::SeqCst) == 0,
        "backpressure duplicated the target connection or entered DNS",
    )?;
    eprintln!(
        "CORE_SOCKS_CONTROLLED_APPLICATION_CLOSE_RAW raw={:?} observation={:?}",
        server.application,
        close_gate.snapshot()
    );
    let expected_interruption = match &server.application {
        Ok(
            XhttpVlessApplicationTermination::EndOfStream
            | XhttpVlessApplicationTermination::Cancelled,
        ) => false,
        Ok(_) => {
            return Err(failure(
                "backpressure default application returned an unrelated termination",
            ));
        }
        Err(_) => {
            let session = records[0]
                .report
                .protocol_session_id
                .as_deref()
                .ok_or_else(|| {
                    failure("controlled application error lacks native session identity")
                })?;
            require(
                close_gate.permits_expected_interruption(session, target_addr),
                "server failure is not the exact typed ApplicationClosed after this controlled Close gate",
            )?;
            true
        }
    };
    eprintln!(
        "CORE_SOCKS_CONTROLLED_APPLICATION_CLOSE raw={:?} expected_interruption={} observation={:?}",
        server.application,
        expected_interruption,
        close_gate.snapshot()
    );
    let shutdown = server.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let snapshot = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "backpressure left default-server owners alive",
    )?;
    drop(TcpListener::bind(listener)?);
    drop(TcpListener::bind(server_addr)?);
    drop(TcpListener::bind(target_addr)?);
    Ok(())
}

#[test]
#[ignore = "registered 2MiB/recv8192 real Core socket Pending then full Close; explicit local TCP qualification"]
fn core_socks_backpressure_unread_generator_write_pending_then_full_close() -> io::Result<()> {
    for repeat in 0..BP_REPEATS {
        run_backpressure(repeat)?;
    }
    Ok(())
}
