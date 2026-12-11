// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Two real Native Core directions on original SOCKS/Reality/H2/VLESS routes.
use super::*;
use crate::socks_h2_async_session::AsyncH2SocksUploadEnd;
use crate::xhttp_h2_parent::window_probe::{CLIENT_WINDOW, Direction, Probe, SERVER_WINDOW, Snapshot};

const LARGE: usize = 8 * 1024 * 1024;
const SMALL: usize = 64 * 1024;
const BLOCK: usize = 16 * 1024;

fn sizes(direction: Direction) -> (usize, usize) {
    match direction {
        Direction::Upload => (LARGE, SMALL),
        Direction::Download => (SMALL, LARGE),
    }
}
async fn write_pattern(socket: &mut AsyncStream, size: usize, byte: u8) -> io::Result<()> {
    let mut block = [0; BLOCK];
    let mut sent = 0;
    while sent < size {
        let length = (size - sent).min(BLOCK);
        for (index, value) in block[..length].iter_mut().enumerate() {
            *value = byte ^ ((sent + index) % 251).to_le_bytes()[0];
        }
        socket.write_all(&block[..length]).await?;
        sent += length;
    }
    Ok(())
}
async fn read_pattern(socket: &mut AsyncStream, size: usize, byte: u8) -> io::Result<()> {
    let mut block = [0; BLOCK];
    let mut received = 0;
    while received < size {
        let length = (size - received).min(BLOCK);
        socket.read_exact(&mut block[..length]).await?;
        require(
            block[..length].iter().enumerate().all(|(index, actual)| {
                *actual == byte ^ ((received + index) % 251).to_le_bytes()[0]
            }),
            "real application bytes changed under backpressure",
        )?;
        received += length;
    }
    Ok(())
}

#[derive(Debug)]
struct TargetFact {
    listener: SocketAddr,
    peer: SocketAddr,
    accepted: Instant,
    upload: usize,
    download: usize,
    upload_eof: Instant,
    finished: Instant,
}
async fn window_target(
    listener: AsyncListener,
    probe: Arc<Probe>,
    gate: Arc<CoreH2ReplyTestGate>,
    deadline: Instant,
) -> io::Result<TargetFact> {
    std::pin::pin!(bounded(deadline, async {
        let address = listener.local_addr()?;
        let (mut socket, peer) = listener.accept().await?;
        let accepted = Instant::now();
        gate.target_accepted(address, peer, accepted);
        let (up, down) = sizes(probe.direction);
        if probe.direction == Direction::Upload {
            // A real target caller withholds application reads. The original
            // server transfer/channel/credit path remains the only upload.
            probe.hold_target();
            probe.wait_release().await;
        }
        std::pin::pin!(read_pattern(&mut socket, up, 0xa5)).await?;
        read_eof(&mut socket).await?;
        let upload_eof = Instant::now();
        // Upload-first completion uses the existing server direction contract.
        std::pin::pin!(write_pattern(&mut socket, down, 0x5a)).await?;
        socket.shutdown().await?;
        drop(socket);
        drop(listener);
        Ok(TargetFact {
            listener: address,
            peer,
            accepted,
            upload: up,
            download: down,
            upload_eof,
            finished: Instant::now(),
        })
    }))
    .await
}

#[derive(Debug)]
struct PressureFact {
    observed: Instant,
    deadline: Instant,
    probe: Snapshot,
    core: crate::CoreNativeH2SocksSnapshot,
}
async fn wait_actual_pressure(
    probe: &Probe,
    control: &crate::CoreControl,
    deadline: Instant,
) -> io::Result<PressureFact> {
    bounded(deadline, async {
        loop {
            let p = probe.snapshot();
            require(
                !p.invalid && !p.forced_release && p.released.is_none(),
                "window observer invalid/early released",
            )?;
            let core = control
                .native_h2_socks_snapshot()
                .ok_or_else(|| fail("actual Core observation missing"))?;
            require(
                core.driver.worker_threads == 2,
                "original two-worker driver population changed",
            )?;
            let same_stream = p.client_stream.is_some() && p.client_stream == p.server_stream;
            let ready = same_stream
                && match probe.direction {
                    Direction::Upload => {
                        p.target_held
                            && p.client_pending > 0
                            && p.zero_capacity_pending("client_send")
                            && p.server_flow.as_ref().is_some_and(|f| {
                                Some(f.stream) == p.client_stream
                                    && f.available == 0
                                    && f.used == SERVER_WINDOW
                            })
                    }
                    Direction::Download => {
                        p.server_pending > 0
                            && p.zero_capacity_pending("server_send")
                            && core.relay_socket_writes_pending > 0
                            && p.client_flow.as_ref().is_some_and(|f| {
                                Some(f.stream) == p.server_stream
                                    && f.available >= 0
                                    && f.used > 0
                                    && f.used <= CLIENT_WINDOW
                                    && f.available.cast_unsigned() <= CLIENT_WINDOW
                                    && f.used + f.available.cast_unsigned() == CLIENT_WINDOW
                            })
                    }
                };
            if ready {
                return Ok(PressureFact {
                    observed: Instant::now(),
                    deadline,
                    probe: p,
                    core,
                });
            }
            // Original fixture polling/watchdog only; no replacement product
            // deadline or timer on h2 window recovery.
            tokio::time::sleep(POLL).await;
        }
    })
    .await
}

#[derive(Debug)]
struct GeneratorFact {
    peer: SocketAddr,
    reply_received: Instant,
    pressure: PressureFact,
    upload: usize,
    download: usize,
    upload_fin: Instant,
    downlink_eof: Instant,
    finished: Instant,
}
async fn window_generator(
    socks: SocketAddr,
    target: SocketAddr,
    probe: &Probe,
    control: &crate::CoreControl,
    deadline: Instant,
) -> io::Result<GeneratorFact> {
    std::pin::pin!(bounded(deadline, async {
        let mut socket = AsyncStream::connect(socks).await?;
        let peer = socket.local_addr()?;
        socket.write_all(&[5, 1, 0]).await?;
        read_exact_bytes(&mut socket, &[5, 0]).await?;
        socket.write_all(&connect_request(target, 1)).await?;
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await?;
        require(
            reply[..4] == [5, 0, 0, 1],
            "original full SOCKS success missing",
        )?;
        let reply_received = Instant::now();
        let (up, down) = sizes(probe.direction);
        let pressure = if probe.direction == Direction::Upload {
            // Original one socket remains in this owner. The controller future
            // can observe/release while its original write future is Pending.
            let stimulus = write_pattern(&mut socket, up, 0xa5);
            let release = async {
                let fact = wait_actual_pressure(probe, control, deadline).await;
                probe.release(fact.is_err());
                fact
            };
            let (written, observed) = tokio::join!(stimulus, release);
            written?;
            Some(observed?)
        } else {
            std::pin::pin!(write_pattern(&mut socket, up, 0xa5)).await?;
            // Real downstream caller now withholds all payload reads while the
            // real Core relay attempts socket writes and assigned h2 send capacity stalls.
            None
        };
        socket.shutdown().await?;
        let upload_fin = Instant::now();
        let pressure = if let Some(pressure) = pressure {
            pressure
        } else {
            let observed = wait_actual_pressure(probe, control, deadline).await;
            probe.release(observed.is_err());
            observed?
        };
        probe.consumer_read_invoked();
        std::pin::pin!(read_pattern(&mut socket, down, 0x5a)).await?;
        read_eof(&mut socket).await?;
        let downlink_eof = Instant::now();
        drop(socket);
        Ok(GeneratorFact {
            peer,
            reply_received,
            pressure,
            upload: up,
            download: down,
            upload_fin,
            downlink_eof,
            finished: Instant::now(),
        })
    }))
    .await
}

fn recovered(probe: &Snapshot, pressure: &PressureFact) -> io::Result<()> {
    require(
        !probe.invalid
            && !probe.forced_release
            && probe.client_pending == 0
            && probe.server_pending == 0,
        "original capacity wait owners not drained",
    )?;
    let release = probe
        .released
        .ok_or_else(|| fail("original pressure was never released"))?;
    require(
        release >= pressure.observed && release <= pressure.deadline,
        "window release not after exact bounded pressure observation",
    )?;
    let role = if pressure.probe.client_pending > 0
        && pressure
            .probe
            .server_flow
            .as_ref()
            .is_some_and(|f| f.used == SERVER_WINDOW)
    {
        "client_send"
    } else {
        "server_send"
    };
    let held = pressure
        .probe
        .events
        .iter()
        .filter(|event| event.role == role && event.state == "pending")
        .filter(|event| event.capacity_after == Some(0))
        .filter(|event| {
            !pressure
                .probe
                .events
                .iter()
                .any(|other| other.id == event.id && other.state != "pending")
        })
        .collect::<Vec<_>>();
    require(!held.is_empty(), "actual matching h2 Poll::Pending missing")?;
    for wait in held {
        require(
            wait.at <= pressure.observed
                && wait.last_polled <= pressure.observed
                && probe.events.iter().any(|event| {
                    event.id == wait.id
                        && event.role == wait.role
                        && event.stream == wait.stream
                        && event.state == "ready"
                        && event.at >= release
                        && event.ready_capacity.is_some_and(|capacity| capacity > 0)
                }),
            "same original h2 capacity future did not wake Ready after real consumption/credit release",
        )?;
        if role == "server_send" {
            let consumed = probe
                .consumer_read_invoked
                .ok_or_else(|| fail("actual SOCKS read invocation absent"))?;
            let credit = probe.first_credit_after_consumer.as_ref().ok_or_else(|| {
                fail("original client release_capacity did not run after SOCKS read began")
            })?;
            require(
                consumed >= release
                    && credit.invoked >= consumed
                    && credit.returned >= credit.invoked
                    && credit.succeeded
                    && credit.bytes > 0
                    && credit.stream == wait.stream
                    && credit.before.stream == wait.stream
                    && credit.after.stream == wait.stream,
                "credit source/stream/API success does not follow real caller consumption start",
            )?;
            require(
                probe.events.iter().any(|event| {
                    event.id == wait.id
                        && event.state == "ready"
                        && event.ready_capacity.is_some_and(|capacity| capacity > 0)
                        && event.at >= credit.invoked
                }),
                "same exhausted sender did not recover after original same-stream receive credit call",
            )?;
        }
    }
    require(
        probe.client_credit_errors == 0,
        "original client credit API failed",
    )?;
    require(
        !probe.events.iter().any(|event| event.state == "dropped"),
        "normal backpressure cannot classify dropped waits as recovery",
    )
}

fn run_window(direction: Direction) -> io::Result<()> {
    let probe = Probe::register(direction)?;
    let target_listener = reservation()?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    // Existing path-configurable external target fixture; the unrelated C63
    // gate registry cannot claim this unique window_probe path.
    let fixture = Fixture::start_complete_response63(target_address, probe.path())?;
    let reserved = reservation()?;
    let socks = reserved.local_addr()?;
    let json = fixture.core_config(socks, CoreAuth::NoAuth, false);
    let json = configured_window_path(&json, &probe)?;
    let network = fixture::core_platform(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(CoreH2ReplyTestGate::new(1, 1));
    let prepared = prepare_window_core(&json, &network, &calls, &gate)?;
    // Reuse the one existing Core qualification caller runtime, without a
    // connection-driver runtime/thread or a per-client launcher.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let target_listener = {
        let _entered = runtime.enter();
        AsyncListener::from_std(target_listener)?
    };
    drop(reserved);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let deadline = (Instant::now() + Duration::from_mins(3)).min(Instant::now() + IO);
    let target = runtime.spawn(window_target(
        target_listener,
        probe.clone(),
        gate.clone(),
        deadline,
    ));
    let generated = runtime.block_on(window_generator(
        socks,
        target_address,
        &probe,
        &control,
        deadline,
    ));
    if generated.is_err() {
        probe.release(true);
    }
    let target_result = runtime
        .block_on(target)
        .map_err(fail)
        .and_then(|result| result);
    if target_result.is_err() {
        probe.release(true);
    }
    let settled = if generated.is_ok() && target_result.is_ok() {
        runtime.block_on(wait_counts(&control, 1, 0, deadline))
    } else {
        Ok(())
    };
    let terminal_probe = probe.snapshot();
    probe.clear_observation_owners();
    let before_core = control.native_h2_socks_snapshot();
    let core_shutdown = Instant::now();
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    drop(runtime);
    eprintln!(
        "C55_CORE_WINDOW77|direction={direction:?}|generator={generated:?}|target={target_result:?}|settled={settled:?}|window={terminal_probe:?}|before_Core={before_core:?}|Core={report:?}|records={records:?}|server={server:?}|headers_target={:?}|observation_owners_cleared=true|bare_h2_lane=false|forced_remote_exception=false",
        gate.snapshot()
    );
    let generated = generated?;
    let target = target_result?;
    settled?;
    let report = report?;
    let server = server?;
    owners(&report, 1)?;
    server_check(&server, 1, None)?;
    recovered(&terminal_probe, &generated.pressure)?;
    assert_window_application(
        direction,
        &generated,
        &target,
        target_address,
        core_shutdown,
        deadline,
        &records,
    )?;
    let endpoint = assert_window_parent_binding(&report, &terminal_probe)?;
    let headers = gate.snapshot().headers;
    assert_window_headers(&headers, &terminal_probe)?;
    let numeric = endpoint.parent.numeric;
    assert_window_numeric(direction, &numeric, &generated)?;
    drop(TcpListener::bind(socks)?);
    drop(TcpListener::bind(target_address)?);
    require(
        calls.load(Ordering::Acquire) == 0
            && network.report().failures() == 0
            && control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|memory| memory.queue_len == 0),
        "original DNS/platform/Q2 mismatch",
    )?;
    Ok(())
}

#[test]
#[ignore = "one real Native Core stream-one original1MiB upload window: slow target, actual capacity Pending, release, exact8MiB/64KiB and all owners"]
fn native_h2_core_original_upload_window_slow_target_recovers() -> io::Result<()> {
    run_window(Direction::Upload)
}
#[test]
#[ignore = "one real Native Core stream-one original65535 local receive credit: slow SOCKS consumer, actual server capacity zero/Pending and credit recovery, exact64KiB/8MiB and all owners"]
fn native_h2_core_original_receive_window_slow_socks_consumer_recovers_with_actual_capacity_and_credit()
-> io::Result<()> {
    run_window(Direction::Download)
}

fn assert_window_application(
    direction: Direction,
    generated: &GeneratorFact,
    target: &TargetFact,
    target_address: SocketAddr,
    core_shutdown: Instant,
    deadline: Instant,
    records: &[CoreNativeH2SocksSessionRecord],
) -> io::Result<()> {
    let (up, down) = sizes(direction);
    require(
        generated.upload == up
            && generated.download == down
            && target.upload == up
            && target.download == down,
        "full independent application direction lengths changed",
    )?;
    require(
        target.listener == target_address
            && target.peer.ip().is_loopback()
            && target.accepted <= target.upload_eof
            && target.upload_eof <= target.finished
            && target.finished <= core_shutdown
            && generated.reply_received <= generated.upload_fin
            && generated.upload_fin <= generated.downlink_eof
            && generated.downlink_eof <= generated.finished
            && generated.finished <= deadline,
        "original application/EOF/owner timeline incomplete",
    )?;
    let [record] = records else {
        return Err(fail("one original Core record required"));
    };
    let r = &record.report;
    require(
        record.id == 1
            && record.peer_addr == generated.peer
            && r.result == Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed)
            && r.connect_reply == Some(SocksReplyCode::Succeeded)
            && r.counters.connect_reply_bytes == 10
            && r.close_error.is_none()
            && r.timings.cancellation_observed.is_none(),
        "Core normal result/identity/reply/close mismatch",
    )?;
    require(
        r.counters.uplink.read_bytes == up as u64
            && r.counters.uplink.committed_bytes == up as u64
            && r.counters.downlink.read_bytes == down as u64
            && r.counters.downlink.committed_bytes == down as u64
            && r.counters.pipeline_bytes == 0
            && r.counters.pipeline_committed == 0
            && r.counters.uplink.first_write_failure.is_none()
            && r.counters.downlink.first_write_failure.is_none(),
        "Core application byte/admission boundary mismatch",
    )?;
    require(
        matches!(
            r.upload_end,
            Some(AsyncH2SocksUploadEnd::MarkerAccepted { .. })
        ) && r.protocol_session_id.is_none()
            && !r.protocol_session_id_omitted
            && r.payload_progress.is_none()
            && r.exact_ack_observed.is_none()
            && r.timings.first_upload_exact_acked.is_none(),
        "stream-one END or exact-ACK N/A contract changed",
    )?;
    Ok(())
}

fn assert_window_parent_binding<'a>(
    report: &'a CoreRunReport,
    terminal_probe: &Snapshot,
) -> io::Result<&'a crate::VlessXhttpH2AsyncEndpointReport> {
    let n = report.native_h2_socks().unwrap();
    let endpoint = n.endpoint.as_ref().unwrap();
    require(
        endpoint.parent.h2_connections == 1
            && endpoint.parent.reality_authenticated_connections == 1
            && endpoint.parent.streams_opened == 1
            && endpoint.parent.request_slots_started == 1
            && endpoint.parent.request_tasks_started == 1,
        "one actual Core/Reality/H2/request population changed",
    )?;
    let observed_owner = endpoint
        .parent
        .control_frames
        .received
        .last_boundary
        .or(endpoint.parent.control_frames.io_accepted.last_boundary)
        .map(|boundary| boundary.owner_id);
    require(
        terminal_probe.client_stream == terminal_probe.server_stream
            && terminal_probe.client_stream.is_some()
            && terminal_probe.client_owner_id == observed_owner
            && observed_owner.is_some(),
        "actual original parent/window stream binding changed",
    )?;
    Ok(endpoint)
}

fn assert_window_numeric(
    direction: Direction,
    numeric: &crate::H2NumericReport,
    generated: &GeneratorFact,
) -> io::Result<()> {
    require(
        numeric.send_capacity_pending.active == 0
            && numeric.receive_credit_queue_pending.active == 0,
        "original numeric pending owners remain",
    )?;
    match direction {
        Direction::Upload => require(
            numeric.send_capacity_pending.started > 0,
            "missing original D60 send pending fact",
        )?,
        Direction::Download => require(
            numeric.receive_credit_queue_pending.started > 0
                && generated.pressure.core.relay_socket_writes_pending > 0,
            "missing original credit queue Pending and real SOCKS write backpressure",
        )?,
    }
    Ok(())
}

fn configured_window_path(json: &str, probe: &Probe) -> io::Result<String> {
    let mut value: serde_json::Value = serde_json::from_str(json).map_err(fail)?;
    require(
        value["outbound"][0]["transport"]["settings"]["path"].as_str() == Some("/xhttp/"),
        "one original XHTTP path expected",
    )?;
    value["outbound"][0]["transport"]["settings"]["path"] = serde_json::json!(probe.path());
    Ok(value.to_string())
}

fn prepare_window_core(
    json: &str,
    network: &crate::PlatformNetwork,
    calls: &Arc<AtomicUsize>,
    gate: &Arc<CoreH2ReplyTestGate>,
) -> io::Result<crate::PreparedCorePlan> {
    let prepared = fixture::prepare_core(
        parse_native_config_json(json).map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        Arc::clone(calls),
    )
    .map_err(fail)?
    .with_native_h2_reply_test_gate(Arc::clone(gate));
    Ok(prepared)
}

fn assert_window_headers(
    headers: &[crate::xhttp_h2_parent::TestResponseHeaders],
    terminal_probe: &Snapshot,
) -> io::Result<()> {
    require(
        headers.len() == 1
            && Some(headers[0].stream_id) == terminal_probe.client_stream
            && headers[0].response_path == "streaming_upload",
        "Core request/header identity does not match real window stream",
    )?;
    Ok(())
}
