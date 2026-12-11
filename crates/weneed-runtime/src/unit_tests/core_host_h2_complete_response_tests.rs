// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One diagnostic real Native Core. It is not the unmodified P01 mixed run.
use super::*;
use crate::core_h2_complete_probe::{Probe, Registration};
use crate::socks_h2_async_session::AsyncH2SocksUploadEnd;

const SIZE: usize = 4096;
const CHUNK: usize = 256;
const PACING: Duration = Duration::from_millis(2);

fn p01_slow_upload_payload() -> Vec<u8> {
    // Same bounded ordinal1 pattern as the P01 mixed slow-upload shape.
    let identity = 1u64.to_be_bytes();
    let mut payload = vec![0; SIZE];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = identity[index % identity.len()] ^ u8::try_from(index % 251).unwrap();
    }
    payload[..8].copy_from_slice(&identity);
    payload
}
#[derive(Clone, Debug)]
struct Pace {
    chunk: usize,
    bytes: usize,
    began: Instant,
    ended: Instant,
}
#[derive(Clone, Debug)]
struct Exchange {
    peer: SocketAddr,
    started: Instant,
    deadline: Instant,
    reply: [u8; 10],
    reply_received: Instant,
    upload: Vec<u8>,
    download: Vec<u8>,
    write_operations: usize,
    pacing: Vec<Pace>,
    upload_last_write: Instant,
    fin_ready: Instant,
    download_complete: Instant,
    downlink_eof: Instant,
    fin_released: Instant,
    fin_invoked: Instant,
    fin_returned: Instant,
    finished: Instant,
}
async fn complete_target(
    listener: AsyncListener,
    gate: Arc<CoreH2ReplyTestGate>,
    log: Arc<Targets>,
    pair_deadline: Instant,
) -> io::Result<()> {
    let deadline = pair_deadline.min(Instant::now() + IO);
    let result = bounded(deadline, async {
        let address = listener.local_addr()?;
        let (mut socket, peer) = listener.accept().await?;
        let accepted = Instant::now();
        log.update(1, |r| {
            r.listener = Some(address);
            r.peer = Some(peer);
            r.accepted = Some(accepted);
        });
        gate.target_accepted(address, peer, accepted);
        let expected = p01_slow_upload_payload();
        let mut input = vec![0; SIZE];
        socket.read_exact(&mut input).await?;
        log.update(1, |r| r.input = input.clone());
        require(input == expected, "target full P01 upload changed")?;
        // Original known-length target behavior: respond now, without waiting
        // for generator FIN or for any witness/diagnostic gate.
        socket.write_all(&expected).await?;
        log.update(1, |r| {
            r.output = expected;
            r.initial_confirmed = Some(Instant::now());
            r.shutdown_invoked = Some(Instant::now());
        });
        socket.shutdown().await?;
        log.update(1, |r| r.shutdown_returned = Some(Instant::now()));
        read_eof(&mut socket).await?;
        log.update(1, |r| r.eof = Some(Instant::now()));
        drop(socket);
        drop(listener);
        Ok(())
    })
    .await;
    log.update(1, |r| {
        r.error = result.as_ref().err().map(ToString::to_string);
        r.finished = Some(Instant::now());
    });
    result
}
async fn complete_generator(
    socks: SocketAddr,
    target: SocketAddr,
    log: &Targets,
    deadline: Instant,
) -> io::Result<Exchange> {
    bounded(deadline, async {
        let started = Instant::now();
        let mut socket = AsyncStream::connect(socks).await?;
        let peer = socket.local_addr()?;
        socket.set_nodelay(true)?;
        socket.write_all(&[5, 1, 0]).await?;
        read_exact_bytes(&mut socket, &[5, 0]).await?;
        socket.write_all(&connect_request(target, 1)).await?;
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await?;
        require(reply[..4] == [5, 0, 0, 1], "full SOCKS success missing")?;
        let reply_received = Instant::now();
        let upload = p01_slow_upload_payload();
        let mut pacing = Vec::with_capacity(SIZE / CHUNK);
        let mut write_operations = 0;
        let mut upload_last_write = Instant::now();
        for (index, chunk) in upload.chunks(CHUNK).enumerate() {
            let mut offset = 0;
            while offset < chunk.len() {
                let count = socket.write(&chunk[offset..]).await?;
                require(count != 0, "generator write-zero")?;
                offset += count;
                write_operations += 1;
                upload_last_write = Instant::now();
            }
            let began = Instant::now();
            tokio::time::sleep(PACING).await;
            let ended = Instant::now();
            pacing.push(Pace {
                chunk: index,
                bytes: chunk.len(),
                began,
                ended,
            });
        }
        // This is the only workload ordering change: the ordinary final2ms
        // timer already ran, but the fixture deliberately withholds TCP FIN.
        let fin_ready = Instant::now();
        let mut download = vec![0; SIZE];
        socket.read_exact(&mut download).await?;
        let download_complete = Instant::now();
        require(download == upload, "generator exact full response changed")?;
        read_eof(&mut socket).await?;
        let downlink_eof = Instant::now();
        // No endpoint/target abort is used. The original server must already
        // have completed its known-length response and target connection.
        log.completed(1, deadline).await?;
        let fin_released = Instant::now();
        let fin_invoked = Instant::now();
        socket.shutdown().await?;
        let fin_returned = Instant::now();
        drop(socket);
        Ok(Exchange {
            peer,
            started,
            deadline,
            reply,
            reply_received,
            upload,
            download,
            write_operations,
            pacing,
            upload_last_write,
            fin_ready,
            download_complete,
            downlink_eof,
            fin_released,
            fin_invoked,
            fin_returned,
            finished: Instant::now(),
        })
    })
    .await
}

#[test]
#[ignore = "one real Native Core stream-one: accepted DATA EOS + actual h2 NO_ERROR consumed before diagnostic generator FIN; not normal P01 timing"]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original real Core, fixture, witness and failure cleanup evidence together"
)]
fn native_h2_core_complete_response_then_no_error_before_fixture_fin() -> io::Result<()> {
    let registration = Registration::new();
    let probe: Arc<Probe> = registration.probe.clone();
    let target_listener = reservation()?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let fixture = Fixture::start_complete_response63(target_address, registration.path())?;
    let reserved = reservation()?;
    let socks = reserved.local_addr()?;
    let json = fixture.core_config(socks, CoreAuth::NoAuth, false);
    let mut value: serde_json::Value = serde_json::from_str(&json).map_err(fail)?;
    require(
        value["outbound"][0]["transport"]["settings"]["path"].as_str() == Some("/xhttp/"),
        "one original configured XHTTP path required",
    )?;
    value["outbound"][0]["transport"]["settings"]["path"] = serde_json::json!(registration.path());
    let json = value.to_string();
    let calls = Arc::new(AtomicUsize::new(0));
    let network = fixture::core_platform(false);
    let gate = Arc::new(CoreH2ReplyTestGate::new(1, 1));
    let prepared = fixture::prepare_core(
        parse_native_config_json(&json).map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        calls.clone(),
    )
    .map_err(fail)?
    .with_native_h2_reply_test_gate(gate.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Convert this unique original listener exactly once. Core start/shutdown
    // occur outside runtime.enter and no socket is cloned across reactors.
    let target_listener = {
        let _entered = runtime.enter();
        AsyncListener::from_std(target_listener)?
    };
    drop(reserved);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let pair_deadline = Instant::now() + Duration::from_mins(3);
    let generator_deadline = pair_deadline.min(Instant::now() + IO);
    probe.arm(generator_deadline);
    let log = Arc::new(Targets::new(1));
    let target_task = runtime.spawn(complete_target(
        target_listener,
        gate.clone(),
        log.clone(),
        pair_deadline,
    ));
    let generated = runtime.block_on(complete_generator(
        socks,
        target_address,
        &log,
        generator_deadline,
    ));
    if generated.is_err() {
        probe.release_for_cleanup();
    }
    let target_result = runtime
        .block_on(target_task)
        .map_err(fail)
        .and_then(|result| result);
    if target_result.is_err() {
        probe.release_for_cleanup();
    }
    let settled = if generated.is_ok() && target_result.is_ok() {
        runtime.block_on(wait_counts(&control, 1, 0, generator_deadline))
    } else {
        Ok(())
    };
    if settled.is_err() {
        probe.release_for_cleanup();
    }
    let targets = log.snapshot();
    let before_core = control.native_h2_socks_snapshot();
    let core_shutdown = Instant::now();
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    drop(runtime);
    let probe_snapshot = probe.snapshot();
    let gate_snapshot = gate.snapshot();
    eprintln!(
        "H2_CORE63_RAW|mode=stream-one|execution=NativeH2|generator={generated:?}|target={target_result:?}|targets={targets:?}|settled={settled:?}|before_Core={before_core:?}|Core_shutdown={core_shutdown:?}|Core={report:?}|records={records:?}|server={server:?}|reset_gate={probe_snapshot:?}|headers_target_gate={gate_snapshot:?}|fixture_FIN_hold=true|remote_abort_exception=false|replaces_original_P01=false"
    );
    let generated = generated?;
    target_result?;
    settled?;
    let report = report?;
    owners(&report, 1)?;
    let reset = probe.verify()?;
    require(
        reset.deadline == Some(generated.deadline)
            && reset
                .body_released
                .is_some_and(|released| released <= generated.downlink_eof),
        "original h2 reset was not processed before generator EOF under the fixed fixture deadline",
    )?;
    require(
        generated.pacing.len() == 16
            && generated.pacing.iter().enumerate().all(|(index, p)| {
                p.chunk == index && p.bytes == 256 && p.ended >= p.began + PACING
            })
            && generated.write_operations >= 16
            && generated.pacing.last().is_some_and(|p| {
                p.began >= generated.upload_last_write && p.ended <= generated.fin_ready
            }),
        "original sixteen256B chunks or final2ms pacing lost",
    )?;
    require(
        generated.upload.len() == SIZE
            && generated.download == generated.upload
            && generated.reply[..4] == [5, 0, 0, 1]
            && generated.started <= generated.reply_received
            && generated.reply_received <= generated.upload_last_write
            && generated.fin_ready <= generated.download_complete
            && generated.download_complete <= generated.downlink_eof
            && generated.downlink_eof <= generated.fin_released
            && generated.fin_released <= generated.fin_invoked
            && generated.fin_invoked <= generated.fin_returned
            && generated.finished <= generated.deadline,
        "generator data/FIN held ordering changed",
    )?;
    let [target] = targets.as_slice() else {
        return Err(fail("one actual target required"));
    };
    require(
        target.input == generated.upload
            && target.output == generated.download
            && target.listener == Some(target_address)
            && target.peer.is_some()
            && target.error.is_none()
            && target
                .shutdown_returned
                .zip(target.eof)
                .is_some_and(|(close, eof)| close <= eof)
            && target.eof.is_some_and(|eof| eof <= generated.fin_invoked)
            && target
                .finished
                .is_some_and(|at| at <= core_shutdown && at <= generated.deadline),
        "target did not naturally finish its complete known-length response before generator FIN/Core shutdown",
    )?;
    let [record] = records.as_slice() else {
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
        "original Core normal result/reply/close changed",
    )?;
    require(
        r.counters.uplink.read_bytes == SIZE as u64
            && r.counters.uplink.committed_bytes == SIZE as u64
            && r.counters.downlink.read_bytes == SIZE as u64
            && r.counters.downlink.committed_bytes == SIZE as u64
            && r.counters.pipeline_bytes == 0
            && r.counters.pipeline_committed == 0
            && r.counters.uplink.first_write_failure.is_none()
            && r.counters.downlink.first_write_failure.is_none(),
        "Core directional data or failure accounting changed",
    )?;
    let Some(AsyncH2SocksUploadEnd::MarkerAccepted { after_admission }) = r.upload_end else {
        return Err(fail("original upload End was not actually admitted"));
    };
    let up_eof = record.admitted_at
        + r.timings
            .upload_eof
            .ok_or_else(|| fail("original upload EOF missing"))?;
    let down_eof = record.admitted_at
        + r.timings
            .downlink_eof
            .ok_or_else(|| fail("original downlink EOF missing"))?;
    require(
        down_eof <= generated.downlink_eof
            && up_eof >= generated.fin_invoked
            && down_eof <= up_eof
            && record.admitted_at + after_admission >= up_eof
            && record.admitted_at
                + r.timings
                    .close_finished
                    .ok_or_else(|| fail("original Close missing"))?
                <= core_shutdown,
        "original downlink/FIN/End/session completion order changed",
    )?;
    require(
        r.protocol_session_id.is_none()
            && !r.protocol_session_id_omitted
            && r.payload_progress.is_none()
            && r.exact_ack_observed.is_none()
            && r.timings.first_upload_exact_acked.is_none(),
        "stream-one acquired invented Packet/protocol identity",
    )?;
    let native = report.native_h2_socks().unwrap();
    let endpoint = native
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("endpoint report absent"))?;
    require(
        native.snapshot.cancelled == 0
            && native.snapshot.session_errors == 0
            && native.endpoint_counters.stream_upload_markers == 1
            && native.endpoint_counters.sessions_started == 1
            && native.endpoint_counters.sessions_finished == 1
            && endpoint.parent.h2_connections == 1
            && endpoint.parent.reality_authenticated_connections == 1
            && endpoint.parent.streams_opened == 1
            && endpoint.parent.request_slots_started == 1
            && endpoint.parent.request_tasks_started == 1,
        "original actual Core/physical/request population changed",
    )?;
    let completion = endpoint.parent.control_frames.response_completion;
    require(
        completion.preserved_complete_no_error == 1
            && completion.rejected_no_error == 0
            && completion.invalid_observations == 0
            && completion.unavailable_bindings == 0
            && completion.witnesses_bound == 1
            && completion.witnesses_dropped == 1
            && completion.active_witnesses == 0
            && completion.open_guards_started == 1
            && completion.open_guards_finished == 1
            && completion.active_open_guards == 0,
        "completed-response witness was not genuinely used and returned once",
    )?;
    let proof = completion
        .last_complete
        .ok_or_else(|| fail("strict completion fact missing"))?;
    let raw = endpoint
        .parent
        .control_frames
        .received
        .last_rst
        .ok_or_else(|| fail("original received RST missing"))?;
    let [header] = gate_snapshot.headers.as_slice() else {
        return Err(fail("one original response HEADERS receipt required"));
    };
    let mut vless_response = Vec::new();
    weneed_vless_wire::encode_response(
        &mut vless_response,
        &weneed_vless_wire::HeaderAddons::default(),
    )
    .map_err(fail)?;
    require(
        !gate_snapshot.invalid
            && gate_snapshot.ready_at.is_some()
            && gate_snapshot
                .target
                .as_ref()
                .is_some_and(|(listener, peer, _)| {
                    *listener == target_address && Some(*peer) == target.peer
                })
            && header.response_path == "streaming_upload"
            && header.status == 200
            && header.parent_identity != 0
            && header.stream_id == proof.stream_id
            && reset.body_stream == Some(proof.stream_id)
            && reset.reset_stream == Some(proof.stream_id),
        "target, original HTTP response and h2 reset identities differ",
    )?;
    require(
        proof.request_registration_id != 0
            && proof.connection_id == raw.connection_id
            && proof.owner_id == raw.owner_id
            && proof.stream_id == raw.stream_id
            && proof.rst_observation_sequence == raw.sequence
            && proof.reset_order > proof.eos_order
            && proof.data_frames >= 2
            && proof.data_bytes == (SIZE + vless_response.len()) as u64
            && proof.eos_payload_bytes == 0
            && raw.frame_type == 3
            && raw.error_code == 0
            && endpoint.parent.control_frames.received.complete_rst_frames == 1,
        "actual accepted DATA EOS and later same-stream remote NO_ERROR were not proved",
    )?;
    server_check(&server?, 1, None)?;
    require(
        calls.load(Ordering::Acquire) == 0
            && network.report().failures() == 0
            && control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|m| m.queue_len == 0),
        "DNS/platform/Q2 owner mismatch",
    )?;
    drop(TcpListener::bind(socks)?);
    drop(TcpListener::bind(target_address)?);
    eprintln!(
        "H2_CORE63_PASS|Core=1|SOCKS=1|target=1|upload=4096|download=4096|chunks=16|pacing_ms=2|last_chunk_paced=true|actual_h2_reset_gate=true|strict_completion_witness_used=1|original_End_marker_admitted=true|all_original_owners_joined=true|diagnostic_FIN_order_only=true"
    );
    Ok(())
}
