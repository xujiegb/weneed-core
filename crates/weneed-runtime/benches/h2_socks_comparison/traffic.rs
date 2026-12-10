// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::common::{
    self, CAPACITY, Context, Control, IO, PhaseCommand, Profile, ROUND_LIMIT, Scenario, Shape,
    Summary, emit, fail, hash, payload,
};

const PACING: Duration = Duration::from_millis(2);
const TARGET_THINK: Duration = Duration::from_millis(250);

#[derive(Default)]
struct WriteFacts {
    operations: usize,
    chunks: usize,
    pacing_waits: usize,
    actual_pacing: Duration,
}

async fn write_application<W: AsyncWrite + Unpin>(
    socket: &mut W,
    bytes: &[u8],
    slow: bool,
    successful_bytes: &mut usize,
) -> io::Result<WriteFacts> {
    let mut facts = WriteFacts::default();
    let chunk_size = if slow { 256 } else { bytes.len().max(1) };
    for chunk in bytes.chunks(chunk_size) {
        let mut offset = 0;
        while offset < chunk.len() {
            let written = socket.write(&chunk[offset..]).await?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "application write returned zero",
                ));
            }
            offset += written;
            *successful_bytes += written;
            facts.operations += 1;
        }
        facts.chunks += 1;
        if slow {
            let started = Instant::now();
            tokio::time::sleep(PACING).await;
            facts.actual_pacing += started.elapsed();
            facts.pacing_waits += 1;
        }
    }
    Ok(facts)
}

#[derive(Default)]
struct Progress {
    step: &'static str,
    upload_complete: usize,
    download_complete: usize,
    #[cfg(feature = "experimental-h2-async")]
    socks_local: Option<SocketAddr>,
}

#[cfg(feature = "experimental-h2-async")]
impl Progress {
    fn observe_socket(&mut self, diagnostics: bool, local: SocketAddr) {
        if diagnostics {
            self.socks_local = Some(local);
        }
    }
}

fn error(context: &Context, ordinal: usize, progress: &Progress, error: &io::Error) {
    let fields = format!(
        "ordinal={ordinal}|stage={}|up_bytes={}|down_bytes={}|partial_failed_operation_bytes=unknown|detail={}",
        progress.step,
        progress.upload_complete,
        progress.download_complete,
        common::field(&error.to_string())
    );
    #[cfg(feature = "experimental-h2-async")]
    let fields = if context.config.diagnostics {
        // Captured from this actual socket before the exchange future can be
        // dropped by the existing biased cancellation branch. No inferred peer.
        let local = progress.socks_local.map_or_else(
            || "unavailable".to_owned(),
            |address| address.to_string(),
        );
        format!(
            "{fields}|socks_local={local}|io_kind={:?}|raw_os_error={:?}",
            error.kind(),
            error.raw_os_error()
        )
    } else {
        fields
    };
    emit(context, "SESSION_ERROR", &fields);
}

pub fn generator(context: &Context, control: &Control) -> io::Result<Summary> {
    let socks = context.address("socks")?;
    let target = context.address("target")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut summary = Summary { expected: context.config.sessions(), ..Summary::default() };
        let workload_started = Instant::now();
        let mut active_work_us = 0_u128;
        for wave in 0..context.config.cohort_count() {
            if context.config.scenario == Scenario::Return {
                loop {
                    if control.abort.is_cancelled() || control.drain.is_cancelled() { return Err(fail("generator phase program interrupted")); }
                    if let Some(command) = control.take_command() {
                        if !matches!(command, PhaseCommand::Cohort { index } if index == wave) { return Err(fail("out-of-order fixed cohort command")); }
                        break;
                    }
                    if workload_started.elapsed() >= ROUND_LIMIT { return Err(fail("generator fixed round watchdog")); }
                    tokio::time::sleep(common::POLL).await;
                }
            }
            let (first_ordinal, concurrency) = context.config.cohort(wave);
            let cohort_started = Instant::now();
            let completed_before = summary.completed;
            let joined_before = summary.joined;
            if context.config.scenario == Scenario::Return {
                emit(context, "COHORT_BEGIN", &format!("index={wave}|first_ordinal={first_ordinal}|concurrency={concurrency}|expected={concurrency}"));
            }
            if control.abort.is_cancelled() {
                break;
            }
            let barrier = Arc::new(Barrier::new(concurrency));
            let mut tasks = JoinSet::new();
            for index in 0..concurrency {
                let context = context.clone();
                let cancellation = control.abort.clone();
                let barrier = Arc::clone(&barrier);
                let ordinal = first_ordinal + index;
                tasks.spawn(async move {
                    let mut progress = Progress::default();
                    let result = tokio::select! {
                        biased;
                        () = cancellation.cancelled() => Err(fail("generator aborted")),
                        result = tokio::time::timeout(IO, exchange(&context, ordinal, socks, target, barrier, &mut progress)) => result.map_err(fail).and_then(std::convert::identity),
                    };
                    if let Err(failure) = &result { error(&context, ordinal, &progress, failure); }
                    result
                });
                summary.accepted += 1;
            }
            while let Some(result) = tasks.join_next().await {
                summary.joined += 1;
                if result.is_ok_and(|value| value.is_ok()) {
                    summary.completed += 1;
                    summary.up_bytes += context.config.payload;
                    summary.down_bytes += context.config.download;
                } else {
                    summary.failed += 1;
                    // Wake remaining cohort waits after the first terminal failure.
                    control.abort.cancel();
                }
            }
            let elapsed_us = cohort_started.elapsed().as_micros();
            active_work_us += elapsed_us;
            if context.config.scenario == Scenario::Return {
                let completed = summary.completed - completed_before;
                let joined = summary.joined - joined_before;
                control.complete_command();
                emit(context, "COHORT", &format!("index={wave}|first_ordinal={first_ordinal}|concurrency={concurrency}|completed={completed}|joined={joined}|cumulative_completed={}|clean={}|elapsed_us={elapsed_us}|time_origin=cohort_spawn_start|boundary=all_cohort_tasks_joined|up_bytes={}|down_bytes={}",
                    summary.completed, completed == concurrency && joined == concurrency && summary.failed == 0,
                    completed * context.config.payload, completed * context.config.download));
            }
        }
        summary.data_valid = Some(summary.completed == summary.expected && summary.failed == 0);
        summary.clean = summary.data_valid == Some(true) && summary.joined == summary.accepted;
        emit(context, "WORKLOAD", &format!(
            "time_origin={}|boundary=all_wave_tasks_joined|elapsed_us={}|waves={}|completed={}|up_bytes={}|down_bytes={}|active_work_us={active_work_us}|phase_waits_included={}",
            if context.config.scenario == Scenario::Return { "generator_program_start_including_phase_waits" } else { "generator_before_first_wave_spawn" },
            workload_started.elapsed().as_micros(), context.config.cohort_count(),
            summary.completed, summary.up_bytes, summary.down_bytes, context.config.scenario == Scenario::Return,
        ));
        Ok(summary)
    })
}

fn socks_connect_request(target: SocketAddr) -> io::Result<Vec<u8>> {
    let SocketAddr::V4(target) = target else {
        return Err(fail("IPv4 target required"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    Ok(request)
}

async fn write_connect_request(
    socket: &mut TcpStream,
    request: &[u8],
    prefix: usize,
    progress: &mut Progress,
) -> io::Result<(usize, usize)> {
    let mut request_written = 0;
    let mut connect_write_operations = 0;
    let mut prefix_write_operations = 0;
    while request_written < request.len() {
        let written = socket.write(&request[request_written..]).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "CONNECT/prefix write returned zero",
            ));
        }
        connect_write_operations += 1;
        // Count only successful socket writes intersecting application bytes.
        // CONNECT header bytes never contribute to application byte totals.
        if request_written + written > 10 && prefix != 0 {
            prefix_write_operations += 1;
        }
        request_written += written;
        progress.upload_complete = request_written.saturating_sub(10).min(prefix);
    }
    Ok((connect_write_operations, prefix_write_operations))
}

async fn exchange(
    context: &Context,
    ordinal: usize,
    socks: SocketAddr,
    target: SocketAddr,
    barrier: Arc<Barrier>,
    progress: &mut Progress,
) -> io::Result<()> {
    let started = Instant::now();
    // Release concurrent attempts before product admission. Waiting for every
    // SOCKS success here would deadlock a cohort larger than XMUX's live cap.
    progress.step = "cohort_ready";
    barrier.wait().await;
    progress.step = "socks_tcp_connect";
    let mut socket = TcpStream::connect(socks).await?;
    let local = socket.local_addr()?;
    #[cfg(feature = "experimental-h2-async")]
    progress.observe_socket(context.config.diagnostics, local);
    socket.set_nodelay(true)?;
    progress.step = "socks_method";
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(fail("NoAuth method rejected"));
    }
    let mut request = socks_connect_request(target)?;
    let upload = payload(ordinal, context.config.payload);
    let shape = context.config.shape(ordinal);
    let prefix = if context.config.profile == Profile::Churn {
        upload.len().min(256)
    } else {
        0
    };
    let mut first_offer = None;
    if prefix != 0 {
        request.extend_from_slice(&upload[..prefix]);
        first_offer = Some(Instant::now());
    }
    progress.step = "socks_connect_reply";
    let (connect_write_operations, prefix_write_operations) =
        write_connect_request(&mut socket, &request, prefix, progress).await?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(fail("SOCKS CONNECT not successful IPv4"));
    }
    let socks_us = started.elapsed().as_micros();
    let application = Instant::now();
    let first_offer = first_offer.unwrap_or(application);
    progress.step = "upload";
    let writes = write_application(
        &mut socket,
        &upload[prefix..],
        shape.slow_upload(),
        &mut progress.upload_complete,
    )
    .await?;
    let upload_us = application.elapsed().as_micros();
    let streaming = context.config.mode != "packet-up";
    if streaming {
        progress.step = "streaming_socks_shutdown_write";
        socket.shutdown().await?;
    }
    let mut download = vec![0; context.config.download];
    progress.step = "first_response_byte";
    socket.read_exact(&mut download[..1]).await?;
    progress.download_complete = 1;
    let first_us = application.elapsed().as_micros();
    progress.step = "remaining_response";
    socket.read_exact(&mut download[1..]).await?;
    progress.download_complete = download.len();
    if download != payload(ordinal, context.config.download) {
        return Err(fail("response content/order mismatch"));
    }
    let all_us = application.elapsed().as_micros();
    let first_offer_to_confirm_us = first_offer.elapsed().as_micros();
    progress.step = "socks_read_eof";
    let mut extra = [0; 1];
    if socket.read(&mut extra).await? != 0 {
        return Err(fail("unexpected trailing response byte"));
    }
    let eof_us = application.elapsed().as_micros();
    if !streaming {
        socket.shutdown().await?;
    }
    emit(
        context,
        "SESSION",
        &format!(
            "ordinal={ordinal}|wave={}|socks_local={local}|up_bytes={}|down_bytes={}|payload_hash={}|dl_hash={}|data_valid=true|socks_success_us={socks_us}|upload_socket_write_us={upload_us}|first_confirm_us={first_us}|all_confirm_us={all_us}|time_origin=generator_exchange_start_before_cohort_barrier|confirm_origin=post_socks_success_application_start|first_confirm_boundary=generator_first_response_byte|all_confirm_boundary=generator_validated_complete_target_response|socket_write_boundary=local_socket_acceptance_not_target_consumption|socks_eof=true|eof_us={eof_us}|streaming_upload_shutdown={streaming}|packet_ack_latency=not_observed|socket_owner_dropped_on_return=true|shape={}|pipeline_prefix_offered={prefix}|first_application_offer_us={}|application_start_us={}|first_offer_to_confirm_us={first_offer_to_confirm_us}|application_write_operations={}|post_success_application_write_operations={}|connect_prefix_write_operations={connect_write_operations}|prefix_application_write_operations={prefix_write_operations}|application_chunks={}|upload_pacing_waits={}|upload_planned_pacing_us={}|upload_actual_pacing_us={}",
            context.config.wave_of(ordinal),
            upload.len(),
            download.len(),
            hash(&upload),
            hash(&download),
            shape.as_str(),
            first_offer.saturating_duration_since(started).as_micros(),
            application.saturating_duration_since(started).as_micros(),
            writes.operations + prefix_write_operations,
            writes.operations,
            writes.chunks,
            writes.pacing_waits,
            writes.pacing_waits as u128 * PACING.as_micros(),
            writes.actual_pacing.as_micros(),
        ),
    );
    Ok(())
}

pub fn target(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<String, String>>,
) -> io::Result<Summary> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        ready.send(Ok(format!("address={}", listener.local_addr()?))).map_err(fail)?;
        let deadline = tokio::time::Instant::now() + ROUND_LIMIT;
        let mut tasks = JoinSet::new();
        let mut summary = Summary { expected: context.config.sessions(), ..Summary::default() };
        let mut sequences = BTreeSet::new();
        let mut pending_checkpoint: Option<(usize, usize, Instant)> = None;
        let mut next_checkpoint = 0;
        while summary.accepted < summary.expected || (context.config.scenario != Scenario::Ordinary && !control.drain.is_cancelled()) {
            if context.config.scenario != Scenario::Ordinary && pending_checkpoint.is_none()
                && let Some(command) = control.take_command()
            {
                    match command {
                        PhaseCommand::Checkpoint { id, completed } if id == next_checkpoint => {
                            pending_checkpoint = Some((id, completed, Instant::now())); next_checkpoint += 1;
                        }
                        _ => { emit(context, "ERROR", "stage=target_checkpoint|detail=invalid_command_order"); control.abort.cancel(); break; }
                    }
            }
            if let Some((id, expected, started)) = pending_checkpoint {
                let clean = summary.accepted == expected && summary.completed == expected
                    && summary.joined == expected && summary.failed == 0 && tasks.is_empty();
                if clean || started.elapsed() >= Duration::from_secs(8) || summary.failed != 0 {
                    control.complete_command(); pending_checkpoint = None;
                    emit(context, "CHECKPOINT", &format!("id={id}|expected_completed={expected}|clean={clean}|accepted={}|completed={}|joined={}|active={}|pending=0|failed={}|observation_us={}|live_target_listener=true|semantics=actual_target_tasks_joined_and_tcp_eof", summary.accepted, summary.completed, summary.joined, tasks.len(), summary.failed, started.elapsed().as_micros()));
                    if !clean { control.abort.cancel(); break; }
                }
            }
            let socket = tokio::select! {
                biased;
                () = control.abort.cancelled() => break,
                () = control.drain.cancelled() => break,
                () = tokio::time::sleep_until(deadline) => break,
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(result) = result { collect_target(context, &mut summary, &mut sequences, result); }
                    continue;
                }
                () = tokio::time::sleep(common::POLL), if context.config.scenario != Scenario::Ordinary => continue,
                accepted = listener.accept(), if tasks.len() < CAPACITY && summary.accepted < summary.expected => accepted?.0,
            };
            summary.accepted += 1;
            let context = context.clone();
            let cancellation = control.abort.clone();
            tasks.spawn(async move {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => Err(fail("target aborted")),
                    result = tokio::time::timeout(IO, target_exchange(&context, socket)) => result.map_err(fail).and_then(std::convert::identity),
                }
            });
        }
        drop(listener);
        while let Some(result) = tasks.join_next().await {
            collect_target(context, &mut summary, &mut sequences, result);
        }
        summary.data_valid = Some(summary.completed == summary.expected && summary.failed == 0);
        summary.clean = summary.data_valid == Some(true) && summary.joined == summary.accepted && !control.abort.is_cancelled();
        Ok(summary)
    })
}

fn collect_target(
    context: &Context,
    summary: &mut Summary,
    sequences: &mut BTreeSet<usize>,
    result: Result<io::Result<usize>, tokio::task::JoinError>,
) {
    summary.joined += 1;
    match result {
        Ok(Ok(ordinal)) if ordinal < summary.expected && sequences.insert(ordinal) => {
            summary.completed += 1;
            summary.up_bytes += context.config.payload;
            summary.down_bytes += context.config.download;
        }
        result => {
            emit(
                context,
                "SESSION_ERROR",
                &format!(
                    "stage=target_join|detail={}",
                    common::field(&format!("{result:?}"))
                ),
            );
            summary.failed += 1;
        }
    }
}

async fn target_exchange(context: &Context, mut socket: TcpStream) -> io::Result<usize> {
    let started = Instant::now();
    let mut request = vec![0; context.config.payload];
    socket.read_exact(&mut request).await?;
    let ordinal = usize::try_from(u64::from_be_bytes(
        request[..8].try_into().expect("eight identity bytes"),
    ))
    .map_err(fail)?;
    if ordinal >= context.config.sessions() || request != payload(ordinal, request.len()) {
        return Err(fail("target upload identity/content/order mismatch"));
    }
    let response = payload(ordinal, context.config.download);
    let shape = context.config.shape(ordinal);
    let think_started = Instant::now();
    if shape == Shape::TargetThink {
        tokio::time::sleep(TARGET_THINK).await;
    }
    let actual_think = if shape == Shape::TargetThink {
        think_started.elapsed()
    } else {
        Duration::ZERO
    };
    let mut response_bytes = 0;
    let writes = write_application(
        &mut socket,
        &response,
        shape.slow_download(),
        &mut response_bytes,
    )
    .await?;
    let response_us = started.elapsed().as_micros();
    socket.shutdown().await?;
    let mut tail = [0; 1];
    if socket.read(&mut tail).await? != 0 {
        return Err(fail("target received trailing upload data"));
    }
    let eof_us = started.elapsed().as_micros();
    emit(
        context,
        "SESSION",
        &format!(
            "ordinal={ordinal}|wave={}|up_bytes={}|down_bytes={}|payload_hash={}|dl_hash={}|data_valid=true|target_eof=true|time_origin=target_exchange_start_after_accept|target_eof_us={eof_us}|response_written_us={response_us}|response_write_boundary=local_socket_acceptance_not_generator_consumption|eof_contract=response_then_target_read_eof|packet_ack_latency=not_applicable_at_target|socket_owner_dropped_on_return=true|shape={}|application_write_operations={}|application_chunks={}|download_pacing_waits={}|download_planned_pacing_us={}|download_actual_pacing_us={}|target_think_planned_us={}|target_think_actual_us={}",
            context.config.wave_of(ordinal),
            request.len(),
            response.len(),
            hash(&request),
            hash(&response),
            shape.as_str(),
            writes.operations,
            writes.chunks,
            writes.pacing_waits,
            writes.pacing_waits as u128 * PACING.as_micros(),
            writes.actual_pacing.as_micros(),
            if shape == Shape::TargetThink {
                TARGET_THINK.as_micros()
            } else {
                0
            },
            actual_think.as_micros(),
        ),
    );
    Ok(ordinal)
}
