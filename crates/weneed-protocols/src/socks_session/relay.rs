// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
use super::packet_eof_test_hooks;
use super::relay_io::{RelayClientIo, retry_io};
use super::reply_abort::{
    InitialPayloadControl, PacketEofJoin, PacketUploadCompletion, RelayAbort, SyncRelayPolicyState,
    write_initial_payload,
};
use super::session::{SocksFrontendCompletion, SocksRelayIoStage};
use super::{
    SocksRelayDirection, SocksRelayOperation, SocksSessionError, SocksSessionTermination,
};
#[cfg(feature = "experimental-h1-async-client")]
use crate::h1_client_diagnostics::{H1SyncRelayFlags, H1SyncRelayPosition, SyncRelayObservation};
use crate::{EstablishedTcpAbortHandle, EstablishedTcpReadHalf, EstablishedTcpWriteHalf};

pub(super) const RELAY_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDirectionOutcome {
    Eof,
    /// The opposite packet-up EOF owner is completing the whole-session Close.
    PacketClosed {
        observed_read_error: Option<io::ErrorKind>,
    },
    Cancelled,
    /// This exact I/O return selected the same caller's cancellation. Keep its
    /// original direction/operation/kind separately from the terminal category.
    CancelledIo {
        direction: SocksRelayDirection,
        operation: SocksRelayOperation,
        kind: io::ErrorKind,
    },
    Aborted,
    Failed(SocksSessionError),
    Panicked(SocksRelayDirection),
}

#[derive(Default)]
pub struct SocksRelayDirectionProgress {
    pub read_bytes: u64,
    pub committed_bytes: u64,
}

#[derive(Default)]
pub struct SocksRelayProgress {
    // The socket counters below start after the frontend prefix handoff.
    pub pipeline_committed: usize,
    pub uplink: SocksRelayDirectionProgress,
    pub downlink: SocksRelayDirectionProgress,
}

#[cfg(feature = "transport-xhttp")]
pub fn relay_xhttp_tcp(
    client: TcpStream,
    session: crate::EstablishedTcpSession,
    initial_payload: Vec<u8>,
    poll_interval: Duration,
    cancellation: &CancellationToken,
) -> (Result<SocksSessionTermination, SocksSessionError>, SocksRelayProgress) {
    // The native frontend releases its socket after committing the reply.
    // The existing synchronous relay now owns both directions and their joins.
    #[cfg(not(windows))]
    if let Err(error) = client.set_nonblocking(false) {
        let error = SocksSessionError::RelaySocketControl {
            failure: crate::SocksFrontendSocketFailure {
                operation: crate::SocksFrontendSocketOperation::RestoreBlocking,
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
            },
        };
        return (Err(error), SocksRelayProgress::default());
    }
    let mut completion = SocksFrontendCompletion::default();
    #[cfg(feature = "experimental-h1-async-client")]
    completion.capture_session(&session);
    let (reader, writer, abort, _) = session.into_parts();
    let result = relay_tcp(
        client,
        reader,
        writer,
        abort,
        initial_payload,
        poll_interval,
        cancellation,
        &mut completion,
        None,
    );
    (result, std::mem::take(&mut completion.relay_progress))
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "The optional bounded observer stays separate from relay resources"
)]
pub(super) fn relay_tcp(
    client: TcpStream,
    target_reader: EstablishedTcpReadHalf,
    mut target_writer: EstablishedTcpWriteHalf,
    target_abort: EstablishedTcpAbortHandle,
    initial_payload: Vec<u8>,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    completion: &mut SocksFrontendCompletion,
    policy: Option<Arc<SyncRelayPolicyState>>,
) -> Result<SocksSessionTermination, SocksSessionError> {
    #[cfg(feature = "experimental-h1-async-client")]
    let sync_relay = completion.sync_relay_context.as_ref().map(|context| {
        SyncRelayObservation::new(
            Arc::clone(context),
            client.peer_addr().ok(),
            client.local_addr().ok(),
            initial_payload.len(),
        )
    });
    let Some(client) = RelayClientIo::prepare(client, cancellation)? else {
        return Ok(SocksSessionTermination::Cancelled);
    };
    let client_writer = client.try_clone().map_err(|error| {
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observation) = &sync_relay {
            observation.io_error(
                H1SyncRelayPosition {
                    stage: "clone_client_writer",
                    direction: Some(SocksRelayDirection::Downlink),
                    offered: None,
                    committed: None,
                },
                &error,
                H1SyncRelayFlags {
                    caller_cancelled: cancellation.is_cancelled(),
                    ..H1SyncRelayFlags::default()
                },
            );
        }
        SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Clone,
            kind: error.kind(),
        }
    })?;
    let packet_mode = target_writer.closes_whole_session();
    let abort = Arc::new(RelayAbort {
        first_io: OnceLock::new(),
        aborted: AtomicBool::new(false),
        packet_write_closing: AtomicBool::new(false),
        client: client.socket().try_clone().map_err(|error| {
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observation) = &sync_relay {
                observation.io_error(
                    H1SyncRelayPosition {
                        stage: "clone_client_abort",
                        direction: Some(SocksRelayDirection::Downlink),
                        offered: None,
                        committed: None,
                    },
                    &error,
                    H1SyncRelayFlags {
                        caller_cancelled: cancellation.is_cancelled(),
                        ..H1SyncRelayFlags::default()
                    },
                );
            }
            SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Downlink,
                operation: SocksRelayOperation::Clone,
                kind: error.kind(),
            }
        })?,
        target: Some(target_abort),
        packet_eof: packet_mode.then(PacketEofJoin::new),
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        packet_probe: if packet_mode {
            client
                .socket()
                .peer_addr()
                .ok()
                .and_then(packet_eof_test_hooks::find)
        } else {
            None
        },
        #[cfg(feature = "experimental-h1-async-client")]
        sync_relay,
        policy,
    });

    let effective_poll_interval = if abort.policy.is_some() {
        poll_interval.min(Duration::from_millis(50))
    } else {
        poll_interval
    };
    // Configure SO_RCVTIMEO / SO_SNDTIMEO on both sockets before spawning the
    // bidirectional relay threads. On Darwin/XNU, calling setsockopt on a
    // socket after the opposite thread half-closes it and the peer closes can
    // fail with EINVAL even while unread response bytes remain buffered.
    if let Some(early) = prepare_relay_poll_intervals(
        &client,
        &client_writer,
        &target_reader,
        &target_writer,
        effective_poll_interval,
        !initial_payload.is_empty(),
        cancellation,
        &abort,
    ) {
        abort.abort();
        completion.first_relay_io = abort.first_io.get().copied();
        return early;
    }

    let uplink_abort = Arc::clone(&abort);
    let downlink_abort = Arc::clone(&abort);
    let SocksRelayProgress {
        pipeline_committed,
        uplink: uplink_progress,
        downlink: downlink_progress,
    } = &mut completion.relay_progress;
    let (uplink, downlink) = run_scoped_relay_pair(
        move || {
            let _upload_completion = PacketUploadCompletion(&uplink_abort);
            // The downlink worker already owns response validation. The sole
            // initial prefix now belongs to this uploader and cannot re-enter
            // establishment after success, partial writes, or response failure.
            let initial = catch_unwind(AssertUnwindSafe(|| {
                write_initial_payload(
                    &mut target_writer,
                    &initial_payload,
                    cancellation,
                    &uplink_abort,
                    pipeline_committed,
                )
            }));
            match initial {
                // The worker's first stop check owns packet Close, under its
                // original panic/error boundary. A stopped prefix is not
                // reported as fully committed or submitted again.
                Ok(Ok(InitialPayloadControl::Complete | InitialPayloadControl::PacketEof)) => {}
                Ok(Ok(InitialPayloadControl::Cancelled)) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Cancelled;
                }
                Ok(Err(error)) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Failed(error);
                }
                Err(_) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Panicked(SocksRelayDirection::Uplink);
                }
            }
            run_relay_worker(
                RelayReader::Client(client),
                RelayWriter::Target(target_writer),
                SocksRelayDirection::Uplink,
                poll_interval,
                cancellation,
                &uplink_abort,
                uplink_progress,
            )
        },
        move || {
            run_relay_worker(
                RelayReader::Target(target_reader),
                RelayWriter::Client(client_writer),
                SocksRelayDirection::Downlink,
                poll_interval,
                cancellation,
                &downlink_abort,
                downlink_progress,
            )
        },
    );

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
    if let Some(probe) = &abort.packet_probe {
        probe.directions_joined();
    }

    if !matches!(uplink, RelayDirectionOutcome::Eof)
        || !matches!(
            downlink,
            RelayDirectionOutcome::Eof | RelayDirectionOutcome::PacketClosed { .. }
        )
    {
        abort.abort();
    }
    let result = classify_relay_outcomes(uplink, downlink, cancellation);
    if packet_mode && matches!(result, Ok(SocksSessionTermination::EndOfStream)) {
        // Both scoped direction closures have returned; they cannot retain an
        // Arc to this owner. A violated internal ownership invariant is a hard
        // failure, never an excuse to release capacity while a parent is live.
        let mut owner = match Arc::try_unwrap(abort) {
            Ok(owner) => owner,
            Err(owner) => {
                owner.abort();
                let result = Err(SocksSessionError::RelayAborted);
                #[cfg(feature = "experimental-h1-async-client")]
                owner.observe_frontend_termination(uplink, downlink, &result, cancellation);
                completion.first_relay_io = owner.first_io.get().copied();
                return result;
            }
        };
        owner.release_packet_target();
        let (result, downlink) = match owner.client.shutdown(Shutdown::Write) {
            Ok(()) => (result, downlink),
            Err(error) => {
                let outcome = classify_relay_half_close_error(
                    SocksRelayDirection::Downlink,
                    error.kind(),
                    relay_control(cancellation, &owner),
                );
                if matches!(outcome, RelayDirectionOutcome::Failed(_)) {
                    owner.record_io(
                        SocksRelayIoStage::FinalClientShutdown,
                        SocksRelayDirection::Downlink,
                        SocksRelayOperation::HalfClose,
                        &error,
                        cancellation,
                    );
                }
                #[cfg(feature = "experimental-h1-async-client")]
                owner.observe_sync_io(
                    H1SyncRelayPosition {
                        stage: "final_client_shutdown_write",
                        direction: Some(SocksRelayDirection::Downlink),
                        offered: None,
                        committed: None,
                    },
                    &error,
                    cancellation,
                );
                let downlink = outcome;
                (
                    classify_relay_outcomes(RelayDirectionOutcome::Eof, downlink, cancellation),
                    downlink,
                )
            }
        };
        #[cfg(feature = "experimental-h1-async-client")]
        owner.observe_frontend_termination(uplink, downlink, &result, cancellation);
        #[cfg(not(feature = "experimental-h1-async-client"))]
        let _ = downlink;
        completion.first_relay_io = owner.first_io.get().copied();
        return result;
    }
    #[cfg(feature = "experimental-h1-async-client")]
    abort.observe_frontend_termination(uplink, downlink, &result, cancellation);
    completion.first_relay_io = abort.first_io.get().copied();
    result
}

pub fn run_scoped_relay_pair<U, D>(
    uplink: U,
    downlink: D,
) -> (RelayDirectionOutcome, RelayDirectionOutcome)
where
    U: FnOnce() -> RelayDirectionOutcome,
    D: FnOnce() -> RelayDirectionOutcome + Send,
{
    std::thread::scope(|scope| {
        let downlink = scope.spawn(downlink);
        let uplink = uplink();
        (
            uplink,
            join_relay_worker(downlink, SocksRelayDirection::Downlink),
        )
    })
}

pub(super) fn run_relay_worker(
    reader: RelayReader,
    writer: RelayWriter,
    direction: SocksRelayDirection,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    progress: &mut SocksRelayDirectionProgress,
) -> RelayDirectionOutcome {
    let result = catch_unwind(AssertUnwindSafe(|| {
        relay_direction(
            reader,
            writer,
            direction,
            poll_interval,
            cancellation,
            abort,
            progress,
        )
    }));
    match result {
        Ok(RelayDirectionOutcome::Failed(error)) => {
            abort.abort();
            RelayDirectionOutcome::Failed(error)
        }
        Ok(
            outcome
            @ (RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }),
        ) => {
            abort.abort();
            outcome
        }
        Ok(outcome) => outcome,
        Err(_panic_payload) => {
            abort.abort();
            RelayDirectionOutcome::Panicked(direction)
        }
    }
}

pub(super) fn join_relay_worker(
    worker: std::thread::ScopedJoinHandle<'_, RelayDirectionOutcome>,
    direction: SocksRelayDirection,
) -> RelayDirectionOutcome {
    match worker.join() {
        Ok(outcome) => outcome,
        Err(_panic_payload) => RelayDirectionOutcome::Panicked(direction),
    }
}

pub(super) fn relay_eof(
    writer: &mut RelayWriter,
    direction: SocksRelayDirection,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> RelayDirectionOutcome {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
    if direction == SocksRelayDirection::Downlink
        && !abort.packet_write_closing.load(Ordering::Acquire)
        && let Some(probe) = &abort.packet_probe
    {
        probe.natural_eof();
    }
    if direction == SocksRelayDirection::Downlink
        && abort.packet_write_closing.load(Ordering::Acquire)
    {
        // Keep the final client handle until the original Close owner and
        // both scoped directions finish, including a reader-Drop Close owner.
        return relay_control(cancellation, abort).unwrap_or(RelayDirectionOutcome::PacketClosed {
            observed_read_error: None,
        });
    }
    if direction == SocksRelayDirection::Downlink
        && let Some(packet) = &abort.packet_eof
    {
        // Keep this read half alive while the existing uploader finishes its
        // current Write under its original ACK/deadline. Reader Drop aborts
        // packet sessions, so it must not race that write's completion.
        packet.stop_and_join_upload(
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            abort.packet_probe.as_deref(),
        );
        return relay_control(cancellation, abort).unwrap_or(RelayDirectionOutcome::Eof);
    }
    if writer.closes_whole_session() {
        abort.packet_write_closing.store(true, Ordering::Release);
    }
    if let Some(policy) = &abort.policy {
        policy.record_eof(direction);
    }
    let result = writer.close_write();
    let outcome = match &result {
        Ok(()) => RelayDirectionOutcome::Eof,
        Err(error) => {
            let outcome = classify_relay_half_close_error(
                direction,
                error.kind(),
                relay_control(cancellation, abort),
            );
            if matches!(outcome, RelayDirectionOutcome::Failed(_)) {
                abort.record_io(
                    SocksRelayIoStage::CloseWrite,
                    direction,
                    SocksRelayOperation::HalfClose,
                    error,
                    cancellation,
                );
            }
            outcome
        }
    };
    #[cfg(feature = "experimental-h1-async-client")]
    if let Err(error) = &result {
        abort.observe_sync_io(
            H1SyncRelayPosition {
                stage: "close_write",
                direction: Some(direction),
                offered: None,
                committed: None,
            },
            error,
            cancellation,
        );
    }
    outcome
}

#[allow(
    clippy::too_many_arguments,
    reason = "Upfront timeout setup keeps explicit client/target halves, interval, initial-payload flag, cancellation, and abort owner"
)]
fn prepare_relay_poll_intervals(
    client_reader: &RelayClientIo,
    client_writer: &RelayClientIo,
    target_reader: &EstablishedTcpReadHalf,
    target_writer: &EstablishedTcpWriteHalf,
    poll_interval: Duration,
    has_initial_payload: bool,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> Option<Result<SocksSessionTermination, SocksSessionError>> {
    let steps = [
        (
            client_reader.read_poll(poll_interval),
            SocksRelayIoStage::ReadTimeout,
            SocksRelayDirection::Uplink,
            "set_read_timeout",
            false,
        ),
        (
            target_writer.set_poll_interval(poll_interval),
            if has_initial_payload {
                SocksRelayIoStage::InitialTimeout
            } else {
                SocksRelayIoStage::WriteTimeout
            },
            SocksRelayDirection::Uplink,
            if has_initial_payload {
                "initial_set_write_timeout"
            } else {
                "set_write_timeout"
            },
            has_initial_payload,
        ),
        (
            target_reader.set_poll_interval(poll_interval),
            SocksRelayIoStage::ReadTimeout,
            SocksRelayDirection::Downlink,
            "set_read_timeout",
            false,
        ),
        (
            client_writer.write_poll(poll_interval),
            SocksRelayIoStage::WriteTimeout,
            SocksRelayDirection::Downlink,
            "set_write_timeout",
            false,
        ),
    ];
    for (result, stage, direction, sync_stage, initial_payload_error) in steps {
        let Err(error) = result else {
            continue;
        };
        abort.record_io(
            stage,
            direction,
            SocksRelayOperation::SetTimeout,
            &error,
            cancellation,
        );
        #[cfg(feature = "experimental-h1-async-client")]
        abort.observe_sync_io(
            H1SyncRelayPosition {
                stage: sync_stage,
                direction: Some(direction),
                offered: None,
                committed: initial_payload_error.then_some(0),
            },
            &error,
            cancellation,
        );
        #[cfg(not(feature = "experimental-h1-async-client"))]
        let _ = sync_stage;
        if let Some(outcome) = relay_direction_control(direction, cancellation, abort) {
            return Some(match outcome {
                RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. } => {
                    Ok(SocksSessionTermination::Cancelled)
                }
                _ => Err(SocksSessionError::RelayAborted),
            });
        }
        return Some(Err(if initial_payload_error {
            SocksSessionError::InitialPayloadTimeoutControl {
                committed: 0,
                kind: error.kind(),
            }
        } else {
            SocksSessionError::RelayIo {
                direction,
                operation: SocksRelayOperation::SetTimeout,
                kind: error.kind(),
            }
        }));
    }
    None
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep packet EOF admission checks and actual scoped I/O completion in one direction owner"
)]
pub(super) fn relay_direction(
    mut reader: RelayReader,
    mut writer: RelayWriter,
    direction: SocksRelayDirection,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    progress: &mut SocksRelayDirectionProgress,
) -> RelayDirectionOutcome {
    let poll_interval = if abort.policy.is_some() {
        poll_interval.min(Duration::from_millis(50))
    } else {
        poll_interval
    };

    let buffer_bytes = abort
        .policy
        .as_deref()
        .and_then(|policy| policy.timeouts.as_ref())
        .map_or(RELAY_BUFFER_BYTES, |timeouts| timeouts.buffer_bytes);
    let mut buffer = vec![0_u8; buffer_bytes];
    loop {
        if let Some(outcome) = relay_direction_control(direction, cancellation, abort) {
            return outcome;
        }
        if direction == SocksRelayDirection::Uplink && abort.stop_new_upload() {
            return relay_eof(&mut writer, direction, cancellation, abort);
        }
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observation) = &abort.sync_relay {
            observation.read_started(direction);
        }
        let read = match reader.read(&mut buffer) {
            Ok(0) => return relay_eof(&mut writer, direction, cancellation, abort),
            Ok(read) => {
                progress.read_bytes += read as u64;
                if let Some(policy) = &abort.policy {
                    policy.record_activity();
                }
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observation) = &abort.sync_relay {
                    observation.read_returned(direction, read);
                }
                read
            }
            Err(error)
                if direction == SocksRelayDirection::Downlink
                    && abort.packet_write_closing.load(Ordering::Acquire)
                    && !cancellation.is_cancelled()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::Interrupted
                    ) =>
            {
                // These are the existing local reader-retirement outcomes.
                // Other errors (including peer RST) retain the failure path.
                return relay_control(cancellation, abort).unwrap_or(
                    RelayDirectionOutcome::PacketClosed {
                        observed_read_error: Some(error.kind()),
                    },
                );
            }
            Err(error)
                if retry_io(
                    reader.nonblocking_client(),
                    error.kind(),
                    poll_interval,
                    |duration| relay_retry_wait(direction, cancellation, abort, duration),
                ) =>
            {
                continue;
            }
            Err(error) => {
                let outcome = relay_read_error_outcome(direction, &error, cancellation);
                if matches!(outcome, RelayDirectionOutcome::Failed(_)) {
                    abort.record_io(
                        SocksRelayIoStage::Read,
                        direction,
                        SocksRelayOperation::Read,
                        &error,
                        cancellation,
                    );
                }
                #[cfg(feature = "experimental-h1-async-client")]
                abort.observe_sync_io(
                    H1SyncRelayPosition {
                        stage: "read",
                        direction: Some(direction),
                        offered: Some(buffer.len()),
                        committed: None,
                    },
                    &error,
                    cancellation,
                );
                return outcome;
            }
        };

        let mut committed = 0;
        while committed < read {
            if let Some(outcome) = relay_direction_control(direction, cancellation, abort) {
                return outcome;
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            if direction == SocksRelayDirection::Uplink
                && let Some(probe) = &abort.packet_probe
            {
                probe.before_write(
                    packet_eof_test_hooks::BeforeWritePoint::SocketBuffer,
                    read - committed,
                );
            }
            if direction == SocksRelayDirection::Uplink && abort.stop_new_upload() {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
                if let Some(probe) = &abort.packet_probe {
                    probe.unsubmitted(
                        packet_eof_test_hooks::BeforeWritePoint::SocketBuffer,
                        read - committed,
                    );
                }
                return relay_eof(&mut writer, direction, cancellation, abort);
            }
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            if direction == SocksRelayDirection::Uplink
                && let Some(probe) = &abort.packet_probe
            {
                probe.upload_started();
            }
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observation) = &abort.sync_relay {
                observation.write_started(direction);
            }
            let chunk_end = if let Some(limiter) = abort
                .policy
                .as_ref()
                .and_then(|p| p.admitted.as_ref()?.rate_limiter())
            {
                if let Ok(taken) = limiter.take_sync_bytes(
                    direction == SocksRelayDirection::Uplink,
                    read - committed,
                    cancellation,
                    abort.policy.as_ref().and_then(|p| p.admitted.as_ref()),
                ) {
                    (committed + taken).min(read)
                } else {
                    if !cancellation.is_cancelled() {
                        abort.abort_sockets();
                    }
                    return RelayDirectionOutcome::Cancelled;
                }
            } else {
                read
            };
            let Some(chunk) = buffer.get(committed..chunk_end) else {
                break;
            };
            let written = writer.write(chunk);
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            if direction == SocksRelayDirection::Uplink
                && let Some(probe) = &abort.packet_probe
            {
                probe.upload_completed(&written, cancellation.is_cancelled());
            }
            match written {
                Ok(0) => {
                    #[cfg(feature = "experimental-h1-async-client")]
                    abort.observe_sync_zero(
                        H1SyncRelayPosition {
                            stage: "write_zero",
                            direction: Some(direction),
                            offered: Some(read - committed),
                            committed: Some(committed),
                        },
                        cancellation,
                    );
                    return RelayDirectionOutcome::Failed(SocksSessionError::RelayWriteZero {
                        direction,
                    });
                }
                Ok(written) => {
                    progress.committed_bytes += written as u64;
                    if let Some(policy) = &abort.policy {
                        policy.add_committed_bytes(direction, written as u64);
                    }
                    #[cfg(feature = "experimental-h1-async-client")]
                    if let Some(observation) = &abort.sync_relay {
                        observation.write_returned(direction, written);
                    }
                    committed += written;
                }
                Err(error)
                    if retry_io(
                        writer.nonblocking_client(),
                        error.kind(),
                        poll_interval,
                        |duration| relay_retry_wait(direction, cancellation, abort, duration),
                    ) => {}
                Err(error) => {
                    abort.record_io(
                        SocksRelayIoStage::Write,
                        direction,
                        SocksRelayOperation::Write,
                        &error,
                        cancellation,
                    );
                    #[cfg(feature = "experimental-h1-async-client")]
                    abort.observe_sync_io(
                        H1SyncRelayPosition {
                            stage: "write",
                            direction: Some(direction),
                            offered: Some(read - committed),
                            committed: Some(committed),
                        },
                        &error,
                        cancellation,
                    );
                    return RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
                        direction,
                        operation: SocksRelayOperation::Write,
                        kind: error.kind(),
                    });
                }
            }
        }
    }
}

#[must_use]
pub fn classify_relay_half_close_error(
    direction: SocksRelayDirection,
    kind: io::ErrorKind,
    control: Option<RelayDirectionOutcome>,
) -> RelayDirectionOutcome {
    control.unwrap_or(RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
        direction,
        operation: SocksRelayOperation::HalfClose,
        kind,
    }))
}

pub(super) fn relay_retry_wait(
    direction: SocksRelayDirection,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    duration: Duration,
) {
    if relay_direction_control(direction, cancellation, abort).is_none()
        && !(direction == SocksRelayDirection::Uplink && abort.stop_new_upload())
    {
        std::thread::sleep(duration);
    }
    // The direction loop checks the same controls again before any next I/O,
    // preserving its packet EOF handling and committed write cursor.
}

pub(super) enum RelayReader {
    Client(RelayClientIo),
    Target(EstablishedTcpReadHalf),
}

impl RelayReader {
    pub(super) fn nonblocking_client(&self) -> bool {
        cfg!(windows) && matches!(self, Self::Client(_))
    }
}

impl Read for RelayReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(output),
            Self::Target(reader) => reader.read(output),
        }
    }
}

pub(super) enum RelayWriter {
    Client(RelayClientIo),
    Target(EstablishedTcpWriteHalf),
}

impl RelayWriter {
    pub(super) fn nonblocking_client(&self) -> bool {
        cfg!(windows) && matches!(self, Self::Client(_))
    }

    pub(super) fn closes_whole_session(&self) -> bool {
        match self {
            Self::Client(_) => false,
            Self::Target(writer) => writer.closes_whole_session(),
        }
    }

    pub(super) fn close_write(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.close_write(),
            Self::Target(writer) => writer.close_write(),
        }
    }
}

impl Write for RelayWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(input),
            Self::Target(writer) => writer.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Target(writer) => writer.flush(),
        }
    }
}

/// Classifies an H1 downlink read error for unit tests.
///
/// # Errors
///
/// Returns [`SocksSessionError`] when the read error does not classify as cancellation or EOF.
#[cfg(test)]
pub fn classify_h1_downlink_error_for_test(
    error: &io::Error,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    classify_relay_outcomes(
        RelayDirectionOutcome::Aborted,
        relay_read_error_outcome(SocksRelayDirection::Downlink, error, cancellation),
        cancellation,
    )
}

/// Classifies an H2 read error for unit tests.
///
/// # Errors
///
/// Returns [`SocksSessionError`] when the read error does not classify as cancellation or EOF.
#[cfg(test)]
pub fn classify_h2_read_error_for_test(
    direction: SocksRelayDirection,
    error: &io::Error,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    classify_relay_outcomes(
        RelayDirectionOutcome::Aborted,
        relay_read_error_outcome(direction, error, cancellation),
        cancellation,
    )
}

#[must_use]
pub fn relay_read_error_outcome(
    direction: SocksRelayDirection,
    error: &io::Error,
    cancellation: &CancellationToken,
) -> RelayDirectionOutcome {
    if direction == SocksRelayDirection::Downlink
        && (crate::xhttp_legacy_downlink::h1_caller_read_was_cancelled(error, cancellation)
            || crate::xhttp_legacy_downlink::h2_caller_read_was_cancelled(error, cancellation)
            || crate::vless_xhttp_client::h2_vless_response_caller_read_was_cancelled(
                error,
                cancellation,
            ))
    {
        return RelayDirectionOutcome::CancelledIo {
            direction,
            operation: SocksRelayOperation::Read,
            kind: error.kind(),
        };
    }
    RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
        direction,
        operation: SocksRelayOperation::Read,
        kind: error.kind(),
    })
}

pub(super) fn relay_control(
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> Option<RelayDirectionOutcome> {
    if cancellation.is_cancelled()
        || abort
            .policy
            .as_ref()
            .is_some_and(|policy| policy.should_cancel())
    {
        if !cancellation.is_cancelled() {
            abort.abort_sockets();
        }
        Some(RelayDirectionOutcome::Cancelled)
    } else if abort.is_aborted() {
        Some(RelayDirectionOutcome::Aborted)
    } else {
        None
    }
}

pub(super) fn relay_direction_control(
    direction: SocksRelayDirection,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> Option<RelayDirectionOutcome> {
    relay_control(cancellation, abort).or_else(|| {
        (direction == SocksRelayDirection::Downlink
            && abort.packet_write_closing.load(Ordering::Acquire))
        .then_some(RelayDirectionOutcome::PacketClosed {
            observed_read_error: None,
        })
    })
}

#[cfg(feature = "experimental-h1-async-client")]
#[must_use]
pub fn relay_terminal_diagnostic(
    uplink: RelayDirectionOutcome,
    downlink: RelayDirectionOutcome,
    result: &Result<SocksSessionTermination, SocksSessionError>,
) -> &'static str {
    if result.is_err() {
        return "Failed";
    }
    if matches!(result, Ok(SocksSessionTermination::EndOfStream)) {
        return "EndOfStream";
    }
    if matches!(uplink, RelayDirectionOutcome::CancelledIo { .. })
        || matches!(downlink, RelayDirectionOutcome::CancelledIo { .. })
    {
        return "CallerReadCancelledIo";
    }
    if matches!(uplink, RelayDirectionOutcome::Cancelled)
        || matches!(downlink, RelayDirectionOutcome::Cancelled)
    {
        return "DirectCallerCancellation";
    }
    // The legacy final token check can still return Cancelled. Such a terminal
    // without a direction's source observation is explicitly not proven here.
    "UnprovenCallerCancellation"
}

/// Combines uplink and downlink relay outcomes into a single session termination or error.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if either direction failed, panicked, or aborted without
/// completing normally or cancelling.
pub fn classify_relay_outcomes(
    uplink: RelayDirectionOutcome,
    downlink: RelayDirectionOutcome,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    for outcome in [uplink, downlink] {
        if let RelayDirectionOutcome::Failed(error) = outcome {
            return Err(error);
        }
    }
    for outcome in [uplink, downlink] {
        if let RelayDirectionOutcome::Panicked(direction) = outcome {
            return Err(SocksSessionError::RelayWorkerPanicked { direction });
        }
    }
    if uplink == RelayDirectionOutcome::Eof
        && matches!(
            downlink,
            RelayDirectionOutcome::Eof | RelayDirectionOutcome::PacketClosed { .. }
        )
    {
        return Ok(SocksSessionTermination::EndOfStream);
    }
    if cancellation.is_cancelled()
        || matches!(
            uplink,
            RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }
        )
        || matches!(
            downlink,
            RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }
        )
    {
        return Ok(SocksSessionTermination::Cancelled);
    }
    Err(SocksSessionError::RelayAborted)
}


