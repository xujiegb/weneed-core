// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::SocksReplyCode;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
use super::packet_eof_test_hooks;
#[cfg(feature = "experimental-h1-async-client")]
use super::relay::{RelayDirectionOutcome, relay_terminal_diagnostic};
#[cfg(feature = "experimental-h2-async")]
use super::relay_error_observation;
use super::session::{SocksRelayIoFact, SocksRelayIoStage};
#[cfg(feature = "experimental-h1-async-client")]
use super::SocksSessionTermination;
use super::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};
#[cfg(windows)]
use super::SocksReplyPrimaryFailure;
use crate::connection_policy::EffectiveStreamTimeouts;
#[cfg(feature = "experimental-h1-async-client")]
use crate::h1_client_diagnostics::{
    H1SyncRelayFlags, H1SyncRelayPosition, SocksFrontendObservation, SocksFrontendPhase,
    SocksFrontendPosition, SyncRelayObservation,
};
use crate::socks_handshake::SocksReplyVersion;
use crate::{
    EstablishedTcpAbortHandle, EstablishedTcpWriteHalf, SocksHandshakeError, SocksHandshakeIoError,
};

pub(super) const fn connect_rejection_code(error: SocksHandshakeIoError) -> Option<SocksReplyCode> {
    match error {
        SocksHandshakeIoError::Machine(SocksHandshakeError::ConnectRejected { reply, .. }) => {
            Some(reply)
        }
        SocksHandshakeIoError::Machine(_)
        | SocksHandshakeIoError::Rejected(_)
        | SocksHandshakeIoError::Cancelled
        | SocksHandshakeIoError::DeadlineExceeded
        | SocksHandshakeIoError::DeadlineOverflow
        | SocksHandshakeIoError::UnexpectedEof
        | SocksHandshakeIoError::Read { .. }
        | SocksHandshakeIoError::Write { .. }
        | SocksHandshakeIoError::WriteZero { .. }
        | SocksHandshakeIoError::TimeoutControl { .. }
        | SocksHandshakeIoError::SocketControl(_)
        | SocksHandshakeIoError::SocketRestoreFailed { .. } => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FlowControl {
    Complete {
        #[cfg(feature = "experimental-h2-async")]
        committed_at: Instant,
    },
    Cancelled,
}

#[allow(
    clippy::too_many_arguments,
    reason = "Synchronous CONNECT reply writer takes explicit socket, version, code, bound addr, deadline, poll interval, cancellation, and optional observer"
)]
pub(super) fn write_connect_reply(
    socket: &mut TcpStream,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    #[cfg(feature = "experimental-h1-async-client")] observer: Option<&SocksFrontendObservation>,
) -> Result<FlowControl, SocksSessionError> {
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(observer) = observer {
        observer.set_phase(SocksFrontendPhase::ConnectReply);
    }
    #[cfg(windows)]
    return write_windows_connect_reply(
        socket,
        version,
        code,
        bound,
        deadline,
        poll_interval,
        cancellation,
        &mut crate::socks_handshake::SystemHandshakeClock,
        #[cfg(feature = "experimental-h1-async-client")]
        observer,
    );
    #[cfg(not(windows))]
    write_blocking_connect_reply(
        socket,
        version,
        code,
        bound,
        deadline,
        poll_interval,
        cancellation,
        #[cfg(feature = "experimental-h1-async-client")]
        observer,
    )
}

#[cfg(not(windows))]
#[allow(
    clippy::too_many_arguments,
    reason = "Non-Windows blocking CONNECT reply writer takes explicit socket, version, code, bound addr, deadline, poll interval, cancellation, and optional observer"
)]
pub(super) fn write_blocking_connect_reply(
    socket: &mut TcpStream,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    #[cfg(feature = "experimental-h1-async-client")] observer: Option<&SocksFrontendObservation>,
) -> Result<FlowControl, SocksSessionError> {
    let reply = version.encode(code, bound);
    let mut committed = 0;
    while committed < reply.as_slice().len() {
        if cancellation.is_cancelled() {
            return Ok(FlowControl::Cancelled);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SocksSessionError::ReplyDeadlineExceeded { code, committed });
        };
        if remaining.is_zero() {
            return Err(SocksSessionError::ReplyDeadlineExceeded { code, committed });
        }
        socket
            .set_write_timeout(Some(remaining.min(poll_interval)))
            .map_err(|error| {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = observer {
                    observer.io_error(
                        SocksFrontendPosition {
                            reply_code: Some(code),
                            committed: Some(committed),
                            ..observer.position("set_write_timeout")
                        },
                        &error,
                        cancellation.is_cancelled(),
                    );
                }
                SocksSessionError::ReplyTimeoutControl {
                    code,
                    committed,
                    kind: error.kind(),
                }
            })?;
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observer) = observer {
            observer.write_started();
        }
        let Some(remaining) = reply.as_slice().get(committed..) else {
            break;
        };
        match socket.write(remaining) {
            Ok(0) => {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = observer {
                    observer.zero_return(
                        SocksFrontendPosition {
                            reply_code: Some(code),
                            committed: Some(committed),
                            offered: Some(reply.as_slice().len() - committed),
                            ..observer.position("write")
                        },
                        cancellation.is_cancelled(),
                    );
                }
                return Err(SocksSessionError::ReplyWriteZero { code, committed });
            }
            Ok(written) => {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = observer {
                    observer.write_returned(written);
                }
                committed += written;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = observer {
                    observer.io_error(
                        SocksFrontendPosition {
                            reply_code: Some(code),
                            committed: Some(committed),
                            offered: Some(reply.as_slice().len() - committed),
                            ..observer.position("write")
                        },
                        &error,
                        cancellation.is_cancelled(),
                    );
                }
                return Err(SocksSessionError::ReplyWrite {
                    code,
                    committed,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(FlowControl::Complete {
        #[cfg(feature = "experimental-h2-async")]
        committed_at: Instant::now(),
    })
}

#[cfg(windows)]
pub(super) struct ReplyProgress<'a, C> {
    pub(super) clock: &'a mut C,
    pub(super) committed: usize,
}

#[cfg(windows)]
pub(super) fn reply_remaining<C: crate::socks_handshake::HandshakeClock>(
    state: &mut ReplyProgress<'_, C>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Duration, SocksReplyPrimaryFailure> {
    if cancellation.is_cancelled() {
        return Err(SocksReplyPrimaryFailure::Cancelled);
    }
    let now = state.clock.now();
    if now >= deadline {
        return Err(SocksReplyPrimaryFailure::DeadlineExceeded);
    }
    Ok(deadline.duration_since(now))
}

#[cfg(windows)]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Keep the bounded reply transaction, its original authority and dual-error mapping together"
)]
pub(super) fn write_windows_connect_reply<
    I: crate::socks_frontend_io::FrontendSocket,
    C: crate::socks_handshake::HandshakeClock,
>(
    socket: &mut I,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
    #[cfg(feature = "experimental-h1-async-client")] observer: Option<&SocksFrontendObservation>,
) -> Result<FlowControl, SocksSessionError> {
    use crate::socks_frontend_io::{FrontendError, FrontendPrimary, with_windows_frontend_io};
    use crate::socks_handshake::HandshakeIo;

    let reply = version.encode(code, bound);
    let bytes = reply.as_slice();
    let mut state = ReplyProgress {
        clock,
        committed: 0,
    };
    let result = with_windows_frontend_io(
        socket,
        &mut state,
        cancellation,
        #[cfg(feature = "experimental-h1-async-client")]
        observer,
        |state| reply_remaining(state, deadline, cancellation).map(|_| ()),
        |io, state| {
            while state.committed < bytes.len() {
                reply_remaining(state, deadline, cancellation)?;
                let Some(remaining) = bytes.get(state.committed..) else {
                    break;
                };
                match io.write(remaining) {
                    Ok(0) => {
                        #[cfg(feature = "experimental-h1-async-client")]
                        if let Some(observer) = observer {
                            observer.zero_return(
                                SocksFrontendPosition {
                                    reply_code: Some(code),
                                    committed: Some(state.committed),
                                    offered: Some(bytes.len() - state.committed),
                                    ..observer.position("write")
                                },
                                cancellation.is_cancelled(),
                            );
                        }
                        return Err(SocksReplyPrimaryFailure::WriteZero);
                    }
                    Ok(written) => {
                        state.committed += written;
                        reply_remaining(state, deadline, cancellation)?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        let slice =
                            reply_remaining(state, deadline, cancellation)?.min(poll_interval);
                        io.wait_slice(slice);
                        reply_remaining(state, deadline, cancellation)?;
                    }
                    Err(error) => {
                        #[cfg(feature = "experimental-h1-async-client")]
                        if let Some(observer) = observer {
                            observer.io_error(
                                SocksFrontendPosition {
                                    reply_code: Some(code),
                                    committed: Some(state.committed),
                                    offered: Some(bytes.len() - state.committed),
                                    ..observer.position("write")
                                },
                                &error,
                                cancellation.is_cancelled(),
                            );
                        }
                        // A real syscall TimedOut is a hard failure, never a wait.
                        return Err(SocksReplyPrimaryFailure::Write { kind: error.kind() });
                    }
                }
            }
            Ok(FlowControl::Complete {
                #[cfg(feature = "experimental-h2-async")]
                committed_at: Instant::now(),
            })
        },
    );
    let committed = state.committed;
    let primary = |error| match error {
        FrontendPrimary::Operation(error) => error,
        FrontendPrimary::Control(error) => SocksReplyPrimaryFailure::SocketControl(error),
    };
    match result {
        Ok(flow) => Ok(flow),
        Err(FrontendError::Restore {
            primary: cause,
            failure,
        }) => Err(SocksSessionError::ReplySocketRestoreFailed {
            code,
            committed,
            primary: cause.map(primary),
            failure,
        }),
        Err(FrontendError::Primary(error)) => match primary(error) {
            SocksReplyPrimaryFailure::Cancelled => Ok(FlowControl::Cancelled),
            SocksReplyPrimaryFailure::DeadlineExceeded => {
                Err(SocksSessionError::ReplyDeadlineExceeded { code, committed })
            }
            SocksReplyPrimaryFailure::Write { kind } => Err(SocksSessionError::ReplyWrite {
                code,
                committed,
                kind,
            }),
            SocksReplyPrimaryFailure::WriteZero => {
                Err(SocksSessionError::ReplyWriteZero { code, committed })
            }
            SocksReplyPrimaryFailure::SocketControl(failure) => {
                Err(SocksSessionError::ReplySocketControl {
                    code,
                    committed,
                    failure,
                })
            }
        },
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep initial-prefix ownership, stop admission and exact error-source recording together"
)]
pub(super) fn write_initial_payload(
    target: &mut EstablishedTcpWriteHalf,
    payload: &[u8],
    poll_interval: Duration,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    committed: &mut usize,
) -> Result<InitialPayloadControl, SocksSessionError> {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
    if let Some(probe) = &abort.packet_probe {
        probe.initial_prefix(payload.len());
    }
    if payload.is_empty() {
        return Ok(InitialPayloadControl::Complete);
    }
    target.set_poll_interval(poll_interval).map_err(|error| {
        abort.record_io(
            SocksRelayIoStage::InitialTimeout,
            SocksRelayDirection::Uplink,
            SocksRelayOperation::SetTimeout,
            &error,
            cancellation,
        );
        #[cfg(feature = "experimental-h1-async-client")]
        abort.observe_sync_io(
            H1SyncRelayPosition {
                stage: "initial_set_write_timeout",
                direction: Some(SocksRelayDirection::Uplink),
                offered: Some(payload.len()),
                committed: Some(0),
            },
            &error,
            cancellation,
        );
        SocksSessionError::InitialPayloadTimeoutControl {
            committed: 0,
            kind: error.kind(),
        }
    })?;
    write_initial_payload_bytes(target, payload, cancellation, abort, committed)
}

/// Writes the pipelined initial application payload into `target` while honoring cancellation
/// and packet-EOF upload stop controls.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if writing returns zero bytes or a non-retryable I/O error.
pub fn write_initial_payload_bytes(
    target: &mut impl Write,
    payload: &[u8],
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    committed: &mut usize,
) -> Result<InitialPayloadControl, SocksSessionError> {
    while *committed < payload.len() {
        if cancellation.is_cancelled() {
            return Ok(InitialPayloadControl::Cancelled);
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = &abort.packet_probe {
            probe.before_write(
                packet_eof_test_hooks::BeforeWritePoint::InitialPrefix,
                payload.len() - *committed,
            );
        }
        if abort.stop_new_upload() {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            if let Some(probe) = &abort.packet_probe {
                probe.unsubmitted(
                    packet_eof_test_hooks::BeforeWritePoint::InitialPrefix,
                    payload.len() - *committed,
                );
            }
            return Ok(InitialPayloadControl::PacketEof);
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = &abort.packet_probe {
            probe.initial_upload_started();
        }
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(observation) = &abort.sync_relay {
            observation.write_started(SocksRelayDirection::Uplink);
        }
        let Some(remaining) = payload.get(*committed..) else {
            break;
        };
        let written = target.write(remaining);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = &abort.packet_probe {
            probe.upload_completed(&written, cancellation.is_cancelled());
        }
        match written {
            Ok(0) => {
                #[cfg(feature = "experimental-h1-async-client")]
                abort.observe_sync_zero(
                    H1SyncRelayPosition {
                        stage: "initial_write_zero",
                        direction: Some(SocksRelayDirection::Uplink),
                        offered: Some(payload.len() - *committed),
                        committed: Some(*committed),
                    },
                    cancellation,
                );
                return Err(SocksSessionError::InitialPayloadWriteZero {
                    committed: *committed,
                });
            }
            Ok(written) => {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observation) = &abort.sync_relay {
                    observation.write_returned(SocksRelayDirection::Uplink, written);
                }
                if let Some(policy) = &abort.policy {
                    policy.add_committed_bytes(SocksRelayDirection::Uplink, written as u64);
                }
                *committed += written;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                abort.record_io(
                    SocksRelayIoStage::InitialWrite,
                    SocksRelayDirection::Uplink,
                    SocksRelayOperation::Write,
                    &error,
                    cancellation,
                );
                #[cfg(feature = "experimental-h1-async-client")]
                abort.observe_sync_io(
                    H1SyncRelayPosition {
                        stage: "initial_write",
                        direction: Some(SocksRelayDirection::Uplink),
                        offered: Some(payload.len() - *committed),
                        committed: Some(*committed),
                    },
                    &error,
                    cancellation,
                );
                return Err(SocksSessionError::InitialPayloadWrite {
                    committed: *committed,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(InitialPayloadControl::Complete)
}

pub enum InitialPayloadControl {
    Complete,
    PacketEof,
    Cancelled,
}

pub(super) struct PacketEofJoin {
    pub(super) stop_upload: AtomicBool,
    pub(super) upload_done: Mutex<bool>,
    pub(super) changed: Condvar,
}

impl PacketEofJoin {
    pub(super) fn new() -> Self {
        Self {
            stop_upload: AtomicBool::new(false),
            upload_done: Mutex::new(false),
            changed: Condvar::new(),
        }
    }

    pub(super) fn finish_upload(&self) {
        *self
            .upload_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    pub(super) fn stop_and_join_upload(
        &self,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))] probe: Option<
            &packet_eof_test_hooks::Probe,
        >,
    ) {
        self.stop_upload.store(true, Ordering::Release);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = probe {
            probe.stop_join_started();
        }
        let mut done = self
            .upload_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*done {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            if let Some(probe) = probe {
                probe.stop_join_waiting();
            }
            done = self
                .changed
                .wait(done)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = probe {
            probe.stop_join_finished();
        }
    }
}

/// The uploader remains the original scoped owner. Completion is signalled
/// on every exit, including errors and unwinding, without cancelling its write.
pub(super) struct PacketUploadCompletion<'a>(pub(super) &'a RelayAbort);

impl Drop for PacketUploadCompletion<'_> {
    fn drop(&mut self) {
        if let Some(packet) = &self.0.packet_eof {
            packet.finish_upload();
        }
    }
}

pub(super) const POLICY_EOF_NONE: u64 = u64::MAX;

pub(super) struct SyncRelayPolicyState {
    pub(super) admitted: Option<crate::AdmittedPolicySession>,
    pub(super) timeouts: Option<EffectiveStreamTimeouts>,
    pub(super) live_counters: Option<crate::stats_runtime::ActiveConnectionCounters>,
    pub(super) started_at: Instant,
    pub(super) last_activity_ms: AtomicU64,
    pub(super) uplink_eof_ms: AtomicU64,
    pub(super) downlink_eof_ms: AtomicU64,
    pub(super) triggered: AtomicBool,
}

impl SyncRelayPolicyState {
    pub(super) fn new(
        admitted: Option<crate::AdmittedPolicySession>,
        timeouts: Option<EffectiveStreamTimeouts>,
        live_counters: Option<crate::stats_runtime::ActiveConnectionCounters>,
    ) -> Self {
        Self {
            admitted,
            timeouts,
            live_counters,
            started_at: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            uplink_eof_ms: AtomicU64::new(POLICY_EOF_NONE),
            downlink_eof_ms: AtomicU64::new(POLICY_EOF_NONE),
            triggered: AtomicBool::new(false),
        }
    }

    pub(super) fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn add_committed_bytes(&self, direction: SocksRelayDirection, bytes: u64) {
        let Some(counters) = self
            .live_counters
            .as_ref()
            .or_else(|| self.timeouts.as_ref().and_then(|t| t.live_counters.as_ref()))
        else {
            return;
        };
        match direction {
            SocksRelayDirection::Uplink => counters.add_uplink_bytes(bytes),
            SocksRelayDirection::Downlink => counters.add_downlink_bytes(bytes),
        }
    }

    pub(super) fn record_activity(&self) {
        self.last_activity_ms
            .store(self.elapsed_ms(), Ordering::Release);
        if let Some(admitted) = &self.admitted {
            admitted.touch_activity();
        }
    }

    pub(super) fn record_eof(&self, direction: SocksRelayDirection) {
        let now = self.elapsed_ms();
        match direction {
            SocksRelayDirection::Uplink => {
                let _ = self.uplink_eof_ms.compare_exchange(
                    POLICY_EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            SocksRelayDirection::Downlink => {
                let _ = self.downlink_eof_ms.compare_exchange(
                    POLICY_EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    pub(super) fn should_cancel(&self) -> bool {
        if self.triggered.load(Ordering::Acquire) {
            return true;
        }
        if self
            .admitted
            .as_ref()
            .is_some_and(crate::AdmittedPolicySession::is_expired_or_cancelled)
        {
            self.triggered.store(true, Ordering::Release);
            return true;
        }
        if let Some(timeouts) = self.timeouts.as_ref() {
            let now = self.elapsed_ms();
            let last_activity = self.last_activity_ms.load(Ordering::Acquire);
            if timeouts
                .conn_idle
                .is_some_and(|d| now.saturating_sub(last_activity) >= duration_ms(d))
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
            let downlink_eof = self.downlink_eof_ms.load(Ordering::Acquire);
            if downlink_eof != POLICY_EOF_NONE
                && timeouts
                    .uplink_only
                    .is_some_and(|d| now.saturating_sub(downlink_eof) >= duration_ms(d))
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
            let uplink_eof = self.uplink_eof_ms.load(Ordering::Acquire);
            if uplink_eof != POLICY_EOF_NONE
                && timeouts
                    .downlink_only
                    .is_some_and(|d| now.saturating_sub(uplink_eof) >= duration_ms(d))
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }
}

pub(super) fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

pub struct RelayAbort {
    pub(super) first_io: OnceLock<SocksRelayIoFact>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) sync_relay: Option<Box<SyncRelayObservation>>,
    pub(super) aborted: AtomicBool,
    pub(super) packet_write_closing: AtomicBool,
    pub(super) client: TcpStream,
    pub(super) target: Option<EstablishedTcpAbortHandle>,
    pub(super) packet_eof: Option<PacketEofJoin>,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
    pub(super) packet_probe: Option<Arc<packet_eof_test_hooks::Probe>>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<crate::H1AckQualificationSession>,
    pub(super) policy: Option<Arc<SyncRelayPolicyState>>,
}

impl RelayAbort {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new_for_test(client: TcpStream) -> Self {
        Self {
            first_io: OnceLock::new(),
            #[cfg(feature = "experimental-h1-async-client")]
            sync_relay: None,
            aborted: AtomicBool::new(false),
            packet_write_closing: AtomicBool::new(false),
            client,
            target: None,
            packet_eof: None,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
            packet_probe: None,
            #[cfg(feature = "experimental-h1-async-client")]
            qualification: None,
            policy: None,
        }
    }

    pub(super) fn record_io(
        &self,
        stage: SocksRelayIoStage,
        direction: SocksRelayDirection,
        operation: SocksRelayOperation,
        error: &io::Error,
        cancellation: &CancellationToken,
    ) {
        #[cfg(not(feature = "experimental-h2-async"))]
        self.first_io.get_or_init(|| SocksRelayIoFact {
            stage,
            direction,
            operation,
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
            observed_at: Instant::now(),
            caller_cancelled: cancellation.is_cancelled(),
            relay_aborted: self.is_aborted(),
            packet_stop: self.stop_new_upload(),
            packet_write_closing: self.packet_write_closing.load(Ordering::Acquire),
            socks_peer: self.client.peer_addr().ok(),
            socks_local: self.client.local_addr().ok(),
        });
        #[cfg(feature = "experimental-h2-async")]
        {
            let mut first = false;
            let fact = self.first_io.get_or_init(|| {
                let fact = SocksRelayIoFact {
                    stage,
                    direction,
                    operation,
                    kind: error.kind(),
                    raw_os_error: error.raw_os_error(),
                    observed_at: Instant::now(),
                    caller_cancelled: cancellation.is_cancelled(),
                    relay_aborted: self.is_aborted(),
                    packet_stop: self.stop_new_upload(),
                    packet_write_closing: self.packet_write_closing.load(Ordering::Acquire),
                    socks_peer: self.client.peer_addr().ok(),
                    socks_local: self.client.local_addr().ok(),
                };
                first = true;
                fact
            });
            if first {
                relay_error_observation::observe(fact, error);
            }
        }
    }
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) fn sync_flags(&self, cancellation: &CancellationToken) -> H1SyncRelayFlags {
        H1SyncRelayFlags {
            caller_cancelled: cancellation.is_cancelled(),
            relay_aborted: Some(self.is_aborted()),
            packet_stop: Some(self.stop_new_upload()),
            packet_write_closing: Some(self.packet_write_closing.load(Ordering::Acquire)),
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) fn observe_sync_io(
        &self,
        position: H1SyncRelayPosition,
        error: &io::Error,
        cancellation: &CancellationToken,
    ) {
        if let Some(observation) = &self.sync_relay {
            observation.io_error(position, error, self.sync_flags(cancellation));
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) fn observe_sync_zero(&self, position: H1SyncRelayPosition, cancellation: &CancellationToken) {
        if let Some(observation) = &self.sync_relay {
            observation.zero_write(position, self.sync_flags(cancellation));
        }
    }
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) fn observe(&self, kind: crate::H1AckQualificationEventKind, detail: impl FnOnce() -> String) {
        if let Some(session) = &self.qualification {
            let mut event = crate::H1AckQualificationEvent::new(kind, Instant::now());
            event.detail = detail();
            session.event(event);
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) fn observe_frontend_termination(
        &self,
        uplink: RelayDirectionOutcome,
        downlink: RelayDirectionOutcome,
        result: &Result<SocksSessionTermination, SocksSessionError>,
        cancellation: &CancellationToken,
    ) {
        if result.is_err()
            && let Some(observation) = &self.sync_relay
        {
            observation.terminal(&(uplink, downlink, result), self.sync_flags(cancellation));
        }
        self.observe(
            crate::H1AckQualificationEventKind::FrontendTermination,
            || {
                format!(
                    "classification={};uplink={uplink:?};downlink={downlink:?};result={result:?}",
                    relay_terminal_diagnostic(uplink, downlink, result),
                )
            },
        );
    }

    pub(super) fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.abort_sockets();
    }

    pub(super) fn abort_sockets(&self) {
        let _ignored = self.client.shutdown(Shutdown::Both);
        if let Some(target) = &self.target {
            target.abort();
        }
    }

    pub(super) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    pub(super) fn stop_new_upload(&self) -> bool {
        self.packet_eof
            .as_ref()
            .is_some_and(|packet| packet.stop_upload.load(Ordering::Acquire))
    }

    pub(super) fn release_packet_target(&mut self) {
        if self.packet_eof.is_none() || self.target.is_none() {
            return;
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let (Some(probe), Some(target)) = (&self.packet_probe, &self.target) {
            probe.before_target_release(std::ptr::from_ref(target) as usize);
        }
        // In a packet relay, this is the final internal session/control owner.
        // Drop it before the final client handle can publish socket EOF.
        drop(self.target.take());
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let Some(probe) = &self.packet_probe {
            probe.target_released();
        }
    }
}

impl Drop for RelayAbort {
    fn drop(&mut self) {
        // Freedom and streaming transports retain their original field-drop
        // order and half-close behavior; only packet relays retire early.
        self.release_packet_target();
    }
}

