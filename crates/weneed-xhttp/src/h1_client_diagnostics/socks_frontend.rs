// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Default-off SOCKS frontend source and typed-return observations.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(windows)]
use std::time::Duration;
use std::time::Instant;

use weneed_socks_wire::SocksReplyCode;

use super::{H1ClientDiagnosticEvent, H1ClientDiagnostics, H1EstablishmentContext};
use crate::{SocksHandshakeIoError, SocksSessionError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SocksFrontendPhase {
    Entry,
    Method,
    Password,
    Connect,
    Handoff,
    Dispatch,
    ConnectReply,
    Relay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksFrontendRecordKind {
    IoSource,
    ZeroReturn,
    HandshakeMapped,
    SessionReturned,
}

#[derive(Clone, Copy, Debug)]
pub struct SocksFrontendPosition {
    pub phase: SocksFrontendPhase,
    pub operation: &'static str,
    pub deadline: Option<Instant>,
    pub reply_code: Option<SocksReplyCode>,
    pub offered: Option<usize>,
    pub committed: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SocksFrontendIoCounts {
    pub read_calls: u64,
    /// Successful Read return values only; never handshake buffer contents.
    pub read_returned_bytes: u64,
    pub write_calls: u64,
    /// Successful Write return values only; neither wire nor ACK counts.
    pub write_returned_bytes: u64,
    /// Software `WouldBlock` waits are separate from actual Read/Write calls.
    pub software_waits: u64,
    /// Sum of requested wait slices, each bounded by the original deadline.
    pub software_wait_requested_ns: u64,
    /// Measured scheduler elapsed time; it can exceed the requested duration.
    pub software_wait_elapsed_ns: u64,
}

#[derive(Debug)]
pub struct SocksFrontendFailure {
    /// Sink-local frontend observation identity, not a Core/native session ID.
    pub entry_id: u64,
    /// Frontend does not assign or copy Core/native/SID/H1 connection identities.
    /// None means unavailable here, even if dispatch subsequently succeeded.
    pub context: H1EstablishmentContext,
    pub socks_peer: Option<SocketAddr>,
    pub socks_local: Option<SocketAddr>,
    pub admitted_at: Instant,
    pub handshake_deadline: Option<Instant>,
    pub establishment_deadline: Option<Instant>,
    pub at: Instant,
    pub kind: SocksFrontendRecordKind,
    pub position: SocksFrontendPosition,
    pub counts: SocksFrontendIoCounts,
    pub caller_cancelled: bool,
    pub io_kind: Option<io::ErrorKind>,
    pub raw_os_error: Option<i32>,
    pub cause_debug: String,
    pub cause_truncated: bool,
    pub source_chain_depth: usize,
    pub source_chain_truncated: bool,
    pub handshake_error: Option<SocksHandshakeIoError>,
    pub session_error: Option<SocksSessionError>,
}

/// Owns only the bounded sink and values. No socket, token, worker TLS, transport,
/// credential, plan, handshake buffer, target, or endpoint owner is retained.
pub struct SocksFrontendObservation {
    sink: Arc<H1ClientDiagnostics>,
    entry_id: u64,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    admitted: Instant,
    handshake_deadline: Option<Instant>,
    establishment_deadline: Option<Instant>,
    phase: AtomicU8,
    reads: AtomicU64,
    read_bytes: AtomicU64,
    writes: AtomicU64,
    write_bytes: AtomicU64,
    waits: AtomicU64,
    wait_requested_ns: AtomicU64,
    wait_elapsed_ns: AtomicU64,
}

impl SocksFrontendObservation {
    pub fn new(
        sink: Arc<H1ClientDiagnostics>,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        admitted: Instant,
        handshake_deadline: Option<Instant>,
        establishment_deadline: Option<Instant>,
    ) -> Box<Self> {
        Box::new(Self {
            entry_id: sink.next_identity(),
            sink,
            peer,
            local,
            admitted,
            handshake_deadline,
            establishment_deadline,
            phase: AtomicU8::new(SocksFrontendPhase::Entry as u8),
            reads: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            waits: AtomicU64::new(0),
            wait_requested_ns: AtomicU64::new(0),
            wait_elapsed_ns: AtomicU64::new(0),
        })
    }

    pub fn set_phase(&self, phase: SocksFrontendPhase) {
        self.phase.store(phase as u8, Ordering::Relaxed);
    }

    pub fn position(&self, operation: &'static str) -> SocksFrontendPosition {
        let phase = match self.phase.load(Ordering::Relaxed) {
            1 => SocksFrontendPhase::Method,
            2 => SocksFrontendPhase::Password,
            3 => SocksFrontendPhase::Connect,
            4 => SocksFrontendPhase::Handoff,
            5 => SocksFrontendPhase::Dispatch,
            6 => SocksFrontendPhase::ConnectReply,
            7 => SocksFrontendPhase::Relay,
            _ => SocksFrontendPhase::Entry,
        };
        SocksFrontendPosition {
            phase,
            operation,
            deadline: match phase {
                SocksFrontendPhase::Method
                | SocksFrontendPhase::Password
                | SocksFrontendPhase::Connect
                | SocksFrontendPhase::Handoff => self.handshake_deadline,
                SocksFrontendPhase::Entry
                | SocksFrontendPhase::Dispatch
                | SocksFrontendPhase::ConnectReply => self.establishment_deadline,
                SocksFrontendPhase::Relay => None,
            },
            reply_code: None,
            offered: None,
            committed: None,
        }
    }

    pub fn read_started(&self) {
        self.reads.fetch_add(1, Ordering::Relaxed);
    }
    pub fn read_returned(&self, bytes: usize) {
        self.read_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub fn write_started(&self) {
        self.writes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn write_returned(&self, bytes: usize) {
        self.write_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(windows)]
    pub fn software_wait(&self, requested: Duration, elapsed: Duration) {
        let nanos = |duration: Duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.waits.fetch_add(1, Ordering::Relaxed);
        self.wait_requested_ns
            .fetch_add(nanos(requested), Ordering::Relaxed);
        self.wait_elapsed_ns
            .fetch_add(nanos(elapsed), Ordering::Relaxed);
    }

    fn event(
        &self,
        kind: SocksFrontendRecordKind,
        position: SocksFrontendPosition,
        caller_cancelled: bool,
    ) -> SocksFrontendFailure {
        SocksFrontendFailure {
            entry_id: self.entry_id,
            context: H1EstablishmentContext::new(None),
            socks_peer: self.peer,
            socks_local: self.local,
            admitted_at: self.admitted,
            handshake_deadline: self.handshake_deadline,
            establishment_deadline: self.establishment_deadline,
            at: Instant::now(),
            kind,
            position,
            counts: SocksFrontendIoCounts {
                read_calls: self.reads.load(Ordering::Relaxed),
                read_returned_bytes: self.read_bytes.load(Ordering::Relaxed),
                write_calls: self.writes.load(Ordering::Relaxed),
                write_returned_bytes: self.write_bytes.load(Ordering::Relaxed),
                software_waits: self.waits.load(Ordering::Relaxed),
                software_wait_requested_ns: self.wait_requested_ns.load(Ordering::Relaxed),
                software_wait_elapsed_ns: self.wait_elapsed_ns.load(Ordering::Relaxed),
            },
            caller_cancelled,
            io_kind: None,
            raw_os_error: None,
            cause_debug: String::new(),
            cause_truncated: false,
            source_chain_depth: 0,
            source_chain_truncated: false,
            handshake_error: None,
            session_error: None,
        }
    }

    fn emit(&self, event: SocksFrontendFailure) {
        self.sink
            .record(H1ClientDiagnosticEvent::SocksFrontendFailure(Box::new(
                event,
            )));
    }

    pub fn io_error(
        &self,
        position: SocksFrontendPosition,
        error: &io::Error,
        caller_cancelled: bool,
    ) {
        let mut event = self.event(
            SocksFrontendRecordKind::IoSource,
            position,
            caller_cancelled,
        );
        event.io_kind = Some(error.kind());
        event.raw_os_error = error.raw_os_error();
        let mut sources: [Option<&(dyn Error + 'static)>; 8] = [None; 8];
        let mut next = error
            .get_ref()
            .map(|source| source as &(dyn Error + 'static));
        let mut depth = 0;
        for slot in &mut sources {
            let Some(source) = next else {
                break;
            };
            *slot = Some(source);
            depth += 1;
            next = source.source();
        }
        (event.cause_debug, event.cause_truncated) = super::establishment_cause(&IoChain {
            error,
            sources: sources.get(..depth).unwrap_or(&sources),
        });
        event.source_chain_depth = depth;
        event.source_chain_truncated = next.is_some();
        event.cause_truncated |= event.source_chain_truncated;
        self.emit(event);
    }

    pub fn zero_return(&self, position: SocksFrontendPosition, caller_cancelled: bool) {
        self.emit(self.event(
            SocksFrontendRecordKind::ZeroReturn,
            position,
            caller_cancelled,
        ));
    }

    pub fn handshake_mapped(&self, error: SocksHandshakeIoError, caller_cancelled: bool) {
        let mut event = self.event(
            SocksFrontendRecordKind::HandshakeMapped,
            self.position("perform_socks_handshake_return"),
            caller_cancelled,
        );
        event.handshake_error = Some(error);
        // Only the target/credential-redacted enum is formatted, never machine/plan/buffer.
        (event.cause_debug, event.cause_truncated) = super::establishment_cause(&error);
        self.emit(event);
    }

    pub fn session_returned(&self, error: SocksSessionError, caller_cancelled: bool) {
        let mut position = self.position("serve_socks_session_inner_return");
        match error {
            SocksSessionError::ReplyDeadlineExceeded { code, committed }
            | SocksSessionError::ReplySocketControl {
                code, committed, ..
            }
            | SocksSessionError::ReplySocketRestoreFailed {
                code, committed, ..
            }
            | SocksSessionError::ReplyWriteZero { code, committed }
            | SocksSessionError::ReplyWrite {
                code, committed, ..
            }
            | SocksSessionError::ReplyTimeoutControl {
                code, committed, ..
            } => {
                position.reply_code = Some(code);
                position.committed = Some(committed);
            }
            _ => {}
        }
        let mut event = self.event(
            SocksFrontendRecordKind::SessionReturned,
            position,
            caller_cancelled,
        );
        event.session_error = Some(error);
        (event.cause_debug, event.cause_truncated) = super::establishment_cause(&error);
        self.emit(event);
    }
}

struct IoChain<'a> {
    error: &'a io::Error,
    sources: &'a [Option<&'a (dyn Error + 'static)>],
}

impl fmt::Debug for IoChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoSource")
            .field("error", self.error)
            .field("sources", &self.sources)
            .finish()
    }
}
