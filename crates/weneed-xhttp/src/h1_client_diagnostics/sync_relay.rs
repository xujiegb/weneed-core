// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Default-off, value-only Sync H1 relay failure observations.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use super::{H1ClientDiagnosticEvent, H1ClientDiagnostics, H1EstablishmentContext};
use crate::SocksRelayDirection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1SyncRelayRecordKind {
    IoError,
    ZeroWrite,
    ClassifiedTerminal,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct H1SyncRelayIoCounts {
    pub read_calls: u64,
    /// Successful Read return values only; an Err may have modified its buffer.
    pub read_returned_bytes: u64,
    pub write_calls: u64,
    /// Successful Write return values, not wire bytes or an ACK inference.
    pub write_returned_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct H1SyncRelayPosition {
    pub stage: &'static str,
    pub direction: Option<SocksRelayDirection>,
    /// Bytes offered by this particular call, when it is a Read or Write.
    pub offered: Option<usize>,
    /// Successfully written bytes in the current original prefix/read buffer.
    pub committed: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct H1SyncRelayFlags {
    pub caller_cancelled: bool,
    /// None before the original `RelayAbort` has been constructed.
    pub relay_aborted: Option<bool>,
    pub packet_stop: Option<bool>,
    pub packet_write_closing: Option<bool>,
}

#[derive(Debug)]
pub struct H1SyncRelayFailure {
    pub relay_id: u64,
    /// A separate namespace: neither a Core accept ID nor a native session ID.
    pub context: H1EstablishmentContext,
    pub at: Instant,
    pub kind: H1SyncRelayRecordKind,
    pub position: H1SyncRelayPosition,
    pub socks_peer: Option<SocketAddr>,
    pub socks_local: Option<SocketAddr>,
    pub initial_prefix_bytes: usize,
    pub uplink: H1SyncRelayIoCounts,
    pub downlink: H1SyncRelayIoCounts,
    pub flags: H1SyncRelayFlags,
    pub io_kind: Option<io::ErrorKind>,
    pub raw_os_error: Option<i32>,
    pub cause_debug: String,
    pub cause_truncated: bool,
    pub source_chain_depth: usize,
    pub source_chain_truncated: bool,
}

/// This context may outlive transport teardown. It owns only a sink and IDs.
pub struct SyncH1RelayContext {
    sink: Arc<H1ClientDiagnostics>,
    relay_id: u64,
    context: H1EstablishmentContext,
}

impl SyncH1RelayContext {
    pub fn new(sink: &Arc<H1ClientDiagnostics>, session: Option<&str>) -> Arc<Self> {
        let mut context = H1EstablishmentContext::new(None);
        if let Some(session) = session {
            context.bind_protocol(session);
        }
        Arc::new(Self {
            sink: Arc::clone(sink),
            relay_id: sink.next_identity(),
            context,
        })
    }
}

#[derive(Default)]
struct Counters {
    reads: AtomicU64,
    read_bytes: AtomicU64,
    writes: AtomicU64,
    written_bytes: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> H1SyncRelayIoCounts {
        H1SyncRelayIoCounts {
            read_calls: self.reads.load(Ordering::Relaxed),
            read_returned_bytes: self.read_bytes.load(Ordering::Relaxed),
            write_calls: self.writes.load(Ordering::Relaxed),
            write_returned_bytes: self.written_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Optional Box in `RelayAbort`. No reference to `RelayAbort`, target or endpoint.
pub struct SyncRelayObservation {
    context: Arc<SyncH1RelayContext>,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    initial_prefix_bytes: usize,
    counters: [Counters; 2],
}

impl SyncRelayObservation {
    #[must_use]
    pub fn new(
        context: Arc<SyncH1RelayContext>,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        initial_prefix_bytes: usize,
    ) -> Box<Self> {
        Box::new(Self {
            context,
            peer,
            local,
            initial_prefix_bytes,
            counters: [Counters::default(), Counters::default()],
        })
    }
    fn counter(&self, direction: SocksRelayDirection) -> &Counters {
        let [uplink, downlink] = &self.counters;
        match direction {
            SocksRelayDirection::Uplink => uplink,
            SocksRelayDirection::Downlink => downlink,
        }
    }
    pub fn read_started(&self, direction: SocksRelayDirection) {
        self.counter(direction)
            .reads
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn read_returned(&self, direction: SocksRelayDirection, bytes: usize) {
        self.counter(direction)
            .read_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub fn write_started(&self, direction: SocksRelayDirection) {
        self.counter(direction)
            .writes
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn write_returned(&self, direction: SocksRelayDirection, bytes: usize) {
        self.counter(direction)
            .written_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn io_error(
        &self,
        position: H1SyncRelayPosition,
        error: &io::Error,
        flags: H1SyncRelayFlags,
    ) {
        let at = Instant::now();
        // Capture the available typed source chain before callers reduce it to kind.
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
        let (cause_debug, text_truncated) = super::establishment_cause(&IoChain {
            error,
            sources: sources.get(..depth).unwrap_or(&sources),
        });
        self.emit(SyncRelayEmit {
            at,
            position,
            kind: H1SyncRelayRecordKind::IoError,
            flags,
            io_kind: Some(error.kind()),
            raw_os_error: error.raw_os_error(),
            cause_debug,
            cause_truncated: text_truncated || next.is_some(),
            source_chain_depth: depth,
            source_chain_truncated: next.is_some(),
        });
    }

    pub fn zero_write(&self, position: H1SyncRelayPosition, flags: H1SyncRelayFlags) {
        self.emit(SyncRelayEmit {
            at: Instant::now(),
            position,
            kind: H1SyncRelayRecordKind::ZeroWrite,
            flags,
            io_kind: None,
            raw_os_error: None,
            cause_debug: "Write returned Ok(0)".to_owned(),
            cause_truncated: false,
            source_chain_depth: 0,
            source_chain_truncated: false,
        });
    }

    pub fn terminal(&self, raw: &dyn fmt::Debug, flags: H1SyncRelayFlags) {
        let at = Instant::now();
        let (text, truncated) = super::establishment_cause(&raw);
        self.emit(SyncRelayEmit {
            at,
            position: H1SyncRelayPosition {
                stage: "classified_terminal",
                direction: None,
                offered: None,
                committed: None,
            },
            kind: H1SyncRelayRecordKind::ClassifiedTerminal,
            flags,
            io_kind: None,
            raw_os_error: None,
            cause_debug: text,
            cause_truncated: truncated,
            source_chain_depth: 0,
            source_chain_truncated: false,
        });
    }

    fn emit(&self, record: SyncRelayEmit) {
        self.context
            .sink
            .record(H1ClientDiagnosticEvent::SyncRelayFailure(Box::new(
                H1SyncRelayFailure {
                    relay_id: self.context.relay_id,
                    context: self.context.context,
                    at: record.at,
                    kind: record.kind,
                    position: record.position,
                    socks_peer: self.peer,
                    socks_local: self.local,
                    initial_prefix_bytes: self.initial_prefix_bytes,
                    // Independent atomic observations, not a global cross-direction transaction.
                    uplink: self.counters[0].snapshot(),
                    downlink: self.counters[1].snapshot(),
                    flags: record.flags,
                    io_kind: record.io_kind,
                    raw_os_error: record.raw_os_error,
                    cause_debug: record.cause_debug,
                    cause_truncated: record.cause_truncated,
                    source_chain_depth: record.source_chain_depth,
                    source_chain_truncated: record.source_chain_truncated,
                },
            )));
    }
}

struct SyncRelayEmit {
    at: Instant,
    position: H1SyncRelayPosition,
    kind: H1SyncRelayRecordKind,
    flags: H1SyncRelayFlags,
    io_kind: Option<io::ErrorKind>,
    raw_os_error: Option<i32>,
    cause_debug: String,
    cause_truncated: bool,
    source_chain_depth: usize,
    source_chain_truncated: bool,
}

struct IoChain<'a> {
    error: &'a io::Error,
    sources: &'a [Option<&'a (dyn Error + 'static)>],
}
impl fmt::Debug for IoChain<'_> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "io={:?}", self.error)?;
        for (index, source) in self.sources.iter().enumerate() {
            if let Some(source) = source {
                write!(output, "; source[{index}]={source:?}")?;
            }
        }
        Ok(())
    }
}
