// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read-only H2 plaintext framing observations. These are NOT h2 acceptance,
//! application success, peer receipt, or flow-control decisions. No HPACK,
//! DATA payload, GOAWAY debug data, authority, or credentials are retained.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
static NEXT_FACT: AtomicU64 = AtomicU64::new(1);

/// Source is determined by the containing `received` or `io_accepted` report.
/// A complete frame is structurally complete at this IO boundary only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2ControlFrameFact {
    /// Process-local observer event order, not a cross-process clock.
    pub sequence: u64,
    /// One new monotonically assigned identity per wrapped driver IO instance.
    pub connection_id: u64,
    /// Existing Sync worker ID or Native registry-entry ID, scoped to its endpoint.
    /// Native registry entries start at zero, so zero is a valid real owner ID.
    /// Direct-driver fixtures may also use zero: registration cannot be inferred
    /// from the number alone. Use the containing registry and `connection_id`.
    pub owner_id: u64,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub error_code: u32,
    /// GOAWAY's lower 31 bits; RST leaves this N/A.
    pub goaway_last_stream_id: Option<u32>,
    /// Raw reserved bits are observed, never interpreted as a policy decision.
    pub stream_reserved_bit: bool,
    pub goaway_last_stream_reserved_bit: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2ControlObservationBoundaryKind {
    UnknownFrameType,
    MalformedControlHeader,
    ClientPrefaceMismatch,
    IoError(io::ErrorKind),
    ReadEof,
    WriteShutdownAccepted,
    IoOwnerDropStarted,
    BytesAfterTerminal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2ControlObservationBoundary {
    pub sequence: u64,
    pub connection_id: u64,
    pub owner_id: u64,
    pub kind: H2ControlObservationBoundaryKind,
    pub partial_header_bytes: u8,
    pub remaining_frame_payload_bytes: u32,
    pub client_preface_bytes_remaining: u8,
    pub frame_type: Option<u8>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2ControlDirectionReport {
    pub complete_rst_frames: u64,
    pub complete_goaway_frames: u64,
    pub unknown_error_code_frames: u64,
    pub malformed_control_headers: u64,
    pub unknown_frame_headers: u64,
    pub client_preface_mismatches: u64,
    pub io_error_calls: u64,
    pub terminal_boundaries: u64,
    pub partial_terminal_boundaries: u64,
    pub bytes_after_terminal: u64,
    /// Opaque bytes skipped after a preface mismatch, published at termination.
    pub bytes_after_preface_desync: u64,
    pub last_rst: Option<H2ControlFrameFact>,
    pub last_goaway: Option<H2ControlFrameFact>,
    pub last_boundary: Option<H2ControlObservationBoundary>,
}

impl H2ControlDirectionReport {
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn merge(&mut self, other: Self) {
        macro_rules! counts { ($($field:ident),+ $(,)?) => { $(self.$field = self.$field.saturating_add(other.$field);)+ }; }
        counts!(
            complete_rst_frames,
            complete_goaway_frames,
            unknown_error_code_frames,
            malformed_control_headers,
            unknown_frame_headers,
            client_preface_mismatches,
            io_error_calls,
            terminal_boundaries,
            partial_terminal_boundaries,
            bytes_after_terminal,
            bytes_after_preface_desync
        );
        for (current, incoming) in [
            (&mut self.last_rst, other.last_rst),
            (&mut self.last_goaway, other.last_goaway),
        ] {
            if incoming.is_some_and(|fact| current.is_none_or(|old| fact.sequence > old.sequence)) {
                *current = incoming;
            }
        }
        if other.last_boundary.is_some_and(|fact| {
            self.last_boundary
                .is_none_or(|old| fact.sequence > old.sequence)
        }) {
            self.last_boundary = other.last_boundary;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2ControlFrameReport {
    pub response_completion: super::ResponseCompletionReport,
    pub io_instances_attached: u64,
    pub io_instances_drop_started: u64,
    /// Actual newly filled plaintext bytes returned by the underlying `AsyncRead`.
    pub received: H2ControlDirectionReport,
    /// Only bytes accepted by the underlying write's successful Ok(n).
    pub io_accepted: H2ControlDirectionReport,
}

impl H2ControlFrameReport {
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn merge(&mut self, other: Self) {
        self.response_completion.merge(other.response_completion);
        self.io_instances_attached = self
            .io_instances_attached
            .saturating_add(other.io_instances_attached);
        self.io_instances_drop_started = self
            .io_instances_drop_started
            .saturating_add(other.io_instances_drop_started);
        self.received.merge(other.received);
        self.io_accepted.merge(other.io_accepted);
    }
}

/// One bounded aggregate; never stores a connection or frame history.
#[derive(Clone, Default)]
pub struct ControlObserver(Arc<ControlState>);
#[derive(Default)]
struct ControlState {
    report: Mutex<H2ControlFrameReport>,
    witness: std::sync::OnceLock<super::response_complete60::Registry>,
}
impl ControlObserver {
    pub fn begin_response_open(
        &self,
        owner: u64,
        connection: u64,
        assigned: u32,
    ) -> super::response_complete60::OpenGuard {
        let registry = self
            .0
            .witness
            .get_or_init(super::response_complete60::Registry::default);
        if connection == 0 {
            return registry.unavailable_open(owner);
        }
        registry.attach(owner, connection);
        registry.assigned(owner, connection, assigned);
        registry.begin_open(owner)
    }
    pub fn note_assigned(&self, owner: u64, connection: u64, stream: u32) {
        if let Some(registry) = self.0.witness.get() {
            registry.assigned(owner, connection, stream);
        }
    }
    pub fn snapshot(&self) -> H2ControlFrameReport {
        let mut report = *self
            .0
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(registry) = self.0.witness.get() {
            report.response_completion = registry.snapshot();
        }
        report
    }
    fn update(&self, received: bool, update: impl FnOnce(&mut H2ControlDirectionReport)) {
        let mut state = self
            .0
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(if received {
            &mut state.received
        } else {
            &mut state.io_accepted
        });
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ObservationState {
    Active,
    Desynchronized,
    Terminal,
}

/// Eight framing bytes cover RST/GOAWAY prefixes and DATA pad length; never application payload.
struct FrameObserver {
    header: [u8; 9],
    header_used: u8,
    prefix: [u8; 8],
    prefix_used: u8,
    preface_used: u8,
    state: ObservationState,
    desync_bytes: u64,
    in_payload: bool,
    remaining: u32,
    frame_length: u32,
    structural_control: bool,
    received: bool,
    connection_id: u64,
    owner_id: u64,
    observer: ControlObserver,
}

impl FrameObserver {
    fn new(received: bool, connection_id: u64, owner_id: u64, observer: ControlObserver) -> Self {
        Self {
            header: [0; 9],
            header_used: 0,
            prefix: [0; 8],
            prefix_used: 0,
            preface_used: 0,
            state: ObservationState::Active,
            desync_bytes: 0,
            in_payload: false,
            remaining: 0,
            frame_length: 0,
            structural_control: false,
            received,
            connection_id,
            owner_id,
            observer,
        }
    }
    fn boundary(&self, kind: H2ControlObservationBoundaryKind) -> H2ControlObservationBoundary {
        H2ControlObservationBoundary {
            sequence: NEXT_FACT.fetch_add(1, Ordering::Relaxed),
            connection_id: self.connection_id,
            owner_id: self.owner_id,
            kind,
            partial_header_bytes: if self.in_payload { 0 } else { self.header_used },
            remaining_frame_payload_bytes: self.remaining,
            client_preface_bytes_remaining: if self.received {
                0
            } else {
                24 - self.preface_used
            },
            frame_type: (self.in_payload || self.header_used >= 4).then_some(self.header[3]),
        }
    }
    fn abnormal(&self, kind: H2ControlObservationBoundaryKind) {
        let boundary = self.boundary(kind);
        self.observer.update(self.received, |report| {
            match kind {
                H2ControlObservationBoundaryKind::UnknownFrameType => {
                    report.unknown_frame_headers = report.unknown_frame_headers.saturating_add(1);
                }
                H2ControlObservationBoundaryKind::MalformedControlHeader => {
                    report.malformed_control_headers =
                        report.malformed_control_headers.saturating_add(1);
                }
                H2ControlObservationBoundaryKind::ClientPrefaceMismatch => {
                    report.client_preface_mismatches =
                        report.client_preface_mismatches.saturating_add(1);
                }
                H2ControlObservationBoundaryKind::IoError(_) => {
                    report.io_error_calls = report.io_error_calls.saturating_add(1);
                }
                _ => {}
            }
            report.last_boundary = Some(boundary);
        });
    }
    fn finish(&mut self, kind: H2ControlObservationBoundaryKind) {
        if self.state == ObservationState::Terminal {
            return;
        }
        let boundary = self.boundary(kind);
        let partial = self.header_used != 0
            || self.remaining != 0
            || (!self.received && self.preface_used != 24);
        self.observer.update(self.received, |report| {
            report.terminal_boundaries = report.terminal_boundaries.saturating_add(1);
            report.partial_terminal_boundaries = report
                .partial_terminal_boundaries
                .saturating_add(u64::from(partial));
            report.bytes_after_preface_desync = report
                .bytes_after_preface_desync
                .saturating_add(self.desync_bytes);
            report.last_boundary = Some(boundary);
        });
        self.state = ObservationState::Terminal;
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep incremental HTTP/2 preface, 9-byte header, and control-payload parsing in one state machine"
    )]
    fn feed(&mut self, mut bytes: &[u8]) {
        if self.state == ObservationState::Terminal {
            if !bytes.is_empty() {
                let boundary = self.boundary(H2ControlObservationBoundaryKind::BytesAfterTerminal);
                self.observer.update(self.received, |report| {
                    report.bytes_after_terminal = report
                        .bytes_after_terminal
                        .saturating_add(bytes.len() as u64);
                    report.last_boundary = Some(boundary);
                });
            }
            return;
        }
        while !bytes.is_empty() {
            if self.state == ObservationState::Desynchronized {
                self.desync_bytes = self.desync_bytes.saturating_add(bytes.len() as u64);
                return;
            }
            if !self.received && self.preface_used < 24 {
                let Some((&first, rest)) = bytes.split_first() else {
                    break;
                };
                if PREFACE.get(usize::from(self.preface_used)) != Some(&first) {
                    self.abnormal(H2ControlObservationBoundaryKind::ClientPrefaceMismatch);
                    self.state = ObservationState::Desynchronized;
                    continue;
                }
                self.preface_used += 1;
                bytes = rest;
                continue;
            }
            if !self.in_payload {
                let begin = usize::from(self.header_used);
                let count = bytes.len().min(9 - begin);
                let Some((head, rest)) = bytes.split_at_checked(count) else {
                    break;
                };
                if let Some(dst) = self.header.get_mut(begin..begin + count) {
                    dst.copy_from_slice(head);
                }
                self.header_used = self
                    .header_used
                    .saturating_add(u8::try_from(count).unwrap_or(9));
                bytes = rest;
                if self.header_used != 9 {
                    continue;
                }
                self.frame_length =
                    u32::from_be_bytes([0, self.header[0], self.header[1], self.header[2]]);
                self.remaining = self.frame_length;
                self.in_payload = true;
                self.prefix_used = 0;
                let stream_id = u32::from_be_bytes([
                    self.header[5],
                    self.header[6],
                    self.header[7],
                    self.header[8],
                ]) & 0x7fff_ffff;
                self.structural_control = match self.header[3] {
                    3 => self.frame_length == 4 && stream_id != 0,
                    7 => self.frame_length >= 8 && stream_id == 0,
                    _ => false,
                };
                if matches!(self.header[3], 3 | 7) && !self.structural_control {
                    self.abnormal(H2ControlObservationBoundaryKind::MalformedControlHeader);
                } else if self.header[3] > 9 {
                    self.abnormal(H2ControlObservationBoundaryKind::UnknownFrameType);
                }
                if self.remaining == 0 {
                    self.complete();
                }
                continue;
            }
            let count = bytes.len().min(self.remaining as usize);
            let Some((payload_head, rest)) = bytes.split_at_checked(count) else {
                break;
            };
            if self.structural_control || (self.header[3] == 0 && self.header[4] & 8 != 0) {
                let wanted: usize = if self.header[3] == 3 {
                    4
                } else if self.header[3] == 0 {
                    1
                } else {
                    8
                };
                let begin = usize::from(self.prefix_used);
                let copy = count.min(wanted.saturating_sub(begin));
                if let (Some(dst), Some(src)) = (
                    self.prefix.get_mut(begin..begin + copy),
                    payload_head.get(..copy),
                ) {
                    dst.copy_from_slice(src);
                }
                self.prefix_used = self
                    .prefix_used
                    .saturating_add(u8::try_from(copy).unwrap_or(8));
            }
            // DATA/HEADERS/etc and GOAWAY debug tails are skipped in one slice step.
            self.remaining = self
                .remaining
                .saturating_sub(u32::try_from(count).unwrap_or(self.remaining));
            bytes = rest;
            if self.remaining == 0 {
                self.complete();
            }
        }
    }
    fn complete(&mut self) {
        let raw_stream_id = u32::from_be_bytes([
            self.header[5],
            self.header[6],
            self.header[7],
            self.header[8],
        ]);
        let stream_id = raw_stream_id & 0x7fff_ffff;
        if self.received
            && matches!(self.header[3], 1 | 9)
            && let Some(registry) = self.observer.0.witness.get()
        {
            registry.headers(
                self.owner_id,
                self.connection_id,
                stream_id,
                self.header[3] == 1 && self.header[4] & 1 != 0,
            );
        }
        if self.received && self.header[3] == 0 {
            let padding =
                (self.header[4] & 8 != 0 && self.prefix_used == 1).then_some(self.prefix[0]);
            if let Some(registry) = self.observer.0.witness.get() {
                registry.data(
                    self.owner_id,
                    self.connection_id,
                    stream_id,
                    self.frame_length,
                    self.header[4],
                    padding,
                );
            }
        }
        if self.structural_control {
            let goaway = self.header[3] == 7;
            let first = u32::from_be_bytes([
                self.prefix[0],
                self.prefix[1],
                self.prefix[2],
                self.prefix[3],
            ]);
            let error_code = if goaway {
                u32::from_be_bytes([
                    self.prefix[4],
                    self.prefix[5],
                    self.prefix[6],
                    self.prefix[7],
                ])
            } else {
                first
            };
            let fact = H2ControlFrameFact {
                sequence: NEXT_FACT.fetch_add(1, Ordering::Relaxed),
                connection_id: self.connection_id,
                owner_id: self.owner_id,
                frame_type: self.header[3],
                flags: self.header[4],
                stream_id,
                error_code,
                goaway_last_stream_id: goaway.then_some(first & 0x7fff_ffff),
                stream_reserved_bit: raw_stream_id & 0x8000_0000 != 0,
                goaway_last_stream_reserved_bit: goaway && first & 0x8000_0000 != 0,
            };
            if self.received && !goaway
                && let Some(registry) = self.observer.0.witness.get()
            {
                registry.reset(
                    self.owner_id,
                    self.connection_id,
                    fact.stream_id,
                    fact.error_code,
                    fact.sequence,
                );
            }
            self.observer.update(self.received, |report| {
                if goaway {
                    report.complete_goaway_frames = report.complete_goaway_frames.saturating_add(1);
                    report.last_goaway = Some(fact);
                } else {
                    report.complete_rst_frames = report.complete_rst_frames.saturating_add(1);
                    report.last_rst = Some(fact);
                }
                report.unknown_error_code_frames = report
                    .unknown_error_code_frames
                    .saturating_add(u64::from(error_code > 13));
            });
        }
        self.in_payload = false;
        self.header_used = 0;
        self.prefix_used = 0;
        self.structural_control = false;
    }
}

/// Delegates every IO operation exactly once with the original buffers.
/// No polling, buffering, retry, timeout, wake, or protocol behavior is added.
pub struct ObservedIo<IO> {
    inner: IO,
    received: FrameObserver,
    accepted: FrameObserver,
    observer: ControlObserver,
}
impl<IO> ObservedIo<IO> {
    #[cfg(any(test, feature = "test-support"))]
    fn observe_test_io_boundary(&self, event: &'static str, error: Option<&io::Error>) {
        crate::h2_diag_observe::note_lifecycle_event(event, || {
            let io = error.map(|source| (source.kind(), source.raw_os_error()));
            format!(
                "owner={};connection={};io={io:?}",
                self.received.owner_id, self.received.connection_id,
            )
        });
    }

    pub fn connection_id(&self) -> u64 {
        self.received.connection_id
    }
    pub fn new(inner: IO, observer: ControlObserver, owner_id: u64) -> Self {
        let connection_id = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
        {
            let mut report = observer
                .0
                .report
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            report.io_instances_attached = report.io_instances_attached.saturating_add(1);
        }
        Self {
            inner,
            received: FrameObserver::new(true, connection_id, owner_id, observer.clone()),
            accepted: FrameObserver::new(false, connection_id, owner_id, observer.clone()),
            observer,
        }
    }
}
impl<IO> Drop for ObservedIo<IO> {
    fn drop(&mut self) {
        #[cfg(any(test, feature = "test-support"))]
        self.observe_test_io_boundary("client:io_drop_start", None);
        self.received
            .finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
        self.accepted
            .finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
        if let Some(registry) = self.observer.0.witness.get() {
            registry.detach(self.received.owner_id, self.received.connection_id);
        }
        let mut report = self
            .observer
            .0
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        report.io_instances_drop_started = report.io_instances_drop_started.saturating_add(1);
    }
}
impl<IO: AsyncRead + Unpin> AsyncRead for ObservedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let had_capacity = buffer.remaining() != 0;
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        match &result {
            Poll::Ready(Ok(())) => {
                let bytes = buffer.filled().get(before..).unwrap_or(&[]);
                if bytes.is_empty() && had_capacity {
                    this.received
                        .finish(H2ControlObservationBoundaryKind::ReadEof);
                } else {
                    this.received.feed(bytes);
                }
            }
            Poll::Ready(Err(error)) => this
                .received
                .abnormal(H2ControlObservationBoundaryKind::IoError(error.kind())),
            Poll::Pending => {}
        }
        result
    }
}
impl<IO: AsyncWrite + Unpin> AsyncWrite for ObservedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, bytes);
        match &result {
            Poll::Ready(Ok(count)) => this.accepted.feed(bytes.get(..*count).unwrap_or(bytes)),
            Poll::Ready(Err(error)) => this
                .accepted
                .abnormal(H2ControlObservationBoundaryKind::IoError(error.kind())),
            Poll::Pending => {}
        }
        result
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
        match &result {
            Poll::Ready(Ok(count)) => {
                let mut remaining = *count;
                for bytes in buffers {
                    let count = remaining.min(bytes.len());
                    this.accepted.feed(bytes.get(..count).unwrap_or(bytes));
                    remaining -= count;
                    if remaining == 0 {
                        break;
                    }
                }
            }
            Poll::Ready(Err(error)) => this
                .accepted
                .abnormal(H2ControlObservationBoundaryKind::IoError(error.kind())),
            Poll::Pending => {}
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.accepted
                .abnormal(H2ControlObservationBoundaryKind::IoError(error.kind()));
        }
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        #[cfg(any(test, feature = "test-support"))]
        if let Poll::Ready(outcome) = &result {
            this.observe_test_io_boundary("client:write_shutdown_ready", outcome.as_ref().err());
        }
        match &result {
            Poll::Ready(Ok(())) => this
                .accepted
                .finish(H2ControlObservationBoundaryKind::WriteShutdownAccepted),
            Poll::Ready(Err(error)) => this
                .accepted
                .abnormal(H2ControlObservationBoundaryKind::IoError(error.kind())),
            Poll::Pending => {}
        }
        result
    }
}

#[cfg(test)]
#[path = "frame_observer_tests.rs"]
mod tests;
