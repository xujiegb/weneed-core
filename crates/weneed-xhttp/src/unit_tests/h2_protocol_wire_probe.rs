// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixture-only ONE-byte length-preserving HPACK fault on guarded static output.
//! State commits only original IO Ok(n); no payload/credential capture or HPACK decoder.
use super::{Instant, Kind, Arc, Gate, AsyncRead, io, AsyncWrite};
use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

const PREVIEW: usize = 16 * 1024;
#[derive(Clone, Debug)]
pub struct Mutation {
    pub at: Instant,
    pub stream: u32,
    pub before: u8,
    pub after: u8,
    pub header_ordinal: usize,
}
#[derive(Clone, Default)]
struct Scanner {
    header: [u8; 9],
    header_bytes: usize,
    remaining: usize,
    payload_length: usize,
    kind: u8,
    flags: u8,
    stream: u32,
    headers: usize,
    changed: bool,
    invalid: bool,
    guarded_bytes: usize,
}
impl Scanner {
    fn byte(&mut self, original: u8, kind: Kind) -> (u8, Option<Mutation>) {
        if self.remaining == 0 {
            self.header[self.header_bytes] = original;
            self.header_bytes += 1;
            if self.header_bytes == 9 {
                self.header_bytes = 0;
                self.payload_length = (usize::from(self.header[0]) << 16)
                    | (usize::from(self.header[1]) << 8)
                    | usize::from(self.header[2]);
                self.remaining = self.payload_length;
                self.guarded_bytes = 0;
                self.kind = self.header[3];
                self.flags = self.header[4];
                self.stream =
                    u32::from_be_bytes(self.header[5..9].try_into().unwrap()) & 0x7fff_ffff;
                if self.kind == 1 {
                    self.headers += 1;
                }
            }
            return (original, None);
        }
        self.remaining -= 1;
        let offset = self.payload_length - self.remaining - 1;
        let target = match kind {
            Kind::BadHeaders => self.headers == 1,
            Kind::BadTrailers => self.headers == 2,
            _ => false,
        };
        if !self.changed && self.kind == 1 && target {
            // Exact encodings from the pinned original h2 encoder: charset
            // only matches a static NAME; accept-encoding matches its VALUE.
            let expected: &[u8] = if kind == Kind::BadHeaders {
                &[0x88, 0x90]
            } else {
                &[0x4f, 0x00, 0x90]
            };
            if self.payload_length != expected.len()
                || self.stream == 0
                || self.flags & 4 == 0
                || self.guarded_bytes != offset
                || expected.get(offset) != Some(&original)
                || (kind == Kind::BadTrailers && self.flags & 1 == 0)
            {
                self.invalid = true;
                return (original, None);
            }
            self.guarded_bytes += 1;
            if self.guarded_bytes < expected.len() {
                return (original, None);
            }
            let after = 0x88;
            self.changed = true;
            return (
                after,
                Some(Mutation {
                    at: Instant::now(),
                    stream: self.stream,
                    before: original,
                    after,
                    header_ordinal: self.headers,
                }),
            );
        }
        (original, None)
    }
    fn partial(&self) -> bool {
        self.header_bytes != 0 || self.remaining != 0
    }
}
pub(in crate::xhttp_h2_connection) struct WireIo<IO> {
    inner: IO,
    gate: Option<Arc<Gate>>,
    scanner: Scanner,
}
impl<IO> WireIo<IO> {
    pub(in crate::xhttp_h2_connection) fn new(inner: IO, gate: Option<Arc<Gate>>) -> Self {
        Self {
            inner,
            gate,
            scanner: Scanner::default(),
        }
    }
}
impl<IO: AsyncRead + Unpin> AsyncRead for WireIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<IO: AsyncWrite + Unpin> AsyncWrite for WireIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(gate) = self
            .gate
            .as_ref()
            .filter(|gate| gate.kind.mutates())
            .cloned()
        else {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        };
        let original = &buf[..buf.len().min(PREVIEW)];
        let mut preview = self.scanner.clone();
        let outgoing = original
            .iter()
            .map(|byte| preview.byte(*byte, gate.kind).0)
            .collect::<Vec<_>>();
        let result = Pin::new(&mut self.inner).poll_write(cx, &outgoing);
        if let Poll::Ready(Ok(n)) = &result {
            if *n > original.len() {
                gate.invalid("IO accepted more than supplied bounded preview");
                return Poll::Ready(Err(io::Error::other("invalid original IO count")));
            }
            for byte in &original[..*n] {
                if let (_, Some(fact)) = self.scanner.byte(*byte, gate.kind) {
                    gate.mutation(fact);
                }
            }
            if self.scanner.invalid {
                gate.invalid("static HPACK frame guard did not match original encoder output");
            }
        }
        result
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.gate.as_ref().is_some_and(|gate| gate.kind.mutates()) {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        let mut prefix = Vec::with_capacity(PREVIEW);
        for buf in bufs {
            let n = (PREVIEW - prefix.len()).min(buf.len());
            prefix.extend_from_slice(&buf[..n]);
            if prefix.len() == PREVIEW {
                break;
            }
        }
        self.as_mut().poll_write(cx, &prefix)
    }
    fn is_write_vectored(&self) -> bool {
        if self.gate.as_ref().is_some_and(|gate| gate.kind.mutates()) {
            true
        } else {
            self.inner.is_write_vectored()
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl<IO> Drop for WireIo<IO> {
    fn drop(&mut self) {
        if let Some(gate) = &self.gate
            && gate.kind.mutates() && self.scanner.partial()
        {
            gate.invalid("fault adapter IO ended inside a frame");
        }
    }
}

#[test]
fn static_header_fault_handles_every_fragment_without_early_commit() {
    let original = [0, 0, 2, 1, 4, 0, 0, 0, 1, 0x88, 0x90];
    for split in 0..=original.len() {
        let mut scanner = Scanner::default();
        let mut facts = Vec::new();
        let mut output = Vec::new();
        for part in [&original[..split], &original[split..]] {
            for byte in part {
                let (byte, fact) = scanner.byte(*byte, Kind::BadHeaders);
                output.push(byte);
                facts.extend(fact);
            }
        }
        assert_eq!(output[..10], original[..10]);
        assert_eq!(output[10], 0x88);
        assert_eq!(facts.len(), 1);
        assert!(!scanner.partial());
    }
    let mut scanner = Scanner::default();
    for byte in &original[..10] {
        assert!(scanner.byte(*byte, Kind::BadHeaders).1.is_none());
    }
    assert!(scanner.partial());
    assert!(!scanner.changed);
    let mut speculative = scanner.clone();
    assert!(speculative.byte(0x90, Kind::BadHeaders).1.is_some());
    assert!(
        !scanner.changed,
        "unaccepted preview cannot commit a mutation"
    );
    assert!(scanner.byte(0x90, Kind::BadHeaders).1.is_some());
}
#[test]
fn static_trailer_fault_requires_complete_guarded_second_header_block() {
    let first = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
    let trailer = [0, 0, 3, 1, 5, 0, 0, 0, 1, 0x4f, 0x00, 0x90];
    let mut scanner = Scanner::default();
    for byte in first {
        assert!(scanner.byte(byte, Kind::BadTrailers).1.is_none());
    }
    for byte in &trailer[..11] {
        assert!(scanner.byte(*byte, Kind::BadTrailers).1.is_none());
    }
    assert!(!scanner.changed);
    let (byte, fact) = scanner.byte(trailer[11], Kind::BadTrailers);
    assert_eq!(byte, 0x88);
    assert_eq!(fact.unwrap().header_ordinal, 2);
    let mut bad = Scanner::default();
    for byte in first {
        bad.byte(byte, Kind::BadTrailers);
    }
    for byte in &trailer[..11] {
        bad.byte(*byte, Kind::BadTrailers);
    }
    assert!(bad.byte(0x01, Kind::BadTrailers).1.is_none());
    assert!(bad.invalid);
    assert!(!bad.changed);
}

#[test]
fn wire_adapter_commits_only_actual_partial_vectored_n_and_never_pending_preview() {
    struct Sink {
        bytes: Vec<u8>,
        limit: usize,
        pending: bool,
    }
    impl AsyncWrite for Sink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                self.pending = false;
                return Poll::Pending;
            }
            let n = self.limit.min(bytes.len());
            self.bytes.extend_from_slice(&bytes[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let frame = [0, 0, 2, 1, 4, 0, 0, 0, 1, 0x88, 0x90];
    for limit in 1..=7 {
        let gate = Gate::register(Kind::BadHeaders).unwrap();
        let mut io = WireIo::new(
            Sink {
                bytes: Vec::new(),
                limit,
                pending: true,
            },
            Some(gate.clone()),
        );
        let mut context = Context::from_waker(std::task::Waker::noop());
        let offered = [IoSlice::new(&frame[..5]), IoSlice::new(&frame[5..])];
        assert!(
            Pin::new(&mut io)
                .poll_write_vectored(&mut context, &offered)
                .is_pending()
        );
        assert_eq!(io.inner.bytes, [] as [u8; 0]);
        assert!(gate.snapshot().mutations.is_empty());
        let mut accepted = 0;
        while accepted < frame.len() {
            let split = 5usize.max(accepted).min(frame.len());
            let offered = [
                IoSlice::new(&frame[accepted..split]),
                IoSlice::new(&frame[split..]),
            ];
            let Poll::Ready(Ok(n)) = Pin::new(&mut io).poll_write_vectored(&mut context, &offered)
            else {
                panic!("unexpected synthetic IO result");
            };
            assert!(n > 0 && n <= limit);
            accepted += n;
            assert_eq!(
                gate.snapshot().mutations.len(),
                usize::from(accepted == frame.len())
            );
        }
        assert_eq!(&io.inner.bytes[..9], &frame[..9]);
        assert_eq!(io.inner.bytes[10], 0x88);
        assert!(!gate.snapshot().invalid);
        drop(io);
        assert!(!gate.snapshot().invalid);
    }
}
