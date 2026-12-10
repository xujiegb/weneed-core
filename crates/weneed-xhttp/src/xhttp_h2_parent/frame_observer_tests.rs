// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::task::Waker;

fn frame(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let Ok(length) = u32::try_from(payload.len()) else {
        panic!("test frame payload length exceeds u32");
    };
    assert!(length <= 0x00ff_ffff, "test frame payload exceeds H2 length field");
    let mut bytes = Vec::from(&length.to_be_bytes()[1..]);
    bytes.extend_from_slice(&[kind, 0]);
    bytes.extend_from_slice(&stream.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn rst(stream: u32, reason: u32) -> Vec<u8> {
    frame(3, stream, &reason.to_be_bytes())
}
fn goaway(last_stream: u32, reason: u32, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::from(last_stream.to_be_bytes());
    body.extend_from_slice(&reason.to_be_bytes());
    body.extend_from_slice(tail);
    frame(7, 0, &body)
}

#[test]
fn all_fragment_sizes_preserve_rst_goaway_identity_and_skip_ordinary_payload() {
    let fake_control = rst(999, 2);
    let mut stream = frame(0, 1, &fake_control);
    stream.extend(rst(7, 8));
    stream.extend(goaway(0x8000_0009, 0, b"debug-data-is-not-retained"));
    for received in [true, false] {
        let mut bytes = if received {
            Vec::new()
        } else {
            PREFACE.to_vec()
        };
        bytes.extend_from_slice(&stream);
        for chunk in 1..=bytes.len() {
            let observer = ControlObserver::default();
            let mut parser = FrameObserver::new(received, 17, 23, observer.clone());
            for piece in bytes.chunks(chunk) {
                parser.feed(piece);
            }
            parser.finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
            let snapshot = observer.snapshot();
            let report = if received {
                snapshot.received
            } else {
                snapshot.io_accepted
            };
            assert_eq!(
                report.complete_rst_frames, 1,
                "direction={received} chunk={chunk}"
            );
            assert_eq!(report.complete_goaway_frames, 1);
            assert_eq!(report.partial_terminal_boundaries, 0);
            let reset = report.last_rst.unwrap();
            assert_eq!(
                (
                    reset.connection_id,
                    reset.owner_id,
                    reset.stream_id,
                    reset.error_code
                ),
                (17, 23, 7, 8)
            );
            let away = report.last_goaway.unwrap();
            assert_eq!(away.goaway_last_stream_id, Some(9));
            assert!(away.goaway_last_stream_reserved_bit);
            assert!(away.sequence > reset.sequence);
            assert_eq!(report.unknown_frame_headers, 0);
        }
    }
}

#[test]
fn goaway_prefix_is_not_a_complete_frame_until_debug_tail_arrives() {
    let bytes = goaway(11, 2, b"tail");
    for cutoff in 0..bytes.len() {
        let observer = ControlObserver::default();
        let mut parser = FrameObserver::new(true, 1, 2, observer.clone());
        parser.feed(&bytes[..cutoff]);
        assert_eq!(observer.snapshot().received.complete_goaway_frames, 0);
        assert!(observer.snapshot().received.last_goaway.is_none());
        parser.finish(H2ControlObservationBoundaryKind::ReadEof);
        assert_eq!(
            observer.snapshot().received.partial_terminal_boundaries,
            u64::from(cutoff != 0)
        );
    }
    let observer = ControlObserver::default();
    let mut parser = FrameObserver::new(true, 1, 2, observer.clone());
    parser.feed(&bytes[..bytes.len() - 1]);
    assert_eq!(observer.snapshot().received.complete_goaway_frames, 0);
    parser.feed(&bytes[bytes.len() - 1..]);
    assert_eq!(observer.snapshot().received.complete_goaway_frames, 1);
}

#[test]
fn malformed_unknown_and_unknown_reason_are_explicit_without_resynchronization() {
    let observer = ControlObserver::default();
    let mut parser = FrameObserver::new(true, 3, 4, observer.clone());
    let mut bytes = frame(3, 1, &[0; 3]); // short reset
    bytes.extend(rst(0, 8)); // RST connection stream is structurally invalid
    bytes.extend(frame(7, 1, &[0; 8])); // GOAWAY nonzero stream
    bytes.extend(frame(7, 0, &[0; 7])); // short GOAWAY
    bytes.extend(frame(0xfe, 5, &rst(777, 1))); // unknown payload must remain opaque
    bytes.extend(rst(9, u32::MAX));
    parser.feed(&bytes);
    let report = observer.snapshot().received;
    assert_eq!(report.malformed_control_headers, 4);
    assert_eq!(report.unknown_frame_headers, 1);
    assert_eq!(report.complete_rst_frames, 1);
    assert_eq!(report.complete_goaway_frames, 0);
    assert_eq!(report.unknown_error_code_frames, 1);
    assert_eq!(report.last_rst.unwrap().error_code, u32::MAX);
}

#[test]
fn bad_or_partial_client_preface_is_not_scanned_for_invented_frames() {
    for accepted in 0_u8..24 {
        let observer = ControlObserver::default();
        let mut parser = FrameObserver::new(false, 5, 6, observer.clone());
        parser.feed(&PREFACE[..usize::from(accepted)]);
        parser.finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
        let report = observer.snapshot().io_accepted;
        assert_eq!(report.partial_terminal_boundaries, 1);
        assert_eq!(
            report.last_boundary.unwrap().client_preface_bytes_remaining,
            24 - accepted
        );
    }
    let observer = ControlObserver::default();
    let mut parser = FrameObserver::new(false, 5, 6, observer.clone());
    let bytes = [b"WRONG".as_slice(), PREFACE, &rst(1, 8)].concat();
    parser.feed(&bytes);
    parser.finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
    let report = observer.snapshot().io_accepted;
    assert_eq!(report.client_preface_mismatches, 1);
    assert_eq!(report.bytes_after_preface_desync, bytes.len() as u64);
    assert_eq!(report.complete_rst_frames, 0);
}

#[test]
fn maximum_length_payload_stays_fixed_storage_and_truncation_is_explicit() {
    let observer = ControlObserver::default();
    let mut parser = FrameObserver::new(true, 9, 10, observer.clone());
    parser.feed(&[255, 255, 255, 0, 0, 0, 0, 0, 1, 11, 22]);
    parser.finish(H2ControlObservationBoundaryKind::ReadEof);
    parser.finish(H2ControlObservationBoundaryKind::IoOwnerDropStarted);
    let report = observer.snapshot().received;
    assert_eq!(report.terminal_boundaries, 1);
    assert_eq!(report.partial_terminal_boundaries, 1);
    assert_eq!(
        report.last_boundary.unwrap().remaining_frame_payload_bytes,
        0x00ff_ffff - 2
    );
    assert_eq!(std::mem::size_of_val(&parser.header), 9);
    assert_eq!(std::mem::size_of_val(&parser.prefix), 8);
    assert_eq!(parser.prefix, [0; 8]);
    println!(
        "H2_CONTROL_OBSERVER_LAYOUT|parser_bytes={}|report_bytes={}|no_heap_payload_storage=true",
        std::mem::size_of::<FrameObserver>(),
        std::mem::size_of::<H2ControlFrameReport>()
    );
}

#[derive(Default)]
struct ScriptIo {
    accepted: Vec<u8>,
    write_limit: usize,
    calls: usize,
    vectored_calls: usize,
    pending_once: bool,
    error_once: Option<io::ErrorKind>,
    read: Vec<u8>,
    read_offset: usize,
}
impl AsyncWrite for ScriptIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.calls += 1;
        if std::mem::take(&mut this.pending_once) {
            return Poll::Pending;
        }
        if let Some(kind) = this.error_once.take() {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        let count = bytes.len().min(this.write_limit);
        this.accepted.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.vectored_calls += 1;
        let mut remaining = this.write_limit;
        let before = this.accepted.len();
        for bytes in buffers {
            let count = remaining.min(bytes.len());
            this.accepted.extend_from_slice(&bytes[..count]);
            remaining -= count;
            if remaining == 0 {
                break;
            }
        }
        Poll::Ready(Ok(this.accepted.len() - before))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for ScriptIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let count = (this.read.len() - this.read_offset)
            .min(buffer.remaining())
            .min(3);
        buffer.put_slice(&this.read[this.read_offset..this.read_offset + count]);
        this.read_offset += count;
        Poll::Ready(Ok(()))
    }
}

#[test]
fn partial_vectored_write_counts_only_accepted_prefix_and_preserves_exact_delegation() {
    let observer = ControlObserver::default();
    let mut io = ObservedIo::new(
        ScriptIo {
            write_limit: 7,
            pending_once: true,
            ..Default::default()
        },
        observer.clone(),
        41,
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(io.is_write_vectored());
    assert!(Pin::new(&mut io).poll_write(&mut cx, PREFACE).is_pending());
    assert_eq!(io.inner.accepted.len(), 0);
    let mut offset = 0;
    while offset < PREFACE.len() {
        let Poll::Ready(Ok(count)) = Pin::new(&mut io).poll_write(&mut cx, &PREFACE[offset..])
        else {
            panic!("scripted write")
        };
        offset += count;
    }
    let reset = rst(11, 8);
    let extra = rst(13, 2);
    io.inner.write_limit = reset.len() - 1;
    let buffers = [
        io::IoSlice::new(&reset[..5]),
        io::IoSlice::new(&reset[5..]),
        io::IoSlice::new(&extra),
    ];
    let result = Pin::new(&mut io).poll_write_vectored(&mut cx, &buffers);
    assert!(matches!(result, Poll::Ready(Ok(n)) if n == reset.len()-1));
    assert_eq!(observer.snapshot().io_accepted.complete_rst_frames, 0);
    io.inner.write_limit = 1;
    let result = Pin::new(&mut io).poll_write_vectored(
        &mut cx,
        &[
            io::IoSlice::new(&reset[reset.len() - 1..]),
            io::IoSlice::new(&extra),
        ],
    );
    assert!(matches!(result, Poll::Ready(Ok(1))));
    assert_eq!(io.inner.vectored_calls, 2);
    assert_eq!(observer.snapshot().io_accepted.complete_rst_frames, 1);
    assert_eq!(
        io.inner.accepted,
        [PREFACE.as_slice(), reset.as_slice()].concat()
    );
    let fact = observer.snapshot().io_accepted.last_rst.unwrap();
    assert_eq!((fact.owner_id, fact.stream_id), (41, 11));
    io.inner.error_once = Some(io::ErrorKind::BrokenPipe);
    assert!(
        matches!(Pin::new(&mut io).poll_write(&mut cx, &extra), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe)
    );
    assert_eq!(observer.snapshot().io_accepted.io_error_calls, 1);
    assert_eq!(observer.snapshot().io_accepted.complete_rst_frames, 1);
    drop(io);
    assert_eq!(observer.snapshot().io_instances_attached, 1);
    assert_eq!(observer.snapshot().io_instances_drop_started, 1);
}

#[test]
fn read_observes_only_new_filled_bytes_and_zero_capacity_is_not_eof() {
    let observer = ControlObserver::default();
    let mut io = ObservedIo::new(
        ScriptIo {
            read: rst(1, 8),
            ..Default::default()
        },
        observer.clone(),
        51,
    );
    let mut cx = Context::from_waker(Waker::noop());
    let mut empty = [];
    assert!(matches!(
        Pin::new(&mut io).poll_read(&mut cx, &mut ReadBuf::new(&mut empty)),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(observer.snapshot().received.terminal_boundaries, 0);
    while io.inner.read_offset != io.inner.read.len() {
        let mut bytes = [0; 32];
        let mut buffer = ReadBuf::new(&mut bytes);
        buffer.put_slice(b"old-filled");
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buffer),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(&buffer.filled()[..10], b"old-filled");
    }
    assert_eq!(observer.snapshot().received.complete_rst_frames, 1);
    let mut bytes = [0; 1];
    assert!(matches!(
        Pin::new(&mut io).poll_read(&mut cx, &mut ReadBuf::new(&mut bytes)),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(observer.snapshot().received.terminal_boundaries, 1);
    drop(io);
    assert_eq!(observer.snapshot().received.terminal_boundaries, 1);
}

#[test]
fn aggregate_last_facts_follow_event_sequence_and_connections_never_use_pointer_identity() {
    let observer1 = ControlObserver::default();
    let observer2 = ControlObserver::default();
    let mut io1 = ObservedIo::new(ScriptIo::default(), observer1.clone(), 1);
    let mut io2 = ObservedIo::new(ScriptIo::default(), observer2.clone(), 2);
    io1.received.feed(&rst(1, 8));
    io2.received.feed(&rst(3, 2));
    let fact1 = observer1.snapshot().received.last_rst.unwrap();
    let fact2 = observer2.snapshot().received.last_rst.unwrap();
    assert_ne!(fact1.connection_id, fact2.connection_id);
    assert!(fact2.sequence > fact1.sequence);
    let mut report = observer2.snapshot();
    report.merge(observer1.snapshot());
    assert_eq!(report.received.complete_rst_frames, 2);
    assert_eq!(report.received.last_rst, Some(fact2));
    assert_eq!(report.io_accepted.complete_rst_frames, 0);
}
