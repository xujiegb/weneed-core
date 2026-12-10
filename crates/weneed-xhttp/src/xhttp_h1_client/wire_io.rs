// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AmbiguousPacketFailure, Arc, CancellationToken, Duration, H1BodyFraming, H1ChunkDecoder,
    H1ClientFailureKind, H1CodecError, H1CodecLimits, H1ConnectionIo, H1HeadDecode,
    H1PacketConnector, H1ResponseHead, IO_CANCELLATION_POLL, IO_CHUNK_BYTES, Instant,
    MAX_INFORMATIONAL_RESPONSES, PACKET_ACK_HEADER_NAME, PacketCommittedOutcome, PacketHttpAck,
    PacketTerminalFailure, XhttpRequestCancellation, decode_h1_response_head, io,
};
use super::exchange_types::H1PreparedPacketRequest;
use super::pool::{H1PhysicalConnection, H1PoolInner};

pub(super) struct H1ActiveRequest<C>
where
    C: H1PacketConnector,
{
    pub(super) inner: Arc<H1PoolInner<C>>,
}

impl<C> Drop for H1ActiveRequest<C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        let mut state = self.inner.lock_state();
        state.live_requests = state.live_requests.saturating_sub(1);
        state.maybe_close_drained();
        drop(state);
        self.inner.changed.notify_all();
    }
}

pub(super) struct H1ExchangeExecution {
    pub(super) outcome: PacketCommittedOutcome,
    pub(super) reusable: bool,
    pub(super) written: usize,
    pub(super) read: usize,
    pub(super) failure: Option<H1ClientFailureKind>,
}

#[derive(Clone, Copy)]
pub(super) struct H1CancellationContext<'a> {
    pub(super) endpoint: &'a CancellationToken,
    pub(super) pool: &'a CancellationToken,
    pub(super) request: Option<&'a XhttpRequestCancellation>,
}

impl H1CancellationContext<'_> {
    pub(super) fn is_cancelled(self) -> bool {
        context_is_cancelled(self.endpoint, self.pool, self.request)
    }
}

pub(super) fn execute_packet_exchange<S>(
    connection: &mut H1PhysicalConnection<S>,
    prepared: &H1PreparedPacketRequest,
    cancellation: H1CancellationContext<'_>,
    outer_deadline: Option<Instant>,
    limits: H1CodecLimits,
) -> H1ExchangeExecution
where
    S: H1ConnectionIo,
{
    if cancellation.is_cancelled() {
        return failed_execution(
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled),
            0,
            0,
            H1ClientFailureKind::Cancelled,
        );
    }
    let Some(write_deadline) = phase_deadline(prepared.write_timeout, outer_deadline) else {
        return failed_execution(
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction),
            0,
            0,
            H1ClientFailureKind::Deadline,
        );
    };
    let write = write_until(
        &mut connection.stream,
        prepared.encoded.bytes(),
        write_deadline,
        cancellation,
    );
    let written = write.transferred;
    if let Some(failure) = write.failure {
        return failed_execution(failure.outcome(), written, 0, failure.kind());
    }

    let Some(response_deadline) = phase_deadline(prepared.response_timeout, outer_deadline) else {
        return failed_execution(
            PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction),
            written,
            0,
            H1ClientFailureKind::Deadline,
        );
    };
    let mut read = 0_usize;
    let response = match read_final_response_head(
        connection,
        &prepared.method,
        response_deadline,
        cancellation,
        limits,
        &mut read,
    ) {
        Ok(response) => response,
        Err(failure) => {
            return failed_execution(failure.outcome(), written, read, failure.kind());
        }
    };
    let status = response.status();
    let ack = if prepared.inspect_exact_ack {
        packet_ack(&response)
    } else {
        PacketHttpAck::Missing
    };
    let drain = drain_response_body(
        connection,
        response.framing(),
        response_deadline,
        cancellation,
        limits,
        &mut read,
    );
    let mut reusable = response.keep_alive();
    let mut failure = None;
    if let Err(drain_failure) = drain {
        reusable = false;
        failure = Some(drain_failure.kind());
    }
    if !connection.read_buffer.is_empty() {
        reusable = false;
        failure = Some(H1ClientFailureKind::UnexpectedBytes);
    }
    H1ExchangeExecution {
        outcome: PacketCommittedOutcome::Response { status, ack },
        reusable,
        written,
        read,
        failure,
    }
}

pub(super) fn failed_execution(
    outcome: PacketCommittedOutcome,
    written: usize,
    read: usize,
    failure: H1ClientFailureKind,
) -> H1ExchangeExecution {
    H1ExchangeExecution {
        outcome,
        reusable: false,
        written,
        read,
        failure: Some(failure),
    }
}

pub(super) struct H1IoProgress {
    pub(super) transferred: usize,
    pub(super) failure: Option<H1CommittedFailure>,
}

#[derive(Debug)]
pub(super) enum H1CommittedFailure {
    Cancelled,
    Deadline,
    Io(io::Error),
    Framing(H1CodecError),
    EarlyClose,
}

impl H1CommittedFailure {
    pub(super) const fn kind(&self) -> H1ClientFailureKind {
        match self {
            Self::Cancelled => H1ClientFailureKind::Cancelled,
            Self::Deadline => H1ClientFailureKind::Deadline,
            Self::Io(_) => H1ClientFailureKind::Io,
            Self::Framing(error) => H1ClientFailureKind::Framing(*error),
            Self::EarlyClose => H1ClientFailureKind::EarlyClose,
        }
    }

    pub(super) const fn outcome(&self) -> PacketCommittedOutcome {
        match self {
            Self::Cancelled => PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled),
            Self::Deadline => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::WriteOrResponseTimeout)
            }
            Self::EarlyClose => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
            }
            Self::Io(_) | Self::Framing(_) => {
                PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::Transport)
            }
        }
    }
}

pub(super) fn write_until<S>(
    stream: &mut S,
    bytes: &[u8],
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
) -> H1IoProgress
where
    S: H1ConnectionIo,
{
    write_until_observed(stream, bytes, deadline, cancellation, |_, _| {})
}

pub(super) fn write_until_observed<S>(
    stream: &mut S,
    bytes: &[u8],
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    mut observe: impl FnMut(usize, bool),
) -> H1IoProgress
where
    S: H1ConnectionIo,
{
    let mut transferred = 0_usize;
    while transferred < bytes.len() {
        if cancellation.is_cancelled() {
            return H1IoProgress {
                transferred,
                failure: Some(H1CommittedFailure::Cancelled),
            };
        }
        let Some(timeout) = remaining(deadline) else {
            return H1IoProgress {
                transferred,
                failure: Some(H1CommittedFailure::Deadline),
            };
        };
        if let Err(error) = stream.set_h1_write_timeout(Some(timeout.min(IO_CANCELLATION_POLL))) {
            return H1IoProgress {
                transferred,
                failure: Some(H1CommittedFailure::Io(error)),
            };
        }
        let Some(pending) = bytes.get(transferred..) else {
            break;
        };
        match stream.write(pending) {
            Ok(0) if cancellation.is_cancelled() => {
                return H1IoProgress {
                    transferred,
                    failure: Some(H1CommittedFailure::Cancelled),
                };
            }
            Ok(0) => {
                return H1IoProgress {
                    transferred,
                    failure: Some(H1CommittedFailure::EarlyClose),
                };
            }
            Ok(written) => {
                if transferred == 0 {
                    observe(written, false);
                }
                transferred = transferred.saturating_add(written);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if remaining(deadline).is_none() {
                    return H1IoProgress {
                        transferred,
                        failure: Some(H1CommittedFailure::Deadline),
                    };
                }
            }
            Err(_) if cancellation.is_cancelled() => {
                return H1IoProgress {
                    transferred,
                    failure: Some(H1CommittedFailure::Cancelled),
                };
            }
            Err(error) => {
                return H1IoProgress {
                    transferred,
                    failure: Some(H1CommittedFailure::Io(error)),
                };
            }
        }
    }
    let failure = flush_until(stream, deadline, cancellation);
    if failure.is_none() {
        observe(transferred, true);
    }
    H1IoProgress {
        transferred,
        failure,
    }
}

pub(super) fn flush_until<S>(
    stream: &mut S,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
) -> Option<H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    loop {
        if cancellation.is_cancelled() {
            return Some(H1CommittedFailure::Cancelled);
        }
        let Some(timeout) = remaining(deadline) else {
            return Some(H1CommittedFailure::Deadline);
        };
        if let Err(error) = stream.set_h1_write_timeout(Some(timeout.min(IO_CANCELLATION_POLL))) {
            return Some(H1CommittedFailure::Io(error));
        }
        match stream.flush() {
            Ok(()) => return None,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            Err(_) if cancellation.is_cancelled() => {
                return Some(H1CommittedFailure::Cancelled);
            }
            Err(error) => return Some(H1CommittedFailure::Io(error)),
        }
    }
}

pub(super) fn read_final_response_head<S>(
    connection: &mut H1PhysicalConnection<S>,
    method: &str,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    limits: H1CodecLimits,
    total_read: &mut usize,
) -> Result<H1ResponseHead, H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    let mut informational = 0_usize;
    loop {
        match decode_h1_response_head(&connection.read_buffer, method, limits) {
            Ok(H1HeadDecode::Complete { head, consumed }) => {
                connection.read_buffer.drain(..consumed);
                if (100..200).contains(&head.status()) {
                    informational = informational.saturating_add(1);
                    if informational > MAX_INFORMATIONAL_RESPONSES {
                        return Err(H1CommittedFailure::Framing(H1CodecError::InvalidStatus));
                    }
                    continue;
                }
                return Ok(head);
            }
            Ok(H1HeadDecode::Incomplete) => {}
            Err(error) => return Err(H1CommittedFailure::Framing(error)),
        }
        let read = read_more(connection, deadline, cancellation)?;
        *total_read = total_read.saturating_add(read);
        if read == 0 {
            return Err(H1CommittedFailure::EarlyClose);
        }
    }
}

pub(super) fn read_more<S>(
    connection: &mut H1PhysicalConnection<S>,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
) -> Result<usize, H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    let mut scratch = [0_u8; IO_CHUNK_BYTES];
    loop {
        if cancellation.is_cancelled() {
            return Err(H1CommittedFailure::Cancelled);
        }
        let timeout = remaining(deadline).ok_or(H1CommittedFailure::Deadline)?;
        connection
            .stream
            .set_h1_read_timeout(Some(timeout.min(IO_CANCELLATION_POLL)))
            .map_err(H1CommittedFailure::Io)?;
        match connection.stream.read(&mut scratch) {
            Ok(0) if cancellation.is_cancelled() => {
                return Err(H1CommittedFailure::Cancelled);
            }
            Ok(0) => return Ok(0),
            Ok(read) => {
                connection
                    .read_buffer
                    .try_reserve(read)
                    .map_err(|_| H1CommittedFailure::Framing(H1CodecError::AllocationFailed))?;
                if let Some(chunk) = scratch.get(..read) {
                    connection.read_buffer.extend_from_slice(chunk);
                }
                return Ok(read);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if remaining(deadline).is_none() {
                    return Err(H1CommittedFailure::Deadline);
                }
            }
            Err(_) if cancellation.is_cancelled() => {
                return Err(H1CommittedFailure::Cancelled);
            }
            Err(error) => return Err(H1CommittedFailure::Io(error)),
        }
    }
}

pub(super) fn drain_response_body<S>(
    connection: &mut H1PhysicalConnection<S>,
    framing: H1BodyFraming,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    limits: H1CodecLimits,
    total_read: &mut usize,
) -> Result<(), H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    match framing {
        H1BodyFraming::None => Ok(()),
        H1BodyFraming::ContentLength(length) => {
            drain_content_length(connection, length, deadline, cancellation, total_read)
        }
        H1BodyFraming::Chunked => {
            drain_chunked(connection, deadline, cancellation, limits, total_read)
        }
        H1BodyFraming::CloseDelimited => {
            drain_close_delimited(connection, deadline, cancellation, limits, total_read)
        }
    }
}

pub(super) fn drain_content_length<S>(
    connection: &mut H1PhysicalConnection<S>,
    mut remaining_bytes: usize,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    total_read: &mut usize,
) -> Result<(), H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    while remaining_bytes > 0 {
        let take = remaining_bytes.min(connection.read_buffer.len());
        connection.read_buffer.drain(..take);
        remaining_bytes -= take;
        if remaining_bytes == 0 {
            break;
        }
        let read = read_more(connection, deadline, cancellation)?;
        *total_read = total_read.saturating_add(read);
        if read == 0 {
            return Err(H1CommittedFailure::EarlyClose);
        }
    }
    Ok(())
}

pub(super) fn drain_chunked<S>(
    connection: &mut H1PhysicalConnection<S>,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    limits: H1CodecLimits,
    total_read: &mut usize,
) -> Result<(), H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    let mut decoder = H1ChunkDecoder::new(limits);
    let mut discarded = Vec::new();
    loop {
        let progress = decoder
            .decode(&connection.read_buffer, &mut discarded)
            .map_err(H1CommittedFailure::Framing)?;
        connection.read_buffer.drain(..progress.consumed());
        if progress.is_complete() {
            return Ok(());
        }
        let read = read_more(connection, deadline, cancellation)?;
        *total_read = total_read.saturating_add(read);
        if read == 0 {
            return Err(H1CommittedFailure::EarlyClose);
        }
    }
}

pub(super) fn drain_close_delimited<S>(
    connection: &mut H1PhysicalConnection<S>,
    deadline: Instant,
    cancellation: H1CancellationContext<'_>,
    limits: H1CodecLimits,
    total_read: &mut usize,
) -> Result<(), H1CommittedFailure>
where
    S: H1ConnectionIo,
{
    let mut body_bytes = connection.read_buffer.len();
    connection.read_buffer.clear();
    if body_bytes > limits.max_body_bytes() {
        return Err(H1CommittedFailure::Framing(H1CodecError::BodyTooLarge));
    }
    loop {
        let read = read_more(connection, deadline, cancellation)?;
        *total_read = total_read.saturating_add(read);
        if read == 0 {
            connection.read_buffer.clear();
            return Ok(());
        }
        body_bytes = body_bytes
            .checked_add(connection.read_buffer.len())
            .ok_or(H1CommittedFailure::Framing(H1CodecError::BodyTooLarge))?;
        if body_bytes > limits.max_body_bytes() {
            return Err(H1CommittedFailure::Framing(H1CodecError::BodyTooLarge));
        }
        connection.read_buffer.clear();
    }
}

pub(super) fn packet_ack(response: &H1ResponseHead) -> PacketHttpAck {
    let mut values = response
        .headers()
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(PACKET_ACK_HEADER_NAME));
    match (values.next(), values.next()) {
        (None, _) => PacketHttpAck::Missing,
        (Some(value), None) => PacketHttpAck::Value(value.value().to_vec()),
        (Some(_), Some(_)) => PacketHttpAck::Multiple,
    }
}

pub(super) fn remaining(deadline: Instant) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(Instant::now())?;
    (!remaining.is_zero()).then_some(remaining)
}

pub(super) fn phase_deadline(duration: Duration, outer_deadline: Option<Instant>) -> Option<Instant> {
    let phase_deadline = Instant::now().checked_add(duration)?;
    Some(outer_deadline.map_or(phase_deadline, |outer| outer.min(phase_deadline)))
}

pub(super) fn context_is_cancelled(
    endpoint: &CancellationToken,
    pool: &CancellationToken,
    request: Option<&XhttpRequestCancellation>,
) -> bool {
    endpoint.is_cancelled()
        || pool.is_cancelled()
        || request.is_some_and(XhttpRequestCancellation::is_cancelled)
}

