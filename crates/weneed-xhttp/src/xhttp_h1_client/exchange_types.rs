// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Duration, H1BodyFraming, H1ChunkDecoder, H1ClientFailureKind, H1CodecError,
    H1CodecLimits, H1EncodedRequest, H1Header, H1PacketConnector, H1RequestToEncode,
    H1ResponseHead, HeaderMap, HeaderName, HeaderValue, Instant, Method, PacketCommittedOutcome,
    PacketHttpRequest, PacketParentLease, PacketPreflightFailure, PacketTerminalFailure,
    PacketUncommittedExchange, Read, Request, XhttpRequestCancellation, encode_h1_request, io,
};
#[cfg(feature = "experimental-h1-async-client")]
use super::{H1AckQualificationEventKind, H1AckQualificationRequest};
use super::pool::{H1PhysicalConnection, H1PoolInner};
use super::wire_io::{
    H1ActiveRequest, H1CancellationContext, H1CommittedFailure, context_is_cancelled,
    execute_packet_exchange, phase_deadline, read_final_response_head, read_more,
};
#[cfg(not(feature = "experimental-h1-async-client"))]
use super::wire_io::write_until;
#[cfg(feature = "experimental-h1-async-client")]
use super::wire_io::write_until_observed;

/// Exclusive physical-connection lease acquired before request staging.
pub struct H1PacketParentLease<C>
where
    C: H1PacketConnector,
{
    pub(super) inner: Arc<H1PoolInner<C>>,
    pub(super) id: u64,
    pub(super) connection: Option<H1PhysicalConnection<C::Stream>>,
    pub(super) registered: bool,
    pub(super) request_cancellation: Option<XhttpRequestCancellation>,
    pub(super) outer_deadline: Option<Instant>,
}

impl<C> PacketParentLease for H1PacketParentLease<C>
where
    C: H1PacketConnector,
{
    type Exchange = H1PacketParentExchange<C>;

    fn stage(self, request: PacketHttpRequest) -> Result<Self::Exchange, PacketPreflightFailure> {
        if context_is_cancelled(
            &self.inner.endpoint_cancellation,
            &self.inner.pool_cancellation,
            self.request_cancellation.as_ref(),
        ) {
            self.inner
                .record_preflight_failure(H1ClientFailureKind::Cancelled);
            return Err(PacketPreflightFailure::Cancelled);
        }
        if self
            .outer_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.inner
                .record_preflight_failure(H1ClientFailureKind::Deadline);
            return Err(PacketPreflightFailure::Unavailable);
        }
        let prepared = match prepare_packet_request(&request, self.inner.policy.codec) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.inner
                    .record_preflight_failure(H1ClientFailureKind::Framing(error));
                return Err(PacketPreflightFailure::LocalConstruction);
            }
        };
        Ok(H1PacketParentExchange {
            lease: self,
            prepared,
        })
    }
}

impl<C> Drop for H1PacketParentLease<C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        self.registered = false;
        self.inner
            .release_lease(self.id, self.connection.take(), true);
    }
}

pub(super) struct H1PreparedPacketRequest {
    pub(super) encoded: H1EncodedRequest,
    pub(super) method: String,
    pub(super) write_timeout: Duration,
    pub(super) response_timeout: Duration,
    pub(super) inspect_exact_ack: bool,
}

pub(super) fn prepare_packet_request(
    request: &PacketHttpRequest,
    limits: H1CodecLimits,
) -> Result<H1PreparedPacketRequest, H1CodecError> {
    let parts = request.parts();
    let encoded = encode_packet_parts(parts, request.plan().endpoint().authority(), limits)?;
    let mut method = String::new();
    method
        .try_reserve(parts.method().len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    method.push_str(parts.method());
    Ok(H1PreparedPacketRequest {
        encoded,
        method,
        write_timeout: request.write_timeout(),
        response_timeout: request.response_timeout(),
        inspect_exact_ack: request.inspect_exact_ack(),
    })
}

/// # Errors
///
/// Returns `H1CodecError` if validation, state transition, or transport execution fails.
pub fn encode_packet_parts(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    authority: &str,
    limits: H1CodecLimits,
) -> Result<H1EncodedRequest, H1CodecError> {
    let field_count = parts.headers().iter().try_fold(0_usize, |count, header| {
        count.checked_add(header.values().len())
    });
    let Some(field_count) = field_count else {
        return Err(H1CodecError::TooManyHeaders);
    };
    if field_count > limits.max_headers() {
        return Err(H1CodecError::TooManyHeaders);
    }
    let mut headers = Vec::new();
    headers
        .try_reserve(field_count)
        .map_err(|_| H1CodecError::AllocationFailed)?;
    for field in parts.headers() {
        for value in field.values() {
            headers.push(H1Header::new(field.name(), value.clone())?);
        }
    }
    let body = parts.body().map_or(&[][..], |body| body.as_ref());
    if u64::try_from(body.len()).ok() != Some(parts.content_length()) {
        return Err(H1CodecError::BodyLengthMismatch);
    }
    encode_h1_request(
        H1RequestToEncode::new(
            parts.method(),
            parts.request_target(),
            authority,
            &headers,
            body,
        ),
        limits,
    )
}

pub(super) struct H1PreparedStreamingRequest {
    pub(super) encoded: H1EncodedRequest,
    pub(super) method: String,
    pub(super) header_timeout: Duration,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) qualification: Option<H1AckQualificationRequest>,
}

pub(super) fn prepare_streaming_request(
    request: &Request<()>,
    header_timeout: Duration,
    limits: H1CodecLimits,
) -> Result<H1PreparedStreamingRequest, H1CodecError> {
    if request.method() != Method::GET {
        return Err(H1CodecError::InvalidMethod);
    }
    let authority = request
        .uri()
        .authority()
        .ok_or(H1CodecError::InvalidTarget)?
        .as_str()
        .to_owned();
    let target = request
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let mut headers = Vec::new();
    headers
        .try_reserve(request.headers().len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    for (name, value) in request.headers() {
        if name.as_str().eq_ignore_ascii_case("host") {
            continue;
        }
        headers.push(H1Header::new(name.as_str(), value.as_bytes().to_vec())?);
    }
    let encoded = encode_h1_request(
        H1RequestToEncode::new("GET", &target, &authority, &headers, &[]),
        limits,
    )?;
    Ok(H1PreparedStreamingRequest {
        encoded,
        method: "GET".to_owned(),
        header_timeout,
        #[cfg(feature = "experimental-h1-async-client")]
        qualification: request
            .extensions()
            .get::<H1AckQualificationRequest>()
            .cloned(),
    })
}

/// Staged request bytes holding an exclusive connection but no HTTP write.
pub struct H1PacketParentExchange<C>
where
    C: H1PacketConnector,
{
    pub(super) lease: H1PacketParentLease<C>,
    pub(super) prepared: H1PreparedPacketRequest,
}

impl<C> PacketUncommittedExchange for H1PacketParentExchange<C>
where
    C: H1PacketConnector,
{
    fn commit(mut self) -> PacketCommittedOutcome {
        let Some(mut connection) = self.lease.connection.take() else {
            return PacketCommittedOutcome::Terminal(PacketTerminalFailure::LocalConstruction);
        };
        let _request = H1PoolInner::begin_request(&self.lease.inner);
        let cancellation = H1CancellationContext {
            endpoint: &self.lease.inner.endpoint_cancellation,
            pool: &self.lease.inner.pool_cancellation,
            request: self.lease.request_cancellation.as_ref(),
        };
        let execution = execute_packet_exchange(
            &mut connection,
            &self.prepared,
            cancellation,
            self.lease.outer_deadline,
            self.lease.inner.policy.codec,
        );
        self.lease.inner.record_committed(
            &execution.outcome,
            execution.written,
            execution.read,
            execution.failure,
        );
        let reusable = execution.reusable
            && !self.prepared.encoded.connection_close()
            && !cancellation.is_cancelled();
        self.lease.registered = false;
        self.lease
            .inner
            .release_lease(self.lease.id, Some(connection), reusable);
        execution.outcome
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1StreamingOpenError {
    Cancelled,
    TimedOut,
    ConnectionLost,
    Transport,
    LocalConstruction,
}

pub struct H1PendingStreamingResponse<C>
where
    C: H1PacketConnector,
{
    pub(super) lease: Option<H1PacketParentLease<C>>,
    pub(super) prepared: H1PreparedStreamingRequest,
}

impl<C> H1PendingStreamingResponse<C>
where
    C: H1PacketConnector,
{
    /// # Errors
    ///
    /// Returns `H1StreamingOpenError` if validation, state transition, or transport execution fails.
    pub fn wait(mut self) -> Result<H1StreamingResponse<C>, H1StreamingOpenError> {
        let lease = self
            .lease
            .take()
            .ok_or(H1StreamingOpenError::LocalConstruction)?;
        execute_streaming_request(lease, &self.prepared)
    }
}

pub struct H1StreamingResponse<C>
where
    C: H1PacketConnector,
{
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) body: H1StreamingResponseBody<C>,
}

impl<C> H1StreamingResponse<C>
where
    C: H1PacketConnector,
{
    pub const fn status(&self) -> u16 {
        self.status
    }

    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn into_body(self) -> H1StreamingResponseBody<C> {
        self.body
    }
}

pub struct H1StreamingResponseBody<C>
where
    C: H1PacketConnector,
{
    pub(super) lease: Option<H1PacketParentLease<C>>,
    pub(super) connection: Option<H1PhysicalConnection<C::Stream>>,
    pub(super) request: Option<H1ActiveRequest<C>>,
    pub(super) framing: H1BodyFraming,
    pub(super) remaining: usize,
    pub(super) chunked: Option<H1ChunkDecoder>,
    pub(super) decoded: Vec<u8>,
    pub(super) decoded_offset: usize,
    pub(super) keep_alive: bool,
    pub(super) request_close: bool,
    pub(super) deadline: Instant,
    pub(super) body_read: usize,
}

impl<C> H1StreamingResponseBody<C>
where
    C: H1PacketConnector,
{
    pub(super) fn finish(&mut self, clean: bool, failure: Option<H1ClientFailureKind>) {
        let Some(mut lease) = self.lease.take() else {
            return;
        };
        let connection = self.connection.take();
        let reusable = clean
            && self.keep_alive
            && !self.request_close
            && connection
                .as_ref()
                .is_some_and(|connection| connection.read_buffer.is_empty());
        lease.inner.record_streaming_body(self.body_read, failure);
        lease.registered = false;
        lease.inner.release_lease(lease.id, connection, reusable);
        drop(self.request.take());
    }

    pub(super) fn fail(&mut self, failure: H1CommittedFailure) -> io::Error {
        if matches!(&failure, H1CommittedFailure::Deadline)
            && let (Some(lease), Some(connection)) = (&self.lease, &self.connection)
            && connection
                .born
                .checked_add(lease.inner.policy.max_lifetime())
                == Some(self.deadline)
        {
            let mut state = lease.inner.lock_state();
            state.metrics.stream_lifetime_expiries =
                state.metrics.stream_lifetime_expiries.saturating_add(1);
        }
        self.finish(false, Some(failure.kind()));
        streaming_body_error(failure)
    }

    pub(super) fn read_more(&mut self) -> Result<usize, H1CommittedFailure> {
        let Some(lease) = self.lease.as_ref() else {
            return Ok(0);
        };
        let Some(connection) = self.connection.as_mut() else {
            return Err(H1CommittedFailure::EarlyClose);
        };
        let cancellation = H1CancellationContext {
            endpoint: &lease.inner.endpoint_cancellation,
            pool: &lease.inner.pool_cancellation,
            request: lease.request_cancellation.as_ref(),
        };
        let read = read_more(connection, self.deadline, cancellation)?;
        self.body_read = self.body_read.saturating_add(read);
        Ok(read)
    }

    pub(super) fn copy_decoded(&mut self, output: &mut [u8]) -> Option<usize> {
        let available = self.decoded.get(self.decoded_offset..).unwrap_or(&[]);
        if available.is_empty() {
            self.decoded.clear();
            self.decoded_offset = 0;
            return None;
        }
        let copied = output.len().min(available.len());
        output
            .get_mut(..copied)?
            .copy_from_slice(available.get(..copied)?);
        self.decoded_offset += copied;
        Some(copied)
    }

    pub(super) fn finish_unframed(&mut self) -> usize {
        let clean = self
            .connection
            .as_ref()
            .is_some_and(|connection| connection.read_buffer.is_empty());
        self.finish(clean, None);
        0
    }

    pub(super) fn read_content_length(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.remaining == 0 {
                return Ok(self.finish_unframed());
            }
            let buffered = self
                .connection
                .as_ref()
                .map_or(0, |connection| connection.read_buffer.len());
            if buffered == 0 {
                match self.read_more() {
                    Ok(0) => return Err(self.fail(H1CommittedFailure::EarlyClose)),
                    Ok(_) => continue,
                    Err(failure) => return Err(self.fail(failure)),
                }
            }
            let copied = output.len().min(self.remaining).min(buffered);
            let Some(connection) = self.connection.as_mut() else {
                return Err(self.fail(H1CommittedFailure::EarlyClose));
            };
            if let (Some(dst), Some(src)) = (
                output.get_mut(..copied),
                connection.read_buffer.get(..copied),
            ) {
                dst.copy_from_slice(src);
            }
            connection.read_buffer.drain(..copied);
            self.remaining -= copied;
            return Ok(copied);
        }
    }

    pub(super) fn read_chunked(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(copied) = self.copy_decoded(output) {
                return Ok(copied);
            }
            if self
                .chunked
                .as_ref()
                .is_some_and(H1ChunkDecoder::is_complete)
            {
                let clean = self
                    .connection
                    .as_ref()
                    .is_some_and(|connection| connection.read_buffer.is_empty());
                if !clean {
                    return Err(self.fail(H1CommittedFailure::Framing(
                        H1CodecError::BodyLengthMismatch,
                    )));
                }
                self.finish(true, None);
                return Ok(0);
            }
            let buffered = self
                .connection
                .as_ref()
                .map_or(0, |connection| connection.read_buffer.len());
            if buffered == 0 {
                match self.read_more() {
                    Ok(0) => {
                        let error = self
                            .chunked
                            .as_ref()
                            .and_then(|decoder| decoder.finish_eof().err())
                            .unwrap_or(H1CodecError::UnexpectedEof);
                        return Err(self.fail(H1CommittedFailure::Framing(error)));
                    }
                    Ok(_) => continue,
                    Err(failure) => return Err(self.fail(failure)),
                }
            }
            let progress = match (self.connection.as_ref(), self.chunked.as_mut()) {
                (Some(connection), Some(decoder)) => {
                    decoder.decode(&connection.read_buffer, &mut self.decoded)
                }
                (None, _) => return Err(self.fail(H1CommittedFailure::EarlyClose)),
                (_, None) => {
                    return Err(self.fail(H1CommittedFailure::Framing(H1CodecError::UnexpectedEof)));
                }
            };
            let progress = match progress {
                Ok(progress) => progress,
                Err(error) => return Err(self.fail(H1CommittedFailure::Framing(error))),
            };
            let Some(connection) = self.connection.as_mut() else {
                return Err(self.fail(H1CommittedFailure::EarlyClose));
            };
            connection.read_buffer.drain(..progress.consumed());
        }
    }

    pub(super) fn read_close_delimited(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            let buffered = self
                .connection
                .as_ref()
                .map_or(0, |connection| connection.read_buffer.len());
            if buffered > 0 {
                let copied = output.len().min(buffered);
                let Some(connection) = self.connection.as_mut() else {
                    return Err(self.fail(H1CommittedFailure::EarlyClose));
                };
                if let (Some(dst), Some(src)) = (
                    output.get_mut(..copied),
                    connection.read_buffer.get(..copied),
                ) {
                    dst.copy_from_slice(src);
                }
                connection.read_buffer.drain(..copied);
                return Ok(copied);
            }
            match self.read_more() {
                Ok(0) => {
                    self.finish(true, None);
                    return Ok(0);
                }
                Ok(_) => {}
                Err(failure) => return Err(self.fail(failure)),
            }
        }
    }
}

impl<C> Read for H1StreamingResponseBody<C>
where
    C: H1PacketConnector,
{
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.lease.is_none() {
            return Ok(0);
        }
        match self.framing {
            H1BodyFraming::None => Ok(self.finish_unframed()),
            H1BodyFraming::ContentLength(_) => self.read_content_length(output),
            H1BodyFraming::Chunked => self.read_chunked(output),
            H1BodyFraming::CloseDelimited => self.read_close_delimited(output),
        }
    }
}

impl<C> Drop for H1StreamingResponseBody<C>
where
    C: H1PacketConnector,
{
    fn drop(&mut self) {
        self.finish(false, None);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the exclusive lease write/head/body handoff and every rollback visible in one function"
)]
pub(super) fn execute_streaming_request<C>(
    mut lease: H1PacketParentLease<C>,
    prepared: &H1PreparedStreamingRequest,
) -> Result<H1StreamingResponse<C>, H1StreamingOpenError>
where
    C: H1PacketConnector,
{
    let Some(mut connection) = lease.connection.take() else {
        return Err(H1StreamingOpenError::LocalConstruction);
    };
    let request = H1PoolInner::begin_request(&lease.inner);
    let Some(deadline) = phase_deadline(prepared.header_timeout, lease.outer_deadline) else {
        return Err(release_failed_streaming_open(
            lease,
            connection,
            request,
            0,
            0,
            &H1CommittedFailure::Deadline,
        ));
    };
    let cancellation = H1CancellationContext {
        endpoint: &lease.inner.endpoint_cancellation,
        pool: &lease.inner.pool_cancellation,
        request: lease.request_cancellation.as_ref(),
    };
    #[cfg(not(feature = "experimental-h1-async-client"))]
    let write = write_until(
        &mut connection.stream,
        prepared.encoded.bytes(),
        deadline,
        cancellation,
    );
    #[cfg(feature = "experimental-h1-async-client")]
    let write = {
        if let Some(qualification) = &prepared.qualification {
            qualification.event(
                H1AckQualificationEventKind::HttpExecutionBegin,
                Instant::now(),
                None,
                "lease_acquired; HTTP_write_execution",
            );
        }
        write_until_observed(
            &mut connection.stream,
            prepared.encoded.bytes(),
            deadline,
            cancellation,
            |written, flushed| {
                if let Some(qualification) = &prepared.qualification {
                    let kind = if flushed {
                        H1AckQualificationEventKind::FlushCompleted
                    } else {
                        H1AckQualificationEventKind::FirstWriteCompleted
                    };
                    qualification.event(kind, Instant::now(), Some(written), "sync_HTTP_writer");
                }
            },
        )
    };
    let written = write.transferred;
    if let Some(failure) = write.failure {
        return Err(release_failed_streaming_open(
            lease, connection, request, written, 0, &failure,
        ));
    }
    let mut read = 0_usize;
    let head = match read_final_response_head(
        &mut connection,
        &prepared.method,
        deadline,
        cancellation,
        lease.inner.policy.codec,
        &mut read,
    ) {
        Ok(head) => head,
        Err(failure) => {
            return Err(release_failed_streaming_open(
                lease, connection, request, written, read, &failure,
            ));
        }
    };
    let headers = match h1_response_headers(&head) {
        Ok(headers) => headers,
        Err(error) => {
            return Err(release_failed_streaming_open(
                lease,
                connection,
                request,
                written,
                read,
                &H1CommittedFailure::Framing(error),
            ));
        }
    };
    #[cfg(feature = "experimental-h1-async-client")]
    if let Some(qualification) = &prepared.qualification {
        qualification.event(
            H1AckQualificationEventKind::ResponseReady,
            Instant::now(),
            Some(read),
            "HTTP_head_available",
        );
    }
    lease.inner.record_streaming_open(written, read);
    // An outer deadline bounds admission, request upload, and response-head
    // establishment. Once the head is committed, the long-lived streaming
    // body is governed by physical max lifetime plus cancellation; retaining
    // an establishment deadline here would truncate a valid VLESS session.
    let deadline = connection
        .born
        .checked_add(lease.inner.policy.max_lifetime)
        .unwrap_or_else(Instant::now);
    let framing = head.framing();
    let remaining = match framing {
        H1BodyFraming::ContentLength(length) => length,
        H1BodyFraming::None | H1BodyFraming::Chunked | H1BodyFraming::CloseDelimited => 0,
    };
    let chunked = (framing == H1BodyFraming::Chunked)
        .then(|| H1ChunkDecoder::new_streaming(lease.inner.policy.codec));
    let status = head.status();
    let keep_alive = head.keep_alive();
    let request_close = prepared.encoded.connection_close();
    Ok(H1StreamingResponse {
        status,
        headers,
        body: H1StreamingResponseBody {
            lease: Some(lease),
            connection: Some(connection),
            request: Some(request),
            framing,
            remaining,
            chunked,
            decoded: Vec::new(),
            decoded_offset: 0,
            keep_alive,
            request_close,
            deadline,
            body_read: 0,
        },
    })
}

pub(super) fn release_failed_streaming_open<C>(
    mut lease: H1PacketParentLease<C>,
    connection: H1PhysicalConnection<C::Stream>,
    request: H1ActiveRequest<C>,
    written: usize,
    read: usize,
    failure: &H1CommittedFailure,
) -> H1StreamingOpenError
where
    C: H1PacketConnector,
{
    lease
        .inner
        .record_streaming_open_failure(written, read, failure.kind());
    lease.registered = false;
    lease.inner.release_lease(lease.id, Some(connection), false);
    drop(request);
    match failure {
        H1CommittedFailure::Cancelled => H1StreamingOpenError::Cancelled,
        H1CommittedFailure::Deadline => H1StreamingOpenError::TimedOut,
        H1CommittedFailure::EarlyClose => H1StreamingOpenError::ConnectionLost,
        H1CommittedFailure::Io(_) | H1CommittedFailure::Framing(_) => {
            H1StreamingOpenError::Transport
        }
    }
}

pub(super) fn h1_response_headers(head: &H1ResponseHead) -> Result<HeaderMap, H1CodecError> {
    let mut headers = HeaderMap::new();
    for header in head.headers() {
        let name = HeaderName::from_bytes(header.name().as_bytes())
            .map_err(|_| H1CodecError::InvalidHeaderName)?;
        let value = HeaderValue::from_bytes(header.value())
            .map_err(|_| H1CodecError::InvalidHeaderValue)?;
        headers.append(name, value);
    }
    Ok(headers)
}

pub(super) fn streaming_body_error(failure: H1CommittedFailure) -> io::Error {
    match failure {
        H1CommittedFailure::Cancelled => io::Error::new(
            io::ErrorKind::Interrupted,
            "H1 streaming response body failed",
        ),
        H1CommittedFailure::Deadline => {
            io::Error::new(io::ErrorKind::TimedOut, "H1 streaming response body failed")
        }
        H1CommittedFailure::EarlyClose => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "H1 streaming response body failed",
        ),
        H1CommittedFailure::Io(error) => error,
        H1CommittedFailure::Framing(_) => io::Error::new(
            io::ErrorKind::InvalidData,
            "H1 streaming response body failed",
        ),
    }
}

