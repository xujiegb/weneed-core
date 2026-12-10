// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ACCEPT_ENCODING, Arc, CACHE_CONTROL, CANCELLATION_POLL_INTERVAL, CancellationToken,
    DownlinkCapability, Duration, H1PacketConnector, H1PacketParentPool, H1StreamingOpenError,
    H2PendingStreamingResponse, H2RequestCancellation, H2StreamingOpenError,
    H2StreamingResponse, H2XmuxPoolHandle, HeaderMap, HeaderName, HeaderValue, Instant, Method,
    Mutex, PacketParent, PacketPreflightFailure, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE, Read,
    RealityH2PacketParentPool, Request, Uri, XhttpRequestCancellation, io, thread,
};
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
use super::{AckTimingEvent, AckTimingObserver, AckWaitObservation};
#[cfg(feature = "experimental-h1-async-client")]
use super::H1AckQualificationSession;
#[cfg(feature = "experimental-h3")]
use super::H3ControlResponseDiagnostics;

#[derive(Clone)]
pub struct DownlinkRequestTemplate {
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
}

impl DownlinkRequestTemplate {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn from_request(request: Request<()>) -> io::Result<Self> {
        if request.method() != Method::GET
            || request.uri().scheme().is_none()
            || request.uri().authority().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reliable downlink requires an absolute GET request",
            ));
        }
        let (parts, ()) = request.into_parts();
        Ok(Self {
            uri: parts.uri,
            headers: parts.headers,
        })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn initial(&self) -> io::Result<Request<()>> {
        self.build(ControlRequest::Initial)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn reconnect(&self, offset: u64) -> io::Result<Request<()>> {
        self.build(ControlRequest::Reconnect(offset))
    }

    pub(super) fn ack_only(&self, offset: u64) -> io::Result<Request<()>> {
        self.build(ControlRequest::AckOnly(offset))
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn close(&self, offset: u64) -> io::Result<Request<()>> {
        self.build(ControlRequest::Close(offset))
    }

    pub(super) fn build(&self, kind: ControlRequest) -> io::Result<Request<()>> {
        let mut headers = self.headers.clone();
        for name in [
            RELIABLE_DOWNLINK_HEADER_NAME,
            RELIABLE_DOWNLINK_ACK_HEADER_NAME,
            RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
            RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
        ] {
            headers.remove(protocol_header(name)?);
        }
        headers.insert(
            protocol_header(RELIABLE_DOWNLINK_HEADER_NAME)?,
            HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
        );
        match kind {
            ControlRequest::Initial => {}
            ControlRequest::Reconnect(offset) => {
                insert_offset(&mut headers, offset)?;
            }
            ControlRequest::AckOnly(offset) => {
                headers.insert(
                    protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)?,
                    HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
                );
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                insert_offset(&mut headers, offset)?;
            }
            ControlRequest::Close(offset) => {
                headers.insert(
                    protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)?,
                    HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
                );
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                if offset > 0 {
                    insert_offset(&mut headers, offset)?;
                }
            }
        }
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(self.uri.clone())
            .body(())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        *request.headers_mut() = headers;
        Ok(request)
    }
}

#[derive(Clone, Copy)]
pub(super) enum ControlRequest {
    Initial,
    Reconnect(u64),
    AckOnly(u64),
    Close(u64),
}

pub(super) fn protocol_header(name: &str) -> io::Result<HeaderName> {
    HeaderName::from_bytes(name.as_bytes())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

pub(super) fn insert_offset(headers: &mut HeaderMap, offset: u64) -> io::Result<()> {
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME)?,
        HeaderValue::from_str(&offset.to_string())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
    );
    Ok(())
}

#[must_use]
pub fn capability(headers: &HeaderMap) -> DownlinkCapability {
    let Ok(name) = protocol_header(RELIABLE_DOWNLINK_HEADER_NAME) else {
        return DownlinkCapability::MissingOrInvalid;
    };
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) if value.as_bytes() == RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes() => {
            DownlinkCapability::ExactV1
        }
        _ => DownlinkCapability::MissingOrInvalid,
    }
}

#[must_use]
pub fn ack_echo_capability(headers: &HeaderMap) -> bool {
    let Ok(name) = protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME) else {
        return false;
    };
    let mut values = headers.get_all(name).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes()
    )
}

pub(super) fn applied_ack(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let name = protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).map_err(|_| ())?;
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => {
            let raw = std::str::from_utf8(value.as_bytes()).map_err(|_| ())?;
            let offset = raw.parse::<u64>().map_err(|_| ())?;
            if offset.to_string() == raw {
                Ok(Some(offset))
            } else {
                Err(())
            }
        }
        (Some(_), Some(_)) => Err(()),
    }
}

pub(super) trait DownlinkHttpTransport: Send + Sync {
    #[cfg(feature = "experimental-h3")]
    fn control_diagnostics(&self) -> Option<Arc<Mutex<H3ControlResponseDiagnostics>>> {
        None
    }

    fn stage(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError>;
}

pub(super) trait PendingDownlinkResponse: Send {
    fn wait(self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError>;
    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError>;
}

pub(super) struct DownlinkHttpResponse {
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) body: Box<dyn Read + Send>,
    // H3 finite control responses retain their HTTP completion separately
    // from HEADERS, whose exact ACK evidence survives a later drain failure.
    // None means this response does not carry a finite completion result.
    #[cfg(feature = "experimental-h3")]
    pub(super) control_completion: Option<ControlResponseCompletion>,
}

#[cfg(feature = "experimental-h3")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ControlResponseCompletion {
    pub(super) outcome: Result<(), DownlinkOpenError>,
    pub(super) error_detail: Option<String>,
}

#[cfg(feature = "experimental-h3")]
impl ControlResponseCompletion {
    pub(super) fn failure(error: DownlinkOpenError, detail: impl AsRef<str>) -> Self {
        let detail = detail.as_ref();
        let mut end = detail.len().min(1024);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            outcome: Err(error),
            error_detail: Some(detail[..end].to_owned()),
        }
    }

    pub(super) fn stream_failure(
        connection: &weneed_h3_transport::quinn::Connection,
        error: &weneed_h3_transport::h3::error::StreamError,
    ) -> Self {
        Self::failure(
            if connection.close_reason().is_some() {
                DownlinkOpenError::ConnectionLost
            } else {
                DownlinkOpenError::Transport
            },
            format!("{error:?}"),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkOpenError {
    Cancelled,
    TimedOut,
    ConnectionLost,
    Transport,
    LocalConstruction,
}

pub(super) trait DownlinkLifetimeOwner: Send {}

impl<T> DownlinkLifetimeOwner for T where T: Send {}

#[derive(Clone)]
pub(super) struct H1DownlinkReadContext {
    pub(super) cancellation: XhttpRequestCancellation,
    // A logical-session abort cancels the local authority before closing the
    // reader. Keep one H1-only bounded Close authority that still observes
    // endpoint and caller cancellation, so local teardown can notify the
    // remote registry without allowing shutdown or request cancellation to
    // start new network work.
    pub(super) close_cancellation: XhttpRequestCancellation,
    pub(super) header_timeout: Option<Duration>,
    pub(super) establishment_deadline: Arc<Mutex<Option<Instant>>>,
}

impl H1DownlinkReadContext {
    pub(super) fn standalone(cancellation: CancellationToken) -> Self {
        Self {
            cancellation: XhttpRequestCancellation::single(cancellation.clone()),
            close_cancellation: XhttpRequestCancellation::single(cancellation),
            header_timeout: None,
            establishment_deadline: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn new(
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> Self {
        Self {
            cancellation: XhttpRequestCancellation::from_tokens([
                endpoint_cancellation.clone(),
                request_cancellation.clone(),
                local_cancellation,
            ]),
            close_cancellation: XhttpRequestCancellation::from_tokens([
                endpoint_cancellation,
                request_cancellation,
            ]),
            header_timeout: Some(header_timeout),
            establishment_deadline: Arc::new(Mutex::new(Some(establishment_deadline))),
        }
    }

    pub(super) fn cancellation_for(&self, request: &Request<()>) -> XhttpRequestCancellation {
        if request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        {
            self.close_cancellation.clone()
        } else {
            self.cancellation.clone()
        }
    }

    pub(super) fn establishment_deadline(&self) -> Option<Instant> {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn finish_establishment(&self) {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

pub(super) struct H1DownlinkTransport<C>
where
    C: H1PacketConnector,
{
    pub(super) pool: H1PacketParentPool<C>,
    pub(super) context: H1DownlinkReadContext,
}

impl<C> DownlinkHttpTransport for H1DownlinkTransport<C>
where
    C: H1PacketConnector,
{
    fn stage(
        &self,
        requirement: PacketParent,
        mut request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        if !request.headers().contains_key(ACCEPT_ENCODING) {
            request
                .headers_mut()
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        let cancellation = self.context.cancellation_for(&request);
        let pending = match self.context.header_timeout {
            Some(limit) => self.pool.stage_streaming_request_with_cancellations(
                requirement,
                &request,
                cancellation,
                header_timeout.min(limit),
                self.context.establishment_deadline(),
            ),
            None => self.pool.stage_streaming_request(
                requirement,
                &request,
                cancellation.first().clone(),
                header_timeout,
            ),
        }
        .map_err(map_preflight)?;
        let response = pending
            .wait()
            .map(map_h1_response)
            .map_err(map_h1_streaming_open)?;
        Ok(Box::new(H1ReadyDownlinkResponse {
            response: Some(response),
        }))
    }
}

pub(super) struct XmuxH1DownlinkTransport<C>
where
    C: H1PacketConnector,
{
    pub(super) pool: H2XmuxPoolHandle<H1PacketParentPool<C>>,
    pub(super) context: H1DownlinkReadContext,
}

impl<C> DownlinkHttpTransport for XmuxH1DownlinkTransport<C>
where
    C: H1PacketConnector,
{
    fn stage(
        &self,
        requirement: PacketParent,
        mut request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        if !request.headers().contains_key(ACCEPT_ENCODING) {
            request
                .headers_mut()
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        let context = self.context.clone();
        let cancellation = context.cancellation_for(&request);
        let response = self
            .pool
            .with_pool(|pool| {
                pool.stage_streaming_request_with_cancellations(
                    requirement,
                    &request,
                    cancellation,
                    context
                        .header_timeout
                        .map_or(header_timeout, |limit| header_timeout.min(limit)),
                    context.establishment_deadline(),
                )
            })
            .map_err(|_| DownlinkOpenError::LocalConstruction)?
            .map_err(map_preflight)?
            .wait()
            .map(map_h1_response)
            .map_err(map_h1_streaming_open)?;
        Ok(Box::new(H1ReadyDownlinkResponse {
            response: Some(response),
        }))
    }
}

pub(super) struct H1ReadyDownlinkResponse {
    pub(super) response: Option<DownlinkHttpResponse>,
}

impl PendingDownlinkResponse for H1ReadyDownlinkResponse {
    fn wait(mut self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError> {
        self.response
            .take()
            .ok_or(DownlinkOpenError::LocalConstruction)
    }

    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError> {
        self.response
            .take()
            .map(Some)
            .ok_or(DownlinkOpenError::LocalConstruction)
    }
}

pub(super) fn map_h1_response<C>(
    response: crate::xhttp_h1_client::H1StreamingResponse<C>,
) -> DownlinkHttpResponse
where
    C: H1PacketConnector,
{
    let status = response.status();
    let headers = response.headers().clone();
    DownlinkHttpResponse {
        status,
        headers,
        body: Box::new(response.into_body()),
        #[cfg(feature = "experimental-h3")]
        control_completion: None,
    }
}

#[must_use]
pub const fn map_h1_streaming_open(error: H1StreamingOpenError) -> DownlinkOpenError {
    match error {
        H1StreamingOpenError::Cancelled => DownlinkOpenError::Cancelled,
        H1StreamingOpenError::TimedOut => DownlinkOpenError::TimedOut,
        H1StreamingOpenError::ConnectionLost => DownlinkOpenError::ConnectionLost,
        H1StreamingOpenError::Transport => DownlinkOpenError::Transport,
        H1StreamingOpenError::LocalConstruction => DownlinkOpenError::LocalConstruction,
    }
}

pub(super) struct RealityH2DownlinkTransport {
    pub(super) pool: Arc<Mutex<RealityH2PacketParentPool>>,
}

#[derive(Clone)]
pub(super) struct H2DownlinkReadContext {
    pub(super) endpoint_cancellation: CancellationToken,
    pub(super) request_cancellation: CancellationToken,
    pub(super) local_cancellation: CancellationToken,
    pub(super) cancellation: H2RequestCancellation,
    pub(super) header_timeout: Duration,
    pub(super) establishment_deadline: Arc<Mutex<Option<Instant>>>,
}

impl H2DownlinkReadContext {
    pub(super) fn new(
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> Self {
        let cancellation = H2RequestCancellation::from_tokens([
            endpoint_cancellation.clone(),
            request_cancellation.clone(),
            local_cancellation.clone(),
        ]);
        Self {
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
            cancellation,
            header_timeout,
            establishment_deadline: Arc::new(Mutex::new(Some(establishment_deadline))),
        }
    }

    pub(super) fn establishment_deadline(&self) -> Option<Instant> {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn finish_establishment(&self) {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

impl DownlinkHttpTransport for RealityH2DownlinkTransport {
    fn stage(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        let pending = self
            .pool
            .lock()
            .map_err(|_| DownlinkOpenError::LocalConstruction)?
            .stage_streaming_request(requirement, request, header_timeout)
            .map_err(map_preflight)?;
        Ok(Box::new(RealityH2PendingResponse {
            pending: Some(pending),
            context: None,
        }))
    }
}

pub(super) struct XmuxRealityH2DownlinkTransport {
    pub(super) pool: H2XmuxPoolHandle<RealityH2PacketParentPool>,
    pub(super) context: Option<H2DownlinkReadContext>,
}

impl DownlinkHttpTransport for XmuxRealityH2DownlinkTransport {
    fn stage(
        &self,
        requirement: PacketParent,
        request: Request<()>,
        header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        let context = self.context.clone();
        let pending = self
            .pool
            .with_pool(|pool| match &context {
                Some(context) => pool.stage_streaming_request_with_cancellations(
                    requirement,
                    request,
                    header_timeout.min(context.header_timeout),
                    context.cancellation.clone(),
                    context.establishment_deadline(),
                ),
                None => pool.stage_streaming_request(requirement, request, header_timeout),
            })
            .map_err(|_| DownlinkOpenError::LocalConstruction)?
            .map_err(map_preflight)?;
        Ok(Box::new(RealityH2PendingResponse {
            pending: Some(pending),
            context,
        }))
    }
}

pub(super) struct RealityH2PendingResponse {
    pub(super) pending: Option<H2PendingStreamingResponse>,
    pub(super) context: Option<H2DownlinkReadContext>,
}

impl PendingDownlinkResponse for RealityH2PendingResponse {
    fn wait(mut self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError> {
        self.pending
            .take()
            .ok_or(DownlinkOpenError::LocalConstruction)?
            .wait()
            .map(|response| map_h2_response(response, self.context.clone()))
            .map_err(map_streaming_open)
    }

    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError> {
        self.pending
            .as_ref()
            .ok_or(DownlinkOpenError::LocalConstruction)?
            .try_wait()
            .map(|response| {
                response.map(|response| map_h2_response(response, self.context.clone()))
            })
            .map_err(map_streaming_open)
    }
}

pub(super) fn map_h2_response(
    response: H2StreamingResponse,
    context: Option<H2DownlinkReadContext>,
) -> DownlinkHttpResponse {
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body();
    let body: Box<dyn Read + Send> = match context {
        Some(context) => Box::new(ContextualH2StreamingBody { body, context }),
        None => Box::new(body),
    };
    DownlinkHttpResponse {
        status,
        headers,
        body,
        #[cfg(feature = "experimental-h3")]
        control_completion: None,
    }
}

pub(super) struct ContextualH2StreamingBody {
    pub(super) body: crate::xhttp_h2_parent::H2StreamingBody,
    pub(super) context: H2DownlinkReadContext,
}

impl Read for ContextualH2StreamingBody {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.body.read_with_cancellations(
            output,
            self.context.establishment_deadline(),
            &[
                &self.context.endpoint_cancellation,
                &self.context.request_cancellation,
                &self.context.local_cancellation,
            ],
        )
    }
}

#[must_use]
pub const fn map_preflight(error: PacketPreflightFailure) -> DownlinkOpenError {
    match error {
        PacketPreflightFailure::Cancelled => DownlinkOpenError::Cancelled,
        PacketPreflightFailure::Unavailable => DownlinkOpenError::ConnectionLost,
        PacketPreflightFailure::LocalConstruction => DownlinkOpenError::LocalConstruction,
    }
}

#[must_use]
pub const fn map_streaming_open(error: H2StreamingOpenError) -> DownlinkOpenError {
    match error {
        H2StreamingOpenError::Cancelled => DownlinkOpenError::Cancelled,
        H2StreamingOpenError::TimedOut => DownlinkOpenError::TimedOut,
        H2StreamingOpenError::ConnectionLost => DownlinkOpenError::ConnectionLost,
        H2StreamingOpenError::Transport => DownlinkOpenError::Transport,
    }
}

pub(super) trait DownlinkClock: Send + Sync {
    fn now(&self) -> Duration;
    fn wait(&self, duration: Duration, cancellation: &H2RequestCancellation) -> bool;

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn wait_timing_observed(
        &self,
        duration: Duration,
        cancellation: &H2RequestCancellation,
        _timing: Option<&dyn AckTimingObserver>,
        #[cfg(feature = "experimental-h1-async-client")] qualification: Option<
            &H1AckQualificationSession,
        >,
    ) -> bool {
        // Custom/test clocks do not fabricate a registration timestamp.
        #[cfg(feature = "experimental-h1-async-client")]
        {
            self.wait_observed(duration, cancellation, qualification)
        }
        #[cfg(not(feature = "experimental-h1-async-client"))]
        {
            self.wait(duration, cancellation)
        }
    }

    #[cfg(feature = "experimental-h1-async-client")]
    fn wait_observed(
        &self,
        duration: Duration,
        cancellation: &H2RequestCancellation,
        _qualification: Option<&H1AckQualificationSession>,
    ) -> bool {
        self.wait(duration, cancellation)
    }
}

pub(super) struct SystemDownlinkClock {
    pub(super) origin: Instant,
}

impl SystemDownlinkClock {
    pub(super) fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    pub(super) fn wait_until(deadline: Instant, cancellation: &H2RequestCancellation) -> bool {
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            thread::sleep((deadline - now).min(CANCELLATION_POLL_INTERVAL));
        }
    }
}

impl DownlinkClock for SystemDownlinkClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wait(&self, duration: Duration, cancellation: &H2RequestCancellation) -> bool {
        let Some(deadline) = Instant::now().checked_add(duration) else {
            return false;
        };
        Self::wait_until(deadline, cancellation)
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn wait_timing_observed(
        &self,
        duration: Duration,
        cancellation: &H2RequestCancellation,
        timing: Option<&dyn AckTimingObserver>,
        #[cfg(feature = "experimental-h1-async-client")] qualification: Option<
            &H1AckQualificationSession,
        >,
    ) -> bool {
        let Some(timing) = timing else {
            #[cfg(feature = "experimental-h1-async-client")]
            {
                return self.wait_observed(duration, cancellation, qualification);
            }
            #[cfg(not(feature = "experimental-h1-async-client"))]
            {
                return self.wait(duration, cancellation);
            }
        };
        let registered = Instant::now();
        let Some(deadline) = registered.checked_add(duration) else {
            return false;
        };
        #[cfg(feature = "experimental-h1-async-client")]
        if let Some(qualification) = qualification {
            let _ = qualification.wait_registered(registered, deadline);
        }
        timing.record(AckTimingEvent::WaitRegistered(AckWaitObservation {
            registered,
            planned: deadline,
            timer_registration_id: None,
        }));
        Self::wait_until(deadline, cancellation)
    }

    #[cfg(feature = "experimental-h1-async-client")]
    fn wait_observed(
        &self,
        duration: Duration,
        cancellation: &H2RequestCancellation,
        qualification: Option<&H1AckQualificationSession>,
    ) -> bool {
        let Some(qualification) = qualification else {
            return self.wait(duration, cancellation);
        };
        let registered = Instant::now();
        let Some(deadline) = registered.checked_add(duration) else {
            return false;
        };
        let _ = qualification.wait_registered(registered, deadline);
        Self::wait_until(deadline, cancellation)
    }
}

