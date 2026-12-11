// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Plain HTTP GET stream-down readers for XHTTP clients (H1, H2, H3, and native async).
//!
//! Sends standard XHTTP `GET` requests with zero private downlink framing or
//! ACK/fencing headers, while preserving cancellation proof binding and XMUX
//! admission lifetime management.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::header::{ACCEPT_ENCODING, HeaderValue};
use http::{Method, Request};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::PacketParent;

use crate::PacketPreflightFailure;
use crate::xhttp_h1_client::{H1PacketConnector, H1PacketParentPool, H1StreamingOpenError};
use crate::xhttp_h2_parent::{
    H2RequestCancellation, H2StreamingOpenError, H2StreamingResponse, RealityH2PacketParentPool,
};
use crate::xhttp_request_cancellation::{XhttpCancellationObservation, XhttpRequestCancellation};
use crate::xhttp_xmux::{
    H2XmuxContinuationOwner, H2XmuxPacketUpSession, H2XmuxRequestLease,
};

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use std::future::Future;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use std::pin::Pin;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use crate::xhttp_native_response::{NativeHttpResponse, NativeResponseBody};

/// Bounded header timeout for initial XHTTP stream-down `GET` requests.
pub const LEGACY_DOWNLINK_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(feature = "experimental-h3")]
const H3_DOWNLINK_READ_STEP: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkOpenError {
    Cancelled,
    TimedOut,
    ConnectionLost,
    Transport,
    LocalConstruction,
}

#[must_use]
pub fn open_error(error: DownlinkOpenError) -> io::Error {
    let kind = match error {
        DownlinkOpenError::Cancelled => io::ErrorKind::ConnectionAborted,
        DownlinkOpenError::TimedOut => io::ErrorKind::TimedOut,
        DownlinkOpenError::ConnectionLost => io::ErrorKind::ConnectionReset,
        DownlinkOpenError::Transport => io::ErrorKind::Other,
        DownlinkOpenError::LocalConstruction => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, format!("XHTTP downlink HTTP open failed: {error:?}"))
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

fn validate_get_request(request: Request<()>) -> io::Result<Request<()>> {
    if request.method() != Method::GET
        || request.uri().scheme().is_none()
        || request.uri().authority().is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP stream-down requires an absolute GET request",
        ));
    }
    Ok(request)
}

fn ensure_identity_accept_encoding(request: &mut Request<()>) {
    if !request.headers().contains_key(ACCEPT_ENCODING) {
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
}

trait DownlinkLifetimeOwner: Send {}
impl<T: Send> DownlinkLifetimeOwner for T {}

// ---------------------------------------------------------------------------
// Cancellation proof binding (H1 / H2 sync callers)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LegacyReadCancelled {
    observation: XhttpCancellationObservation,
    message: &'static str,
}

impl std::fmt::Display for LegacyReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for LegacyReadCancelled {}

fn legacy_read_cancelled(
    cancellation: &XhttpRequestCancellation,
    message: &'static str,
) -> io::Error {
    let Some(observation) = cancellation.observe_cancelled() else {
        return io::Error::new(io::ErrorKind::ConnectionAborted, message);
    };
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        LegacyReadCancelled {
            observation,
            message,
        },
    )
}

#[derive(Debug)]
struct H2ReadCancelled {
    original: io::Error,
}

impl std::fmt::Display for H2ReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.original, formatter)
    }
}

impl std::error::Error for H2ReadCancelled {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.original)
    }
}

fn bind_h2_read_cancellation(
    error: io::Error,
    context: Option<&H2DownlinkReadContext>,
) -> io::Error {
    let Some(context) = context else {
        return error;
    };
    let Some(origin) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<LegacyReadCancelled>())
    else {
        return error;
    };
    if !origin.observation.matches(&context.cancellation) {
        return error;
    }
    io::Error::new(error.kind(), H2ReadCancelled { original: error })
}

fn h2_read_cancel_origin(error: &io::Error) -> Option<&LegacyReadCancelled> {
    error
        .get_ref()?
        .downcast_ref::<H2ReadCancelled>()?
        .original
        .get_ref()?
        .downcast_ref::<LegacyReadCancelled>()
}

/// H2 context order is endpoint/caller/local. Only this request's original
/// caller authority, observed at the downlink read cancellation branch, qualifies.
#[must_use]
pub fn h2_caller_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    h2_read_cancel_origin(error).is_some_and(|origin| {
        origin.observation.authority_was_cancelled(1)
            && origin.observation.authority_matches(1, caller)
    })
}

#[derive(Debug)]
struct H1ReadCancelled {
    original: io::Error,
}

impl std::fmt::Display for H1ReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.original, formatter)
    }
}

impl std::error::Error for H1ReadCancelled {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.original)
    }
}

fn bind_h1_read_cancellation(
    error: io::Error,
    context: Option<&H1DownlinkReadContext>,
) -> io::Error {
    let Some(context) = context else {
        return error;
    };
    let Some(origin) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<LegacyReadCancelled>())
    else {
        return error;
    };
    if !origin.observation.matches(&context.cancellation) {
        return error;
    }
    io::Error::new(error.kind(), H1ReadCancelled { original: error })
}

fn h1_read_cancel_origin(error: &io::Error) -> Option<&LegacyReadCancelled> {
    error
        .get_ref()?
        .downcast_ref::<H1ReadCancelled>()?
        .original
        .get_ref()?
        .downcast_ref::<LegacyReadCancelled>()
}

/// Proof must come from this H1 request's actual Read operation and the exact
/// caller authority passed to the SOCKS session. H1 context order is endpoint/caller/local.
#[must_use]
pub fn h1_caller_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    h1_read_cancel_origin(error).is_some_and(|origin| {
        origin.observation.authority_was_cancelled(1)
            && origin.observation.authority_matches(1, caller)
    })
}

// ---------------------------------------------------------------------------
// H2 Blocking Stream-Down Reader
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct H2DownlinkReadContext {
    endpoint_cancellation: CancellationToken,
    request_cancellation: CancellationToken,
    local_cancellation: CancellationToken,
    cancellation: H2RequestCancellation,
    header_timeout: Duration,
    establishment_deadline: Arc<Mutex<Option<Instant>>>,
}

impl H2DownlinkReadContext {
    fn new(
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

    fn establishment_deadline(&self) -> Option<Instant> {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn finish_establishment(&self) {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

struct ContextualH2StreamingBody {
    body: crate::xhttp_h2_parent::H2StreamingBody,
    context: H2DownlinkReadContext,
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

fn finish_h2_response(
    response: H2StreamingResponse,
    context: Option<H2DownlinkReadContext>,
) -> io::Result<Box<dyn Read + Send>> {
    if response.status() != 200 {
        return Err(io::Error::other(format!(
            "XHTTP stream-down GET returned HTTP {}",
            response.status()
        )));
    }
    let body = response.into_body();
    Ok(match context {
        Some(context) => Box::new(ContextualH2StreamingBody { body, context }),
        None => Box::new(body),
    })
}

/// Blocking H2 reader for plain XHTTP `stream-down`.
pub struct RealityH2LegacyDownlinkReader {
    body: Option<Box<dyn Read + Send>>,
    cancellation: H2RequestCancellation,
    closed: bool,
    xmux_request: Option<H2XmuxRequestLease<RealityH2PacketParentPool>>,
    xmux_continuation: Option<H2XmuxContinuationOwner<RealityH2PacketParentPool>>,
    h2_context: Option<H2DownlinkReadContext>,
}

impl RealityH2LegacyDownlinkReader {
    /// Opens one plain stream-down GET on a shared Reality/H2 parent pool.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-GET/non-absolute request, parent open failure,
    /// non-200 status, or cancellation.
    pub fn open(
        pool: &Mutex<RealityH2PacketParentPool>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self> {
        let request = validate_get_request(request)?;
        let pending = pool
            .lock()
            .map_err(|_| open_error(DownlinkOpenError::LocalConstruction))?
            .stage_streaming_request(PacketParent::Existing, request, LEGACY_DOWNLINK_ATTEMPT_TIMEOUT)
            .map_err(|error| open_error(map_preflight(error)))?;
        let response = pending
            .wait()
            .map_err(|error| open_error(map_streaming_open(error)))?;
        let body = finish_h2_response(response, None)?;
        Ok(Self {
            body: Some(body),
            cancellation: H2RequestCancellation::single(cancellation),
            closed: false,
            xmux_request: None,
            xmux_continuation: None,
            h2_context: None,
        })
    }

    /// Opens plain stream-down on the XMUX client that admitted this logical session.
    ///
    /// # Errors
    ///
    /// Returns an error when XMUX admission or the HTTP GET fails.
    pub fn open_for_xmux_session(
        session: &H2XmuxPacketUpSession<RealityH2PacketParentPool>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self> {
        let request = validate_get_request(request)?;
        let (xmux_request, xmux_continuation) = session
            .begin_downlink_admission_request()
            .map_err(|error| io::Error::other(format!("XMUX downlink admission failed: {error}")))?;
        let pending = xmux_request
            .pool_handle()
            .with_pool(|pool| {
                pool.stage_streaming_request(
                    PacketParent::Existing,
                    request,
                    LEGACY_DOWNLINK_ATTEMPT_TIMEOUT,
                )
            })
            .map_err(|_| open_error(DownlinkOpenError::LocalConstruction))?
            .map_err(|error| open_error(map_preflight(error)))?;
        let response = pending
            .wait()
            .map_err(|error| open_error(map_streaming_open(error)))?;
        let body = finish_h2_response(response, None)?;
        Ok(Self {
            body: Some(body),
            cancellation: H2RequestCancellation::single(cancellation),
            closed: false,
            xmux_request: Some(xmux_request),
            xmux_continuation,
            h2_context: None,
        })
    }

    /// Opens plain stream-down on the XMUX client with endpoint/caller/local cancellation context.
    ///
    /// # Errors
    ///
    /// Returns an error when XMUX admission or the HTTP GET fails.
    pub fn open_for_xmux_session_with_context(
        session: &H2XmuxPacketUpSession<RealityH2PacketParentPool>,
        request: Request<()>,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> io::Result<Self> {
        let request = validate_get_request(request)?;
        let (xmux_request, xmux_continuation) = session
            .begin_downlink_admission_request()
            .map_err(|error| io::Error::other(format!("XMUX downlink admission failed: {error}")))?;
        let context = H2DownlinkReadContext::new(
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
            header_timeout,
            establishment_deadline,
        );
        let pending = xmux_request
            .pool_handle()
            .with_pool(|pool| {
                pool.stage_streaming_request_with_cancellations(
                    PacketParent::Existing,
                    request,
                    LEGACY_DOWNLINK_ATTEMPT_TIMEOUT.min(context.header_timeout),
                    context.cancellation.clone(),
                    context.establishment_deadline(),
                )
            })
            .map_err(|_| open_error(DownlinkOpenError::LocalConstruction))?
            .map_err(|error| open_error(map_preflight(error)))?;
        let response = pending
            .wait()
            .map_err(|error| open_error(map_streaming_open(error)))?;
        let body = finish_h2_response(response, Some(context.clone()))?;
        Ok(Self {
            body: Some(body),
            cancellation: context.cancellation.clone(),
            closed: false,
            xmux_request: Some(xmux_request),
            xmux_continuation,
            h2_context: Some(context),
        })
    }

    pub fn finish_establishment(&self) {
        if let Some(context) = &self.h2_context {
            context.finish_establishment();
        }
    }

    /// Closes the stream-down reader and releases its XMUX leases.
    ///
    /// # Errors
    ///
    /// Infallible on plain streams; returns `io::Result<()>` for caller symmetry.
    pub fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.body = None;
        self.xmux_continuation = None;
        self.xmux_request = None;
        Ok(())
    }
}

impl Read for RealityH2LegacyDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.closed {
            return Ok(0);
        }
        if self.cancellation.is_cancelled() {
            return Err(bind_h2_read_cancellation(
                legacy_read_cancelled(&self.cancellation, "XHTTP H2 downlink was cancelled"),
                self.h2_context.as_ref(),
            ));
        }
        let Some(body) = self.body.as_mut() else {
            return Ok(0);
        };
        match body.read(output) {
            Ok(read) => Ok(read),
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionAborted
                    && self.cancellation.is_cancelled() =>
            {
                Err(bind_h2_read_cancellation(
                    legacy_read_cancelled(&self.cancellation, "XHTTP H2 downlink was cancelled"),
                    self.h2_context.as_ref(),
                ))
            }
            Err(error) => Err(error),
        }
    }
}

// ---------------------------------------------------------------------------
// H1 Blocking Stream-Down Reader
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct H1DownlinkReadContext {
    cancellation: XhttpRequestCancellation,
    header_timeout: Option<Duration>,
    establishment_deadline: Arc<Mutex<Option<Instant>>>,
}

impl H1DownlinkReadContext {
    fn new(
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> Self {
        Self {
            cancellation: XhttpRequestCancellation::from_tokens([
                endpoint_cancellation,
                request_cancellation,
                local_cancellation,
            ]),
            header_timeout: Some(header_timeout),
            establishment_deadline: Arc::new(Mutex::new(Some(establishment_deadline))),
        }
    }

    fn establishment_deadline(&self) -> Option<Instant> {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn finish_establishment(&self) {
        *self
            .establishment_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// Blocking plain XHTTP `stream-down` reader over bounded HTTP/1 parents.
pub struct H1LegacyDownlinkReader {
    body: Option<Box<dyn Read + Send>>,
    cancellation: XhttpRequestCancellation,
    closed: bool,
    xmux_lifetime: Option<Box<dyn DownlinkLifetimeOwner>>,
    h1_context: Option<H1DownlinkReadContext>,
}

impl H1LegacyDownlinkReader {
    /// Opens one plain stream-down GET on a bounded H1 parent pool.
    ///
    /// # Errors
    ///
    /// Returns invalid request, pool admission, transport, or non-200 status errors.
    pub fn open<C>(
        pool: &H1PacketParentPool<C>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self>
    where
        C: H1PacketConnector,
    {
        let mut request = validate_get_request(request)?;
        ensure_identity_accept_encoding(&mut request);
        let pending = pool
            .stage_streaming_request(
                PacketParent::Existing,
                &request,
                cancellation.clone(),
                LEGACY_DOWNLINK_ATTEMPT_TIMEOUT,
            )
            .map_err(|error| open_error(map_preflight(error)))?;
        let response = pending
            .wait()
            .map_err(|error| open_error(map_h1_streaming_open(error)))?;
        if response.status() != 200 {
            return Err(io::Error::other(format!(
                "XHTTP H1 stream-down GET returned HTTP {}",
                response.status()
            )));
        }
        Ok(Self {
            body: Some(Box::new(response.into_body())),
            cancellation: XhttpRequestCancellation::single(cancellation),
            closed: false,
            xmux_lifetime: None,
            h1_context: None,
        })
    }

    /// Opens plain stream-down on the XMUX client with endpoint/caller/local cancellation context.
    ///
    /// # Errors
    ///
    /// Returns XMUX admission, pool, transport, or non-200 status errors.
    pub fn open_for_xmux_session_with_context<C>(
        session: &H2XmuxPacketUpSession<H1PacketParentPool<C>>,
        request: Request<()>,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> io::Result<Self>
    where
        C: H1PacketConnector,
    {
        let mut request = validate_get_request(request)?;
        ensure_identity_accept_encoding(&mut request);
        let (xmux_request, xmux_continuation) = session
            .begin_downlink_admission_request()
            .map_err(|error| io::Error::other(format!("XMUX downlink admission failed: {error}")))?;
        let context = H1DownlinkReadContext::new(
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
            header_timeout,
            establishment_deadline,
        );
        let timeout = context
            .header_timeout
            .map_or(LEGACY_DOWNLINK_ATTEMPT_TIMEOUT, |limit| {
                LEGACY_DOWNLINK_ATTEMPT_TIMEOUT.min(limit)
            });
        let response = xmux_request
            .pool_handle()
            .with_pool(|pool| {
                pool.stage_streaming_request_with_cancellations(
                    PacketParent::Existing,
                    &request,
                    context.cancellation.clone(),
                    timeout,
                    context.establishment_deadline(),
                )
            })
            .map_err(|_| open_error(DownlinkOpenError::LocalConstruction))?
            .map_err(|error| open_error(map_preflight(error)))?
            .wait()
            .map_err(|error| open_error(map_h1_streaming_open(error)))?;
        if response.status() != 200 {
            return Err(io::Error::other(format!(
                "XHTTP H1 stream-down GET returned HTTP {}",
                response.status()
            )));
        }
        Ok(Self {
            body: Some(Box::new(response.into_body())),
            cancellation: context.cancellation.clone(),
            closed: false,
            xmux_lifetime: Some(Box::new((xmux_request, xmux_continuation))),
            h1_context: Some(context),
        })
    }

    pub fn finish_establishment(&self) {
        if let Some(context) = &self.h1_context {
            context.finish_establishment();
        }
    }

    /// Closes the stream-down reader and releases its H1 pool lease.
    ///
    /// # Errors
    ///
    /// Infallible on plain streams; returns `io::Result<()>` for caller symmetry.
    pub fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.body = None;
        self.xmux_lifetime = None;
        Ok(())
    }
}

impl Read for H1LegacyDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.closed {
            return Ok(0);
        }
        if self.cancellation.is_cancelled() {
            return Err(bind_h1_read_cancellation(
                legacy_read_cancelled(&self.cancellation, "XHTTP H1 downlink was cancelled"),
                self.h1_context.as_ref(),
            ));
        }
        let Some(body) = self.body.as_mut() else {
            return Ok(0);
        };
        match body.read(output) {
            Ok(read) => Ok(read),
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionAborted
                    && self.cancellation.is_cancelled() =>
            {
                Err(bind_h1_read_cancellation(
                    legacy_read_cancelled(&self.cancellation, "XHTTP H1 downlink was cancelled"),
                    self.h1_context.as_ref(),
                ))
            }
            Err(error) => Err(error),
        }
    }
}

// ---------------------------------------------------------------------------
// H3 Blocking Stream-Down Reader (`experimental-h3`)
// ---------------------------------------------------------------------------

#[cfg(feature = "experimental-h3")]
#[derive(Clone)]
struct H3DownlinkReadContext {
    deadline: Arc<Mutex<Option<Instant>>>,
    tokens: [CancellationToken; 3],
}

#[cfg(feature = "experimental-h3")]
impl H3DownlinkReadContext {
    fn deadline(&self) -> Option<Instant> {
        *self
            .deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check(&self) -> io::Result<()> {
        if self
            .deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.tokens[2].cancel();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "H3 VLESS response deadline expired",
            ));
        }
        if self.tokens.iter().any(CancellationToken::is_cancelled) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "H3 VLESS response was cancelled",
            ));
        }
        Ok(())
    }

    async fn cancelled(&self) {
        tokio::select! {
            () = self.tokens[0].cancelled() => {},
            () = self.tokens[1].cancelled() => {},
            () = self.tokens[2].cancelled() => {},
        }
    }
}

#[cfg(feature = "experimental-h3")]
fn map_h3_open_outcome(outcome: crate::PacketCommittedOutcome) -> DownlinkOpenError {
    match outcome {
        crate::PacketCommittedOutcome::Terminal(
            weneed_transport_core::PacketTerminalFailure::Cancelled,
        ) => DownlinkOpenError::Cancelled,
        crate::PacketCommittedOutcome::Terminal(
            weneed_transport_core::PacketTerminalFailure::LocalConstruction,
        ) => DownlinkOpenError::LocalConstruction,
        crate::PacketCommittedOutcome::Ambiguous(
            weneed_transport_core::AmbiguousPacketFailure::WriteOrResponseTimeout,
        ) => DownlinkOpenError::TimedOut,
        crate::PacketCommittedOutcome::Ambiguous(
            weneed_transport_core::AmbiguousPacketFailure::ConnectionLost,
        ) => DownlinkOpenError::ConnectionLost,
        crate::PacketCommittedOutcome::Ambiguous(
            weneed_transport_core::AmbiguousPacketFailure::Transport,
        )
        | crate::PacketCommittedOutcome::Response { .. } => DownlinkOpenError::Transport,
    }
}

#[cfg(feature = "experimental-h3")]
struct H3DownlinkBodyReader {
    island: Arc<tokio::runtime::Runtime>,
    drive: Arc<crate::xhttp_h3_client::H3DriveLock>,
    connection: weneed_h3_transport::quinn::Connection,
    stream: weneed_h3_transport::h3::client::RequestStream<
        weneed_h3_transport::h3_quinn::BidiStream<bytes::Bytes>,
        bytes::Bytes,
    >,
    cancellation: XhttpRequestCancellation,
    _request_guard: weneed_h3_transport::task_runtime::LiveGuard,
    buffered: Option<bytes::Bytes>,
    eof: bool,
    context: Option<H3DownlinkReadContext>,
}

#[cfg(feature = "experimental-h3")]
impl H3DownlinkBodyReader {
    fn copy_buffered(&mut self, output: &mut [u8]) -> Option<usize> {
        use bytes::Buf as _;
        let buffered = self.buffered.as_mut()?;
        let count = buffered.remaining().min(output.len());
        output
            .get_mut(..count)?
            .copy_from_slice(buffered.chunk().get(..count)?);
        buffered.advance(count);
        if !buffered.has_remaining() {
            self.buffered = None;
        }
        Some(count)
    }
}

#[cfg(feature = "experimental-h3")]
impl Read for H3DownlinkBodyReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        use bytes::Buf as _;

        if output.is_empty() {
            return Ok(0);
        }
        if let Some(context) = &self.context {
            context.check()?;
        }
        if let Some(count) = self.copy_buffered(output) {
            return Ok(count);
        }
        if self.eof {
            return Ok(0);
        }
        loop {
            if let Some(context) = &self.context {
                context.check()?;
            }
            if self.cancellation.is_cancelled() {
                self.eof = true;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "H3 downlink read was cancelled",
                ));
            }
            let deadline = self
                .context
                .as_ref()
                .and_then(H3DownlinkReadContext::deadline)
                .map_or(Instant::now() + H3_DOWNLINK_READ_STEP, |deadline| {
                    deadline.min(Instant::now() + H3_DOWNLINK_READ_STEP)
                });
            let step = async {
                tokio::select! {
                    biased;
                    result = tokio::time::timeout_at(
                        tokio::time::Instant::from_std(deadline),
                        self.stream.recv_data(),
                    ) => Some(result),
                    () = async {
                        match &self.context {
                            Some(context) => context.cancelled().await,
                            None => self.cancellation.cancelled().await,
                        }
                    } => None,
                }
            };
            let result = crate::xhttp_h3_client::drive_block_on(&self.island, &self.drive, step);
            let Some(result) = result else {
                self.eof = true;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "H3 downlink read was cancelled",
                ));
            };
            match result {
                Err(_) => {
                    if let Some(context) = &self.context {
                        context.check()?;
                    }
                }
                Ok(Ok(Some(mut chunk))) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    if bytes.is_empty() {
                        continue;
                    }
                    self.buffered = Some(bytes);
                    if let Some(count) = self.copy_buffered(output) {
                        return Ok(count);
                    }
                }
                Ok(Ok(None)) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(Err(error)) => {
                    self.eof = true;
                    let kind = if self.connection.close_reason().is_some() {
                        io::ErrorKind::ConnectionReset
                    } else {
                        io::ErrorKind::Other
                    };
                    return Err(io::Error::new(kind, format!("H3 downlink read: {error:?}")));
                }
            }
        }
    }
}

/// Blocking plain XHTTP `stream-down` reader over an H3 XMUX shared pool.
#[cfg(feature = "experimental-h3")]
pub struct H3LegacyDownlinkReader {
    body: Option<H3DownlinkBodyReader>,
    xmux_lifetime: Option<Box<dyn DownlinkLifetimeOwner>>,
    context: Option<H3DownlinkReadContext>,
}

#[cfg(feature = "experimental-h3")]
impl H3LegacyDownlinkReader {
    /// Opens a plain H3 stream-down GET on the session's XMUX shared pool.
    ///
    /// # Errors
    ///
    /// Returns XMUX admission, pool, QUIC/H3 open, or non-200 status errors.
    pub fn open_for_xmux_session_with_context(
        session: &H2XmuxPacketUpSession<crate::xhttp_h3_client::H3SharedPool>,
        request: Request<()>,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> io::Result<Self> {
        let mut request = validate_get_request(request)?;
        ensure_identity_accept_encoding(&mut request);
        let (xmux_request, xmux_continuation) = session
            .begin_downlink_admission_request()
            .map_err(|error| io::Error::other(format!("XMUX downlink admission failed: {error}")))?;
        let context = H3DownlinkReadContext {
            deadline: Arc::new(Mutex::new(Some(establishment_deadline))),
            tokens: [
                endpoint_cancellation.clone(),
                request_cancellation.clone(),
                local_cancellation.clone(),
            ],
        };
        let cancellation = XhttpRequestCancellation::from_tokens([
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
        ]);
        let timeout = LEGACY_DOWNLINK_ATTEMPT_TIMEOUT.min(header_timeout);
        let mut deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| open_error(DownlinkOpenError::LocalConstruction))?;
        deadline = deadline.min(establishment_deadline);
        let (lease, request_guard) = xmux_request
            .pool_handle()
            .with_pool(|shared| {
                let mut slot = shared.lock_pool();
                let Some(pool) = slot.as_mut() else {
                    return Err(DownlinkOpenError::ConnectionLost);
                };
                let request_guard =
                    weneed_h3_transport::task_runtime::LiveCounts::guard(&pool.counts().requests);
                let lease = pool
                    .acquire_with_cancellations(
                        PacketParent::Existing,
                        Some(cancellation.clone()),
                        Some(deadline),
                    )
                    .map_err(map_preflight)?;
                Ok((lease, request_guard))
            })
            .map_err(|_| open_error(DownlinkOpenError::LocalConstruction))?
            .map_err(open_error)?;
        let (island, drive, connection, mut send_request) = lease.into_stream_parts();
        let head = async move {
            let mut stream = send_request.send_request(request).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            Ok::<_, crate::xhttp_h3_client::H3StepFailure>((stream, response))
        };
        let cancelled = {
            let cancellation = cancellation.clone();
            move || cancellation.is_cancelled()
        };
        let step = crate::xhttp_h3_client::await_h3_step(deadline, &cancelled, &connection, head);
        let (stream, response) = crate::xhttp_h3_client::drive_block_on(&island, &drive, step)
            .map_err(|outcome| open_error(map_h3_open_outcome(outcome)))?;
        if response.status().as_u16() != 200 {
            return Err(io::Error::other(format!(
                "XHTTP H3 stream-down GET returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let body = H3DownlinkBodyReader {
            island,
            drive,
            connection,
            stream,
            cancellation,
            _request_guard: request_guard,
            buffered: None,
            eof: false,
            context: Some(context.clone()),
        };
        Ok(Self {
            body: Some(body),
            xmux_lifetime: Some(Box::new((xmux_request, xmux_continuation))),
            context: Some(context),
        })
    }

    pub fn finish_establishment(&self) {
        if let Some(context) = &self.context {
            *context
                .deadline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }

    /// Closes the H3 stream-down reader and releases its stream guard.
    ///
    /// # Errors
    ///
    /// Infallible on plain streams; returns `io::Result<()>` for caller symmetry.
    pub fn close(&mut self) -> io::Result<()> {
        self.body = None;
        self.xmux_lifetime = None;
        Ok(())
    }
}

#[cfg(feature = "experimental-h3")]
impl Read for H3LegacyDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let Some(body) = self.body.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H3 downlink is closed",
            ));
        };
        body.read(output)
    }
}

#[cfg(feature = "experimental-h3")]
impl Drop for H3LegacyDownlinkReader {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ---------------------------------------------------------------------------
// Native Async Stream-Down Reader (`experimental-h1-async-client` / `experimental-h2-async`)
// ---------------------------------------------------------------------------

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub type AsyncDownlinkFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Transport-generic plain HTTP GET opener for native async H1/H2 stream-down.
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub trait AsyncDownlinkTransport: Send + Sync {
    type Body: NativeResponseBody;

    fn open(
        &self,
        parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<Self::Body>, DownlinkOpenError>>;

    fn finish_establishment(&self) {}
}

/// Plain native async HTTP GET stream-down reader.
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
pub struct NativeLegacyDownlinkReader<B: NativeResponseBody> {
    transport: Arc<dyn AsyncDownlinkTransport<Body = B>>,
    body: Option<B>,
    cancellation: XhttpRequestCancellation,
    closed: bool,
}

#[cfg(feature = "experimental-h1-async-client")]
pub type AsyncLegacyDownlinkReader =
    NativeLegacyDownlinkReader<crate::xhttp_h1_client::asynchronous::AsyncH1Body>;

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
impl<B: NativeResponseBody> NativeLegacyDownlinkReader<B> {
    /// Opens one plain async XHTTP stream-down `GET` request.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-GET/non-absolute request, transport open failure,
    /// non-200 HTTP status, or cancellation.
    pub async fn open(
        transport: Arc<dyn AsyncDownlinkTransport<Body = B>>,
        request: Request<()>,
        cancellation: XhttpRequestCancellation,
    ) -> io::Result<Self> {
        let mut request = validate_get_request(request)?;
        ensure_identity_accept_encoding(&mut request);
        if cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP async downlink was cancelled",
            ));
        }
        let response = transport
            .open(
                PacketParent::Existing,
                request,
                LEGACY_DOWNLINK_ATTEMPT_TIMEOUT,
            )
            .await
            .map_err(open_error)?;
        if response.status != 200 {
            return Err(io::Error::other(format!(
                "XHTTP async stream-down GET returned HTTP {}",
                response.status
            )));
        }
        Ok(Self {
            transport,
            body: Some(response.body),
            cancellation,
            closed: false,
        })
    }

    pub fn finish_establishment(&self) {
        self.transport.finish_establishment();
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport body fails or is cancelled.
    pub async fn ensure_read_ready(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        if self.cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP async downlink was cancelled",
            ));
        }
        match self.body.as_mut() {
            Some(body) => body.ensure_read_ready().await,
            None => Ok(()),
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport body fails or is cancelled.
    pub fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        if output.is_empty() || self.closed {
            return Ok(Some(0));
        }
        if self.cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP async downlink was cancelled",
            ));
        }
        match self.body.as_mut() {
            Some(body) => body.consume_ready(output),
            None => Ok(Some(0)),
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport body fails or is cancelled.
    pub async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.closed {
            return Ok(0);
        }
        if self.cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "XHTTP async downlink was cancelled",
            ));
        }
        match self.body.as_mut() {
            Some(body) => body.read(output).await,
            None => Ok(0),
        }
    }

    /// Closes the stream-down reader and drops its underlying HTTP body.
    ///
    /// # Errors
    ///
    /// Infallible on plain streams; returns `io::Result<()>` for caller symmetry.
    pub fn close(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        self.closed = true;
        self.body = None;
        std::future::ready(Ok(()))
    }
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
impl<B: NativeResponseBody> NativeResponseBody for NativeLegacyDownlinkReader<B> {
    fn finish_establishment(&mut self) {
        Self::finish_establishment(self);
    }

    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        Self::ensure_read_ready(self).await
    }

    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        Self::consume_ready(self, output)
    }

    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        Self::read(self, output).await
    }
}
