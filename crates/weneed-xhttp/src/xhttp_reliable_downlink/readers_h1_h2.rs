// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, CancellationToken, Duration, H1PacketConnector, H1PacketParentPool,
    H2RequestCancellation, H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget,
    H2XmuxContinuationOwner, H2XmuxPacketUpSession, H2XmuxRequestLease, Instant, Mutex, Read,
    RealityH2PacketParentPool, Request, XhttpCancellationObservation, XhttpRequestCancellation,
    io,
};
#[cfg(feature = "experimental-h1-async-client")]
use super::{H1AckQualificationEvent, H1AckQualificationEventKind, H1AckQualificationSession};
use super::core_reader::ReliableDownlinkReader;
use super::transports::{
    DownlinkHttpTransport, DownlinkLifetimeOwner, H1DownlinkReadContext, H1DownlinkTransport,
    H2DownlinkReadContext, RealityH2DownlinkTransport, SystemDownlinkClock,
    XmuxH1DownlinkTransport, XmuxRealityH2DownlinkTransport,
};

/// Blocking H2 reader for Xray-compatible reliable XHTTP stream-down.
///
/// The initial response is the only compatibility downgrade point. A peer
/// without the exact reliable-downlink capability remains a legacy raw stream;
/// a negotiated reliable stream can never silently downgrade during recovery.
pub struct RealityH2ReliableDownlinkReader {
    pub(super) inner: ReliableDownlinkReader,
    pub(super) xmux_request: Option<H2XmuxRequestLease<RealityH2PacketParentPool>>,
    pub(super) xmux_continuation: Option<H2XmuxContinuationOwner<RealityH2PacketParentPool>>,
    pub(super) h2_context: Option<H2DownlinkReadContext>,
}

impl RealityH2ReliableDownlinkReader {
    /// Opens one stream-down GET on a shared Reality/H2 parent pool.
    ///
    /// The request must already contain the session placement, path, query,
    /// padding, and ordinary fetch headers selected for this logical stream.
    /// Transport-owned H2 headers are normalized before a parent is acquired.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-GET or non-absolute request, parent/open
    /// failure, non-200 initial response, cancellation, or invalid lifecycle
    /// state.
    pub fn open(
        pool: Arc<Mutex<RealityH2PacketParentPool>>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self> {
        let transport: Arc<dyn DownlinkHttpTransport> =
            Arc::new(RealityH2DownlinkTransport { pool });
        Ok(Self {
            inner: ReliableDownlinkReader::open_with_ack_limiter(
                transport,
                request,
                H2RequestCancellation::single(cancellation),
                Arc::new(SystemDownlinkClock::new()),
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                &Arc::new(H2XmuxAckWorkerBudget::new(1)),
            )?,
            xmux_request: None,
            xmux_continuation: None,
            h2_context: None,
        })
    }

    /// Opens stream-down on the XMUX client that admitted this logical
    /// packet-up session.
    ///
    /// The initial GET consumes exactly one request from that client's
    /// `hMaxRequestTimes` budget. Reconnect, ACK-only, and close requests stay
    /// inside the same logical downlink and do not consume additional XMUX
    /// request budget. Upload-client rotation therefore cannot move or revoke
    /// the long-lived downlink.
    ///
    /// # Errors
    ///
    /// Returns an error when the logical session or its admission client is no
    /// longer available, or when opening the initial response fails.
    pub fn open_for_xmux_session(
        session: &H2XmuxPacketUpSession<RealityH2PacketParentPool>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self> {
        let (xmux_request, xmux_continuation) = session
            .begin_reliable_admission_request()
            .map_err(|error| {
                io::Error::other(format!("XMUX downlink admission failed: {error}"))
            })?;
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(XmuxRealityH2DownlinkTransport {
            pool: xmux_request.pool_handle(),
            context: None,
        });
        let inner = ReliableDownlinkReader::open_with_ack_limiter(
            transport,
            request,
            H2RequestCancellation::single(cancellation),
            Arc::new(SystemDownlinkClock::new()),
            session.ack_slow_probe_limiter(),
            &session.ack_worker_budget(),
        )?;
        Ok(Self {
            inner,
            xmux_request: Some(xmux_request),
            xmux_continuation,
            h2_context: None,
        })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn open_for_xmux_session_with_context(
        session: &H2XmuxPacketUpSession<RealityH2PacketParentPool>,
        request: Request<()>,
        endpoint_cancellation: CancellationToken,
        request_cancellation: CancellationToken,
        local_cancellation: CancellationToken,
        header_timeout: Duration,
        establishment_deadline: Instant,
    ) -> io::Result<Self> {
        let (xmux_request, xmux_continuation) = session
            .begin_reliable_admission_request()
            .map_err(|error| {
                io::Error::other(format!("XMUX downlink admission failed: {error}"))
            })?;
        let context = H2DownlinkReadContext::new(
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
            header_timeout,
            establishment_deadline,
        );
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(XmuxRealityH2DownlinkTransport {
            pool: xmux_request.pool_handle(),
            context: Some(context.clone()),
        });
        let inner = ReliableDownlinkReader::open_with_ack_limiter(
            transport,
            request,
            context.cancellation.clone(),
            Arc::new(SystemDownlinkClock::new()),
            session.ack_slow_probe_limiter(),
            &session.ack_worker_budget(),
        )?;
        Ok(Self {
            inner,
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

    /// Closes the logical stream and makes one bounded close notification when
    /// reliable mode was negotiated.
    ///
    /// # Errors
    ///
    /// Only local request-construction or synchronization failures are
    /// returned. A best-effort network close failure does not replace the
    /// already-completed local close.
    pub fn close(&mut self) -> io::Result<()> {
        let result = self.inner.close();
        self.xmux_continuation = None;
        self.xmux_request = None;
        result
    }
}

impl Read for RealityH2ReliableDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.inner
            .read(output)
            .map_err(|error| bind_h2_read_cancellation(error, self.h2_context.as_ref()))
    }
}

/// Blocking reliable XHTTP stream-down reader over bounded HTTP/1 parents.
///
/// Every physical stream owns one exclusive pool lease. Reconnects and
/// control requests use the same bounded pool but never share the active H1
/// connection, preserving HTTP/1 request ordering and close semantics.
pub struct H1ReliableDownlinkReader {
    pub(super) inner: ReliableDownlinkReader,
    pub(super) xmux_lifetime: Option<Box<dyn DownlinkLifetimeOwner>>,
    pub(super) h1_context: Option<H1DownlinkReadContext>,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) read_operations: u64,
}

impl H1ReliableDownlinkReader {
    /// Opens one reliable stream-down GET on a bounded H1 parent pool.
    ///
    /// # Errors
    ///
    /// Returns invalid request, pool admission, committed transport, response
    /// status, cancellation, or reliable protocol failures.
    pub fn open<C>(
        pool: H1PacketParentPool<C>,
        request: Request<()>,
        cancellation: CancellationToken,
    ) -> io::Result<Self>
    where
        C: H1PacketConnector,
    {
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(H1DownlinkTransport {
            pool,
            context: H1DownlinkReadContext::standalone(cancellation.clone()),
        });
        Ok(Self {
            inner: ReliableDownlinkReader::open_with_ack_limiter(
                transport,
                request,
                H2RequestCancellation::single(cancellation),
                Arc::new(SystemDownlinkClock::new()),
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                &Arc::new(H2XmuxAckWorkerBudget::new(1)),
            )?,
            xmux_lifetime: None,
            h1_context: None,
            #[cfg(feature = "experimental-h1-async-client")]
            read_operations: 0,
        })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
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
        let (xmux_request, xmux_continuation) = session
            .begin_reliable_admission_request()
            .map_err(|error| {
                io::Error::other(format!("XMUX downlink admission failed: {error}"))
            })?;
        let context = H1DownlinkReadContext::new(
            endpoint_cancellation,
            request_cancellation,
            local_cancellation,
            header_timeout,
            establishment_deadline,
        );
        let transport: Arc<dyn DownlinkHttpTransport> = Arc::new(XmuxH1DownlinkTransport {
            pool: xmux_request.pool_handle(),
            context: context.clone(),
        });
        let inner = ReliableDownlinkReader::open_with_ack_limiter(
            transport,
            request,
            context.cancellation.clone(),
            Arc::new(SystemDownlinkClock::new()),
            session.ack_slow_probe_limiter(),
            &session.ack_worker_budget(),
        )?;
        Ok(Self {
            inner,
            xmux_lifetime: Some(Box::new((xmux_request, xmux_continuation))),
            h1_context: Some(context),
            #[cfg(feature = "experimental-h1-async-client")]
            read_operations: 0,
        })
    }

    pub fn finish_establishment(&self) {
        if let Some(context) = &self.h1_context {
            context.finish_establishment();
        }
    }

    /// Stops the ACK worker, retires the active H1 stream, and makes one
    /// bounded best-effort logical close request.
    ///
    /// # Errors
    ///
    /// Returns local close or worker-join failures. A network close failure is
    /// best effort and does not replace completed local teardown.
    pub fn close(&mut self) -> io::Result<()> {
        let result = self.inner.close();
        self.xmux_lifetime = None;
        result
    }
}

impl Read for H1ReliableDownlinkReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        #[cfg(feature = "experimental-h1-async-client")]
        let read_operation = {
            if self
                .inner
                .ack_worker
                .as_ref()
                .is_some_and(|worker| worker.qualification.is_some())
            {
                self.read_operations = self
                    .read_operations
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("H1 read operation identity exhausted"))?;
                self.read_operations
            } else {
                0
            }
        };
        #[cfg(not(feature = "experimental-h1-async-client"))]
        let read_operation = 0;
        self.inner.read(output).map_err(|error| {
            bind_h1_read_cancellation(error, self.h1_context.as_ref(), read_operation)
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum ReliableReadCancellationPoint {
    ReadCheckpoint,
    ReconnectWait,
    ReconnectRequest,
}

/// Only the exact cancellation branches below can create this type. A peer
/// reset, protocol error, timeout or an arbitrary `ConnectionAborted` cannot.
#[derive(Debug)]
pub(super) struct ReliableReadCancelled {
    pub(super) observation: XhttpCancellationObservation,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) point: ReliableReadCancellationPoint,
    pub(super) message: &'static str,
}

impl std::fmt::Display for ReliableReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for ReliableReadCancelled {}

/// Bound only at the immediate Reality/H2 Read return. The inner source keeps
/// the exact authority observation captured by the reliable cancellation branch.
#[derive(Debug)]
pub(super) struct H2ReadCancelled {
    pub(super) original: io::Error,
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

pub(super) fn bind_h2_read_cancellation(
    error: io::Error,
    context: Option<&H2DownlinkReadContext>,
) -> io::Error {
    let Some(context) = context else {
        return error;
    };
    let Some(origin) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ReliableReadCancelled>())
    else {
        return error;
    };
    if !origin.observation.matches(&context.cancellation) {
        return error;
    }
    // No search through arbitrary error chains, kind-based attribution or
    // fresh token observation can create a caller cancellation here.
    io::Error::new(error.kind(), H2ReadCancelled { original: error })
}

pub(super) fn h2_read_cancel_origin(error: &io::Error) -> Option<&ReliableReadCancelled> {
    error
        .get_ref()?
        .downcast_ref::<H2ReadCancelled>()?
        .original
        .get_ref()?
        .downcast_ref::<ReliableReadCancelled>()
}

/// H2 context order is endpoint/caller/local. Only this request's original
/// caller authority, observed at the reliable read cancellation branch, qualifies.
#[must_use]
pub fn h2_caller_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    h2_read_cancel_origin(error).is_some_and(|origin| {
        origin.observation.authority_was_cancelled(1)
            && origin.observation.authority_matches(1, caller)
    })
}

pub(super) fn reliable_read_cancelled(
    cancellation: &XhttpRequestCancellation,
    point: ReliableReadCancellationPoint,
    message: &'static str,
) -> io::Error {
    #[cfg(not(feature = "experimental-h1-async-client"))]
    let _ = point;
    let Some(observation) = cancellation.observe_cancelled() else {
        // A transport/test returning Cancelled without an observed authority
        // must remain unproven; do not manufacture a caller cancellation.
        return io::Error::new(io::ErrorKind::ConnectionAborted, message);
    };
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        ReliableReadCancelled {
            observation,
            #[cfg(feature = "experimental-h1-async-client")]
            point,
            message,
        },
    )
}

#[derive(Debug)]
pub(super) struct H1ReadCancelled {
    pub(super) original: io::Error,
    #[cfg(feature = "experimental-h1-async-client")]
    pub(super) read_operation: u64,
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

pub(super) fn bind_h1_read_cancellation(
    error: io::Error,
    context: Option<&H1DownlinkReadContext>,
    read_operation: u64,
) -> io::Error {
    #[cfg(not(feature = "experimental-h1-async-client"))]
    let _ = read_operation;
    let Some(context) = context else {
        return error;
    };
    let Some(origin) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ReliableReadCancelled>())
    else {
        return error;
    };
    if !origin.observation.matches(&context.cancellation) {
        return error;
    }
    // The immediate H1 Read return is the binding boundary. We never search
    // arbitrary nested errors for a cancellation and never re-read tokens.
    io::Error::new(
        error.kind(),
        H1ReadCancelled {
            original: error,
            #[cfg(feature = "experimental-h1-async-client")]
            read_operation,
        },
    )
}

pub(super) fn h1_read_cancel_origin(error: &io::Error) -> Option<(&H1ReadCancelled, &ReliableReadCancelled)> {
    let bound = error.get_ref()?.downcast_ref::<H1ReadCancelled>()?;
    let origin = bound
        .original
        .get_ref()?
        .downcast_ref::<ReliableReadCancelled>()?;
    Some((bound, origin))
}

/// Proof must come from this H1 request's actual Read operation and the exact
/// Core/request authority passed to the SOCKS session. Kind/time/token state
/// at final cleanup are insufficient. H1 context order is endpoint/caller/local.
#[must_use]
pub fn h1_caller_read_was_cancelled(error: &io::Error, caller: &CancellationToken) -> bool {
    h1_read_cancel_origin(error).is_some_and(|(_, origin)| {
        origin.observation.authority_was_cancelled(1)
            && origin.observation.authority_matches(1, caller)
    })
}

#[cfg(feature = "experimental-h1-async-client")]
pub fn observe_h1_caller_read_cancelled(
    error: &io::Error,
    caller: &CancellationToken,
    session: &H1AckQualificationSession,
) {
    if !h1_caller_read_was_cancelled(error, caller) {
        return;
    }
    let Some((bound, origin)) = h1_read_cancel_origin(error) else {
        return;
    };
    let returned = Instant::now();
    let detail = format!(
        "direction=Downlink;operation=Read;raw_kind={:?};source={:?};request_authority_id={};endpoint={};caller={};local={};same_core_authority=true",
        error.kind(),
        origin.point,
        origin.observation.identity(),
        origin.observation.authority_was_cancelled(0),
        origin.observation.authority_was_cancelled(1),
        origin.observation.authority_was_cancelled(2),
    );
    for (kind, at) in [
        (
            H1AckQualificationEventKind::ReadCancellationSource,
            origin.observation.at,
        ),
        (H1AckQualificationEventKind::FrontendIoReturned, returned),
    ] {
        let mut event = H1AckQualificationEvent::new(kind, at);
        event.operation = Some(bound.read_operation);
        event.detail.clone_from(&detail);
        session.event(event);
    }
}

