// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AUTOMATIC_CONNECTION_LIMIT, Arc, CancellationToken, DEFAULT_ACQUIRE_TIMEOUT,
    DEFAULT_DRAIN_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_LIFETIME,
    DEFAULT_SHUTDOWN_REPORT_THRESHOLD, Duration, Error, H1CodecError, H1CodecLimits, Instant,
    IpAddr, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, Read, Shutdown,
    SocketAddr, TcpStream, Write, XmuxPlan, fmt, h1_physical_connection_limit_for_xmux, io,
};
use super::wire_io::remaining;

/// A cloneable action that interrupts blocking I/O owned by one physical H1
/// connection. Implementations must be idempotent, prompt, and non-panicking.
pub trait H1ConnectionAbort: Send + Sync + 'static {
    fn abort(&self);
}

impl H1ConnectionAbort for crate::platform_network::OutboundSocket<TcpStream> {
    fn abort(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

impl<F> H1ConnectionAbort for F
where
    F: Fn() + Send + Sync + 'static,
{
    fn abort(&self) {
        self();
    }
}

/// Blocking stream surface required by the synchronous H1 packet client.
pub trait H1ConnectionIo: Read + Write + Send + 'static {
    /// Applies one socket-level read timeout. The caller still enforces one
    /// absolute deadline across all reads.
    ///
    /// # Errors
    ///
    /// Returns the transport's timeout-configuration failure.
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Applies one socket-level write timeout. The caller still enforces one
    /// absolute deadline across all writes and flush.
    ///
    /// # Errors
    ///
    /// Returns the transport's timeout-configuration failure.
    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Returns `true` when the underlying TLS trust generation, client certificate
    /// generation, or peer/client certificate validity has become stale.
    fn is_tls_stale(&self) -> bool {
        false
    }
}

impl H1ConnectionIo for TcpStream {
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }

    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

/// Stream plus independently retained shutdown authority returned by a
/// physical H1 connector.
pub struct H1EstablishedConnection<S> {
    pub(super) stream: S,
    pub(super) abort: Arc<dyn H1ConnectionAbort>,
}

impl<S> H1EstablishedConnection<S> {
    #[must_use]
    pub fn new(stream: S, abort: Arc<dyn H1ConnectionAbort>) -> Self {
        Self { stream, abort }
    }

    pub fn map_stream<T>(self, map: impl FnOnce(S) -> T) -> H1EstablishedConnection<T> {
        H1EstablishedConnection {
            stream: map(self.stream),
            abort: self.abort,
        }
    }
}

impl<S> fmt::Debug for H1EstablishedConnection<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H1EstablishedConnection")
            .finish_non_exhaustive()
    }
}

/// Typed preflight connection failure.
#[derive(Debug)]
pub enum H1ConnectError {
    Cancelled,
    TimedOut,
    Io(io::Error),
}

impl fmt::Display for H1ConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("HTTP/1 connect was cancelled"),
            Self::TimedOut => formatter.write_str("HTTP/1 connect deadline expired"),
            Self::Io(error) => write!(formatter, "HTTP/1 connect failed: {error}"),
        }
    }
}

impl Error for H1ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Cancelled | Self::TimedOut => None,
        }
    }
}

/// Creates one genuinely new physical H1 connection within the supplied
/// absolute acquisition budget.
pub trait H1PacketConnector: Send + Sync + 'static {
    type Stream: H1ConnectionIo;

    /// # Errors
    ///
    /// Returns cancellation, absolute-deadline expiry, or a concrete I/O
    /// failure before any HTTP request byte is written.
    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError>;
}

/// Plain TCP connector used by the local packet-up POC. TLS and Reality are
/// separate adapters and are not implied by this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpH1PacketConnector {
    pub(super) address: SocketAddr,
}

impl TcpH1PacketConnector {
    #[must_use]
    pub const fn new(address: SocketAddr) -> Self {
        Self { address }
    }

    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.address
    }
}

impl H1PacketConnector for TcpH1PacketConnector {
    type Stream = TcpStream;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        if endpoint_cancellation.is_cancelled()
            || request_cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            return Err(H1ConnectError::Cancelled);
        }
        let timeout = remaining(deadline).ok_or(H1ConnectError::TimedOut)?;
        let stream = TcpStream::connect_timeout(&self.address, timeout).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                H1ConnectError::TimedOut
            } else {
                H1ConnectError::Io(error)
            }
        })?;
        if endpoint_cancellation.is_cancelled()
            || request_cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(H1ConnectError::Cancelled);
        }
        stream.set_nodelay(true).map_err(H1ConnectError::Io)?;
        let abort_stream = stream.try_clone().map_err(H1ConnectError::Io)?;
        let abort = Arc::new(move || {
            let _ = abort_stream.shutdown(Shutdown::Both);
        });
        Ok(H1EstablishedConnection::new(stream, abort))
    }
}

#[derive(Clone)]
pub struct PlatformH1PacketConnector {
    pub(super) address: SocketAddr,
    pub(super) source: Option<IpAddr>,
    pub(super) platform: PlatformNetwork,
    pub(super) poll_interval: Duration,
}

impl PlatformH1PacketConnector {
    #[must_use]
    pub fn new(
        address: SocketAddr,
        source: Option<IpAddr>,
        platform: PlatformNetwork,
        poll_interval: Duration,
    ) -> Self {
        Self {
            address,
            source,
            platform,
            poll_interval,
        }
    }
}

impl H1PacketConnector for PlatformH1PacketConnector {
    type Stream = TcpStream;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        if endpoint_cancellation.is_cancelled()
            || request_cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            return Err(H1ConnectError::Cancelled);
        }
        // The pool supplies a temporary token linked to every logical
        // authority as the request token. Platform connect must observe that
        // token while its nonblocking socket is pending, not merely recheck it
        // after connect returns.
        let connect_cancellation = request_cancellation.unwrap_or(endpoint_cancellation);
        let permit = self
            .platform
            .reserve_outbound_socket()
            .map_err(|error| H1ConnectError::Io(io::Error::other(error)))?;
        let stream = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                self.address,
                self.source,
                deadline,
                self.poll_interval,
                connect_cancellation,
            )
            .map_err(|error| match error {
                PlatformNetworkError::Cancelled => H1ConnectError::Cancelled,
                PlatformNetworkError::DeadlineExceeded => H1ConnectError::TimedOut,
                error => H1ConnectError::Io(io::Error::other(error)),
            })?;
        if endpoint_cancellation.is_cancelled()
            || request_cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(H1ConnectError::Cancelled);
        }
        stream.set_nodelay(true).map_err(H1ConnectError::Io)?;
        let abort_stream = stream.try_clone().map_err(H1ConnectError::Io)?;
        let abort = Arc::new(crate::platform_network::OutboundSocket::new(abort_stream, permit));
        Ok(H1EstablishedConnection::new(stream, abort))
    }
}

/// Bounded client pool policy. Automatic H1 resolves to the legacy Xray ceiling
/// of six; explicit limits may only narrow it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1PacketPoolPolicy {
    pub(super) connection_limit: usize,
    pub(super) acquire_timeout: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) max_lifetime: Duration,
    pub(super) drain_timeout: Duration,
    pub(super) shutdown_report_threshold: Duration,
    pub(super) codec: H1CodecLimits,
}

impl H1PacketPoolPolicy {
    #[must_use]
    pub fn with_native_connection_limit(mut self, limit: u32) -> Self {
        self.connection_limit = if limit == 0 {
            usize::MAX
        } else {
            limit as usize
        };
        self
    }

    /// Builds a bounded pool policy.
    ///
    /// `None` selects six physical H1 connections. An explicit value must be
    /// within `1..=6`; it cannot silently create an unbounded or wider pool.
    ///
    /// # Errors
    ///
    /// Returns the exact invalid limit or zero duration.
    pub const fn new(
        connection_limit: Option<usize>,
        acquire_timeout: Duration,
        idle_timeout: Duration,
        max_lifetime: Duration,
        drain_timeout: Duration,
        shutdown_report_threshold: Duration,
        codec: H1CodecLimits,
    ) -> Result<Self, H1PacketPoolPolicyError> {
        let connection_limit = match connection_limit {
            None => AUTOMATIC_CONNECTION_LIMIT,
            Some(0) => return Err(H1PacketPoolPolicyError::ZeroConnections),
            Some(limit) if limit > AUTOMATIC_CONNECTION_LIMIT => {
                return Err(H1PacketPoolPolicyError::ConnectionLimitTooLarge(limit));
            }
            Some(limit) => limit,
        };
        if acquire_timeout.is_zero() {
            return Err(H1PacketPoolPolicyError::ZeroAcquireTimeout);
        }
        if idle_timeout.is_zero() {
            return Err(H1PacketPoolPolicyError::ZeroIdleTimeout);
        }
        if max_lifetime.is_zero() {
            return Err(H1PacketPoolPolicyError::ZeroMaxLifetime);
        }
        if drain_timeout.is_zero() {
            return Err(H1PacketPoolPolicyError::ZeroDrainTimeout);
        }
        if shutdown_report_threshold.is_zero() {
            return Err(H1PacketPoolPolicyError::ZeroShutdownReportThreshold);
        }
        Ok(Self {
            connection_limit,
            acquire_timeout,
            idle_timeout,
            max_lifetime,
            drain_timeout,
            shutdown_report_threshold,
            codec,
        })
    }

    #[must_use]
    pub const fn connection_limit(self) -> usize {
        self.connection_limit
    }

    #[must_use]
    pub const fn acquire_timeout(self) -> Duration {
        self.acquire_timeout
    }

    #[must_use]
    pub const fn idle_timeout(self) -> Duration {
        self.idle_timeout
    }

    #[must_use]
    pub const fn max_lifetime(self) -> Duration {
        self.max_lifetime
    }

    #[must_use]
    pub const fn drain_timeout(self) -> Duration {
        self.drain_timeout
    }

    #[must_use]
    pub const fn shutdown_report_threshold(self) -> Duration {
        self.shutdown_report_threshold
    }

    #[must_use]
    pub const fn codec(self) -> H1CodecLimits {
        self.codec
    }
}

impl Default for H1PacketPoolPolicy {
    fn default() -> Self {
        Self {
            connection_limit: AUTOMATIC_CONNECTION_LIMIT,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            shutdown_report_threshold: DEFAULT_SHUTDOWN_REPORT_THRESHOLD,
            codec: H1CodecLimits::default(),
        }
    }
}

impl H1PacketPoolPolicy {
    /// Builds the production pool policy for one XMUX plan with the default
    /// pool durations and codec. The physical connection limit follows
    /// [`h1_physical_connection_limit_for_xmux`], so every XMUX topology
    /// constructs the legacy Xray fixed pool of six.
    #[must_use]
    pub fn for_xmux(xmux: &XmuxPlan) -> Self {
        Self {
            connection_limit: h1_physical_connection_limit_for_xmux(xmux),
            ..Self::default()
        }
    }
}

/// Invalid H1 pool configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1PacketPoolPolicyError {
    ZeroConnections,
    ConnectionLimitTooLarge(usize),
    ZeroAcquireTimeout,
    ZeroIdleTimeout,
    ZeroMaxLifetime,
    ZeroDrainTimeout,
    ZeroShutdownReportThreshold,
}

impl fmt::Display for H1PacketPoolPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroConnections => formatter.write_str("H1 connection limit must be non-zero"),
            Self::ConnectionLimitTooLarge(limit) => write!(
                formatter,
                "H1 connection limit {limit} exceeds the automatic ceiling of {AUTOMATIC_CONNECTION_LIMIT}"
            ),
            Self::ZeroAcquireTimeout => {
                formatter.write_str("H1 pool acquire timeout must be non-zero")
            }
            Self::ZeroIdleTimeout => formatter.write_str("H1 pool idle timeout must be non-zero"),
            Self::ZeroMaxLifetime => {
                formatter.write_str("H1 connection maximum lifetime must be non-zero")
            }
            Self::ZeroDrainTimeout => {
                formatter.write_str("H1 pool graceful drain timeout must be non-zero")
            }
            Self::ZeroShutdownReportThreshold => {
                formatter.write_str("H1 shutdown report threshold must be non-zero")
            }
        }
    }
}

impl Error for H1PacketPoolPolicyError {}

/// Monotonic pool-generation lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1PacketPoolLifecycle {
    Active,
    Draining,
    Closed,
}

/// Stable, target-redacted category for the most recent client failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ClientFailureKind {
    Connect,
    PoolClosed,
    Cancelled,
    Deadline,
    Io,
    Framing(H1CodecError),
    EarlyClose,
    UnexpectedBytes,
}

/// Atomic snapshot with live gauges separated from cumulative counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1PacketPoolSnapshot {
    pub(super) lifecycle: H1PacketPoolLifecycle,
    pub(super) generation: u64,
    pub(super) connection_limit: usize,
    pub(super) live_pools: usize,
    pub(super) live_connections: usize,
    pub(super) idle_connections: usize,
    pub(super) leased_connections: usize,
    pub(super) closing_connections: usize,
    pub(super) connecting: usize,
    pub(super) queued_waiters: usize,
    pub(super) live_requests: usize,
    pub(super) connects: u64,
    pub(super) connect_failures: u64,
    pub(super) reuses: u64,
    pub(super) requests: u64,
    pub(super) responses: u64,
    pub(super) preflight_failures: u64,
    pub(super) committed_ambiguities: u64,
    pub(super) cancellations: u64,
    pub(super) deadline_expiries: u64,
    pub(super) stream_lifetime_expiries: u64,
    pub(super) framing_failures: u64,
    pub(super) early_closes: u64,
    pub(super) retirements: u64,
    pub(super) saturation_rejections: u64,
    pub(super) bytes_written: u64,
    pub(super) bytes_read: u64,
    pub(super) last_failure: Option<H1ClientFailureKind>,
}

impl H1PacketPoolSnapshot {
    #[must_use]
    pub const fn lifecycle(self) -> H1PacketPoolLifecycle {
        self.lifecycle
    }

    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn connection_limit(self) -> usize {
        self.connection_limit
    }

    #[must_use]
    pub const fn live_pools(self) -> usize {
        self.live_pools
    }

    #[must_use]
    pub const fn live_connections(self) -> usize {
        self.live_connections
    }

    #[must_use]
    pub const fn idle_connections(self) -> usize {
        self.idle_connections
    }

    #[must_use]
    pub const fn leased_connections(self) -> usize {
        self.leased_connections
    }

    #[must_use]
    pub const fn closing_connections(self) -> usize {
        self.closing_connections
    }

    #[must_use]
    pub const fn connecting(self) -> usize {
        self.connecting
    }

    #[must_use]
    pub const fn queued_waiters(self) -> usize {
        self.queued_waiters
    }

    #[must_use]
    pub const fn live_requests(self) -> usize {
        self.live_requests
    }

    #[must_use]
    pub const fn live_workers(self) -> usize {
        0
    }

    #[must_use]
    pub const fn connects(self) -> u64 {
        self.connects
    }

    #[must_use]
    pub const fn connect_failures(self) -> u64 {
        self.connect_failures
    }

    #[must_use]
    pub const fn reuses(self) -> u64 {
        self.reuses
    }

    #[must_use]
    pub const fn requests(self) -> u64 {
        self.requests
    }

    #[must_use]
    pub const fn responses(self) -> u64 {
        self.responses
    }

    #[must_use]
    pub const fn preflight_failures(self) -> u64 {
        self.preflight_failures
    }

    #[must_use]
    pub const fn committed_ambiguities(self) -> u64 {
        self.committed_ambiguities
    }

    #[must_use]
    pub const fn cancellations(self) -> u64 {
        self.cancellations
    }

    #[must_use]
    pub const fn deadline_expiries(self) -> u64 {
        self.deadline_expiries
    }

    /// Streaming-body deadlines directly identified as the physical parent's
    /// configured maximum lifetime. These remain included in `deadline_expiries`.
    #[must_use]
    pub const fn stream_lifetime_expiries(self) -> u64 {
        self.stream_lifetime_expiries
    }

    #[must_use]
    pub const fn framing_failures(self) -> u64 {
        self.framing_failures
    }

    #[must_use]
    pub const fn early_closes(self) -> u64 {
        self.early_closes
    }

    #[must_use]
    pub const fn retirements(self) -> u64 {
        self.retirements
    }

    #[must_use]
    pub const fn saturation_rejections(self) -> u64 {
        self.saturation_rejections
    }

    #[must_use]
    pub const fn bytes_written(self) -> u64 {
        self.bytes_written
    }

    #[must_use]
    pub const fn bytes_read(self) -> u64 {
        self.bytes_read
    }

    #[must_use]
    pub const fn last_failure(self) -> Option<H1ClientFailureKind> {
        self.last_failure
    }
}

/// Terminal deterministic shutdown evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1PacketPoolShutdownReport {
    pub(super) snapshot: H1PacketPoolSnapshot,
    pub(super) duration: Duration,
    pub(super) report_threshold_exceeded: bool,
}

impl H1PacketPoolShutdownReport {
    #[must_use]
    pub const fn snapshot(self) -> H1PacketPoolSnapshot {
        self.snapshot
    }

    #[must_use]
    pub const fn duration(self) -> Duration {
        self.duration
    }

    #[must_use]
    pub const fn report_threshold_exceeded(self) -> bool {
        self.report_threshold_exceeded
    }
}

