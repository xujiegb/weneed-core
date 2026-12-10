// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit H1/plain application bridge; the public default bridge is unchanged.

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_async_driver_tests.rs"]
mod tests;

use std::future::Future;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use weneed_routing_core::{Host, OutboundPreparation};
use weneed_vless_wire::{Address, MAX_REQUEST_HEADER_BYTES, WireError, decode_request};

use super::{
    AddressSelector, ApplicationRelayGuard, Arc, AtomicBool, Bytes, Duration, Error, Ordering,
    PlainVlessTcpServiceError, RELAY_BUFFER_BYTES, Read, RealityH2ReliableDownlinkRegistryError,
    Resolver, VlessBodyMode, VlessTcpService, WorkerOutcome, Write, XhttpH1VlessApplication,
    XhttpH1VlessApplicationInner, XhttpH2ApplicationDownlink, XhttpH2ApplicationSession,
    XhttpVlessApplicationError, XhttpVlessApplicationTermination, XhttpVlessDirection,
    XhttpVlessDirectionError, classify_direction_result, fmt, io, is_registry_cancellation,
    resolve_lifecycle,
};
use crate::{CancellationToken, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

/// Ordinary operation and terminal budgets for the explicit experimental bridge.
#[derive(Clone, Copy, Debug)]
pub struct H1AsyncApplicationPolicy {
    io_timeout: Duration,
    close_timeout: Duration,
}

impl H1AsyncApplicationPolicy {
    /// # Errors
    /// Rejects a zero operation or close budget.
    pub fn new(
        io_timeout: Duration,
        close_timeout: Duration,
    ) -> Result<Self, H1AsyncApplicationError> {
        if io_timeout.is_zero() || close_timeout.is_zero() {
            return Err(H1AsyncApplicationError::Unsupported(
                "zero operation/close budget",
            ));
        }
        Ok(Self {
            io_timeout,
            close_timeout,
        })
    }
}

/// A failure remains typed even when orderly terminal work also fails.
#[derive(Debug)]
pub enum H1AsyncApplicationError {
    Unsupported(&'static str),
    Cancelled,
    Timeout(&'static str),
    Io {
        stage: &'static str,
        source: io::Error,
    },
    Wire(WireError),
    Establish(PlainVlessTcpServiceError),
    Platform(PlatformNetworkError),
    Lifecycle(XhttpVlessApplicationError),
    Close(RealityH2ReliableDownlinkRegistryError),
    Cleanup {
        primary: Option<Box<Self>>,
        terminal: Box<Self>,
    },
}

impl fmt::Display for H1AsyncApplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(reason) => write!(f, "experimental H1 async unsupported: {reason}"),
            Self::Cancelled => f.write_str("experimental H1 application cancelled"),
            Self::Timeout(stage) => write!(f, "experimental H1 {stage} timed out"),
            Self::Io { stage, source } => write!(f, "experimental H1 {stage}: {source}"),
            Self::Wire(error) => error.fmt(f),
            Self::Establish(error) => error.fmt(f),
            Self::Platform(error) => error.fmt(f),
            Self::Lifecycle(error) => error.fmt(f),
            Self::Close(error) => error.fmt(f),
            Self::Cleanup { primary, terminal } => {
                write!(f, "H1 terminal failure {terminal}; prior={primary:?}")
            }
        }
    }
}

impl Error for H1AsyncApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Wire(error) => Some(error),
            Self::Establish(error) => Some(error),
            Self::Platform(error) => Some(error),
            Self::Lifecycle(error) => Some(error),
            Self::Close(error) => Some(error),
            Self::Cleanup { terminal, .. } => Some(terminal),
            Self::Unsupported(_) | Self::Cancelled | Self::Timeout(_) => None,
        }
    }
}

macro_rules! metrics {
    ($($name:ident),* $(,)?) => {
        #[derive(Default)]
        struct Counters { $($name: AtomicU64,)* }

        /// Event counts for this driver instance. Wait durations include ready
        /// calls and are elapsed operation time, not proof of kernel queuing.
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct H1AsyncApplicationSnapshot { $(pub $name: u64,)* }

        impl Counters {
            fn snapshot(&self) -> H1AsyncApplicationSnapshot {
                H1AsyncApplicationSnapshot { $($name: self.$name.load(Ordering::Relaxed),)* }
            }
        }
    };
}

metrics!(
    live_applications,
    peak_applications,
    active_relay_futures,
    peak_relay_futures,
    target_connect_attempts,
    target_connect_completed,
    target_connect_failed,
    setup_wait_count,
    setup_wait_nanos,
    read_wait_count,
    read_wait_nanos,
    write_wait_count,
    write_wait_nanos,
    close_count,
    close_nanos,
    cancelled,
    timeouts,
    completed,
    failed,
    bytes_up,
    bytes_down,
    active_actor_writes,
    peak_actor_writes,
    actor_write_pending_polls,
);

/// Cloneable driver handle; all session futures are owned by their callers.
///
/// This explicit API supports H1 reliable packet-up, unencrypted Plain VLESS
/// bodies and IP destinations. It neither replaces the client nor enables a
/// default entry point. Target sockets use the supplied platform transaction.
#[derive(Clone)]
pub struct H1AsyncApplicationDriver {
    platform: PlatformNetwork,
    policy: H1AsyncApplicationPolicy,
    counters: Arc<Counters>,
}

struct Live<'a>(&'a AtomicU64);

impl<'a> Live<'a> {
    fn start(current: &'a AtomicU64, peak: &AtomicU64) -> Self {
        let value = current.fetch_add(1, Ordering::Relaxed) + 1;
        peak.fetch_max(value, Ordering::Relaxed);
        Self(current)
    }
}

impl Drop for Live<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
enum WaitKind {
    Setup,
    Read,
    Write,
}

struct WaitTimer<'a> {
    nanos: &'a AtomicU64,
    started: Instant,
}

impl<'a> WaitTimer<'a> {
    fn start(count: &AtomicU64, nanos: &'a AtomicU64) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self {
            nanos,
            started: Instant::now(),
        }
    }
}

impl Drop for WaitTimer<'_> {
    fn drop(&mut self) {
        add_duration(self.nanos, self.started.elapsed());
    }
}

fn add_duration(counter: &AtomicU64, elapsed: Duration) {
    let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        Some(old.saturating_add(nanos))
    });
}

impl H1AsyncApplicationDriver {
    /// # Errors
    /// Requires the platform policy to cover the real Freedom TCP transaction.
    pub fn new(
        platform: PlatformNetwork,
        policy: H1AsyncApplicationPolicy,
    ) -> Result<Self, H1AsyncApplicationError> {
        platform
            .validate_coverage(&[PlatformNetworkPurpose::FreedomTcp])
            .map_err(H1AsyncApplicationError::Platform)?;
        Ok(Self {
            platform,
            policy,
            counters: Arc::new(Counters::default()),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> H1AsyncApplicationSnapshot {
        self.counters.snapshot()
    }

    /// Consumes one real H1 application and awaits all directional work.
    ///
    /// Authentication and outbound policy reuse the existing service. Unlike
    /// its synchronous bridge, the final dial uses this driver's explicit
    /// `PlatformNetwork`, not the service's blocking Dialer. No resolver is used
    /// for the supported IP-only route; custom blocking domain routes are not
    /// an experimental capability.
    ///
    /// # Errors
    /// Retains unsupported, setup, direction and terminal failures. Dropping
    /// this future aborts only its exact application generation and drops its
    /// owned sockets; no detached task or blocking worker is started.
    pub async fn handle<R, D, S>(
        &self,
        service: Arc<VlessTcpService<R, D, S>>,
        application: XhttpH1VlessApplication,
        cancellation: CancellationToken,
    ) -> Result<XhttpVlessApplicationTermination, H1AsyncApplicationError>
    where
        R: Resolver + 'static,
        D: Send + Sync + 'static,
        S: AddressSelector + 'static,
    {
        let _live = Live::start(
            &self.counters.live_applications,
            &self.counters.peak_applications,
        );
        let XhttpH1VlessApplicationInner::Reliable(mut application) = application.into_inner()
        else {
            self.counters.failed.fetch_add(1, Ordering::Relaxed);
            return Err(H1AsyncApplicationError::Unsupported("legacy stream-down"));
        };
        let control = application.downlink();
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let mut guard = ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
        let result = Box::pin(self.run(
            &service,
            &mut application,
            &control,
            &cancellation,
            &shutdown_started,
        ))
        .await;
        guard.begin_shutdown();
        let started = Instant::now();
        self.counters.close_count.fetch_add(1, Ordering::Relaxed);
        let closed = tokio::time::timeout(self.policy.close_timeout, application.close()).await;
        add_duration(&self.counters.close_nanos, started.elapsed());
        let result = match closed {
            Ok(Ok(())) => {
                guard.disarm();
                result
            }
            Ok(Err(error)) if result.is_ok() && is_registry_cancellation(&error) => {
                guard.disarm();
                Ok(XhttpVlessApplicationTermination::Cancelled)
            }
            Ok(Err(error)) => {
                guard.disarm();
                Err(H1AsyncApplicationError::Cleanup {
                    primary: result.err().map(Box::new),
                    terminal: Box::new(H1AsyncApplicationError::Close(error)),
                })
            }
            Err(_) => {
                self.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                Err(H1AsyncApplicationError::Cleanup {
                    primary: result.err().map(Box::new),
                    terminal: Box::new(H1AsyncApplicationError::Timeout("application close")),
                })
            }
        };
        match &result {
            Ok(XhttpVlessApplicationTermination::Cancelled)
            | Err(H1AsyncApplicationError::Cancelled) => {
                self.counters.cancelled.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {
                self.counters.completed.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    async fn run<R, D, S>(
        &self,
        service: &VlessTcpService<R, D, S>,
        application: &mut XhttpH2ApplicationSession,
        control: &XhttpH2ApplicationDownlink,
        cancellation: &CancellationToken,
        shutdown_started: &AtomicBool,
    ) -> Result<XhttpVlessApplicationTermination, H1AsyncApplicationError>
    where
        R: Resolver,
        S: AddressSelector,
    {
        let inbound = service.inbound_for_async_h1();
        if inbound.is_encrypted() {
            return Err(H1AsyncApplicationError::Unsupported("VLESS Encryption"));
        }
        let deadline = Instant::now() + self.policy.io_timeout;
        let buffered = self
            .read_header(application, cancellation, deadline)
            .await?;
        let accepted = inbound
            .accept(buffered)
            .map_err(PlainVlessTcpServiceError::from)
            .map_err(H1AsyncApplicationError::Establish)?;
        if accepted.body_mode() != VlessBodyMode::Plain {
            return Err(H1AsyncApplicationError::Unsupported("Vision body"));
        }
        let prepared = service
            .prepare_async_h1_target(accepted.request().destination(), accepted.authenticated())
            .map_err(H1AsyncApplicationError::Establish)?;
        let OutboundPreparation::Dial { dialed, .. } = prepared else {
            return Ok(XhttpVlessApplicationTermination::Blocked);
        };
        let Host::Ip(ip) = dialed.host() else {
            return Err(H1AsyncApplicationError::Unsupported("non-IP dial target"));
        };
        let address = SocketAddr::new(*ip, dialed.port());
        let mut target = self.connect_target(address, deadline, cancellation).await?;
        // Authentication, policy, real target connect and Tokio registration
        // succeeded before the existing response transition is made visible.
        let established = accepted
            .send_response()
            .map_err(PlainVlessTcpServiceError::from)
            .map_err(H1AsyncApplicationError::Establish)?;
        let buffered = established
            .into_inner()
            .into_inner()
            .map_err(|_| H1AsyncApplicationError::Unsupported("encrypted prepared transport"))?;
        self.step(
            "VLESS response",
            WaitKind::Write,
            deadline,
            cancellation,
            async {
                self.write_actor(control, Bytes::from(buffered.response))
                    .await
            },
        )
        .await?;
        let prefix = buffered.input.into_inner();
        let offset = buffered.consumed;
        let (target_read, target_write) = target.split();
        let stop = CancellationToken::new();
        let result = {
            let uplink = self.uplink(
                application,
                target_write,
                prefix.get(offset..).unwrap_or_default(),
                cancellation,
                &stop,
            );
            let downlink = self.downlink(control, target_read, cancellation, &stop);
            tokio::pin!(uplink, downlink);
            let (first, second) = tokio::select! {
                result = &mut uplink => {
                    let first = direction(XhttpVlessDirection::Uplink, result, true);
                    shutdown_started.store(true, Ordering::SeqCst);
                    stop.cancel();
                    let second = direction(XhttpVlessDirection::Downlink, downlink.await, false);
                    (first, second)
                }
                result = &mut downlink => {
                    let first = direction(XhttpVlessDirection::Downlink, result, true);
                    shutdown_started.store(true, Ordering::SeqCst);
                    stop.cancel();
                    let second = direction(XhttpVlessDirection::Uplink, uplink.await, false);
                    (first, second)
                }
            };
            resolve_lifecycle(first, second).map_err(H1AsyncApplicationError::Lifecycle)
        };
        // Both borrowed halves and futures have ended before the real socket
        // owner is dropped and the outer method closes its application actor.
        drop(target);
        result
    }

    async fn connect_target(
        &self,
        address: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<tokio::net::TcpStream, H1AsyncApplicationError> {
        self.counters
            .target_connect_attempts
            .fetch_add(1, Ordering::Relaxed);
        // Keep the adapter's auxiliary wake receiver owned while the actual
        // token is observed by the outer cancel-safe operation future.
        let (_wake_owner, wake) = tokio::sync::watch::channel(false);
        let connect = self
            .step(
                "target connect",
                WaitKind::Setup,
                deadline,
                cancellation,
                async {
                    self.platform
                        .connect_tcp_tokio(
                            PlatformNetworkPurpose::FreedomTcp,
                            address,
                            None,
                            deadline,
                            cancellation,
                            wake,
                        )
                        .await
                        .map_err(H1AsyncApplicationError::Platform)
                },
            )
            .await;
        match connect {
            Ok(target) => {
                self.counters
                    .target_connect_completed
                    .fetch_add(1, Ordering::Relaxed);
                Ok(target)
            }
            Err(error) => {
                self.counters
                    .target_connect_failed
                    .fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    async fn read_header(
        &self,
        application: &mut XhttpH2ApplicationSession,
        cancellation: &CancellationToken,
        deadline: Instant,
    ) -> Result<BufferedHeader, H1AsyncApplicationError> {
        let mut prefix = Vec::with_capacity(MAX_REQUEST_HEADER_BYTES);
        loop {
            let mut cursor = Cursor::new(prefix.as_slice());
            match decode_request(&mut cursor) {
                Ok(header) => {
                    if header.destination.as_ref().is_some_and(|destination| {
                        matches!(destination.address, Address::Domain(_))
                    }) {
                        return Err(H1AsyncApplicationError::Unsupported("domain destination"));
                    }
                    return Ok(BufferedHeader {
                        input: Cursor::new(prefix),
                        response: Vec::new(),
                        consumed: 0,
                    });
                }
                Err(WireError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error) => return Err(H1AsyncApplicationError::Wire(error)),
            }
            if prefix.len() == MAX_REQUEST_HEADER_BYTES {
                return Err(H1AsyncApplicationError::Unsupported(
                    "request header exceeds wire maximum",
                ));
            }
            let mut chunk = [0; MAX_REQUEST_HEADER_BYTES];
            let remaining = MAX_REQUEST_HEADER_BYTES.saturating_sub(prefix.len());
            let Some(dst) = chunk.get_mut(..remaining) else {
                return Err(H1AsyncApplicationError::Unsupported(
                    "request header exceeds wire maximum",
                ));
            };
            let read = self
                .step(
                    "VLESS header",
                    WaitKind::Setup,
                    deadline,
                    cancellation,
                    async {
                        application
                            .read_packet_async(dst)
                            .await
                            .map_err(|source| H1AsyncApplicationError::Io {
                                stage: "VLESS header",
                                source,
                            })
                    },
                )
                .await?;
            if read == 0 {
                return Err(H1AsyncApplicationError::Wire(WireError::Io(
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "VLESS request ended before complete header",
                    ),
                )));
            }
            let Some(filled) = chunk.get(..read) else {
                return Err(H1AsyncApplicationError::Io {
                    stage: "VLESS header",
                    source: io::Error::other("VLESS header read overreported length"),
                });
            };
            prefix.extend_from_slice(filled);
        }
    }

    async fn step<T, F>(
        &self,
        stage: &'static str,
        kind: WaitKind,
        deadline: Instant,
        cancellation: &CancellationToken,
        future: F,
    ) -> Result<T, H1AsyncApplicationError>
    where
        F: Future<Output = Result<T, H1AsyncApplicationError>>,
    {
        let (count, nanos) = match kind {
            WaitKind::Setup => (
                &self.counters.setup_wait_count,
                &self.counters.setup_wait_nanos,
            ),
            WaitKind::Read => (
                &self.counters.read_wait_count,
                &self.counters.read_wait_nanos,
            ),
            WaitKind::Write => (
                &self.counters.write_wait_count,
                &self.counters.write_wait_nanos,
            ),
        };
        // Cancellation by the sibling or caller must account for this wait too.
        let _timer = WaitTimer::start(count, nanos);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(H1AsyncApplicationError::Cancelled),
            result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future) => if let Ok(result) = result { result } else {
                    self.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                    Err(H1AsyncApplicationError::Timeout(stage))
            }
        }
    }

    async fn write_actor(
        &self,
        control: &XhttpH2ApplicationDownlink,
        bytes: Bytes,
    ) -> Result<(), H1AsyncApplicationError> {
        let _live = Live::start(
            &self.counters.active_actor_writes,
            &self.counters.peak_actor_writes,
        );
        let write = control.write(bytes);
        tokio::pin!(write);
        std::future::poll_fn(|context| {
            let result = write.as_mut().poll(context);
            if result.is_pending() {
                self.counters
                    .actor_write_pending_polls
                    .fetch_add(1, Ordering::Relaxed);
            }
            result
        })
        .await
        .map_err(H1AsyncApplicationError::Close)
    }

    async fn uplink(
        &self,
        application: &mut XhttpH2ApplicationSession,
        mut target: WriteHalf<'_>,
        prefix: &[u8],
        cancellation: &CancellationToken,
        stop: &CancellationToken,
    ) -> Result<(), XhttpVlessDirectionError> {
        let _live = Live::start(
            &self.counters.active_relay_futures,
            &self.counters.peak_relay_futures,
        );
        let relay = async {
            if !prefix.is_empty() {
                self.write_target(&mut target, prefix, cancellation).await?;
            }
            let mut buffer = [0; RELAY_BUFFER_BYTES];
            loop {
                let read = self
                    .step(
                        "packet read",
                        WaitKind::Read,
                        Instant::now() + self.policy.io_timeout,
                        cancellation,
                        async {
                            application
                                .read_packet_async(&mut buffer)
                                .await
                                .map_err(|source| H1AsyncApplicationError::Io {
                                    stage: "packet read",
                                    source,
                                })
                        },
                    )
                    .await?;
                if read == 0 {
                    return Ok(());
                }
                let Some(filled) = buffer.get(..read) else {
                    return Err(H1AsyncApplicationError::Io {
                        stage: "packet read",
                        source: io::Error::other("packet read overreported length"),
                    });
                };
                self.write_target(&mut target, filled, cancellation).await?;
            }
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => Ok(()),
            result = relay => result.map_err(direction_error),
        }
    }

    async fn write_target(
        &self,
        target: &mut WriteHalf<'_>,
        bytes: &[u8],
        cancellation: &CancellationToken,
    ) -> Result<(), H1AsyncApplicationError> {
        let mut remaining = bytes;
        let deadline = Instant::now() + self.policy.io_timeout;
        while !remaining.is_empty() {
            let written = self
                .step(
                    "target write",
                    WaitKind::Write,
                    deadline,
                    cancellation,
                    async {
                        target.write(remaining).await.map_err(|source| {
                            H1AsyncApplicationError::Io {
                                stage: "target write",
                                source,
                            }
                        })
                    },
                )
                .await?;
            if written == 0 {
                return Err(H1AsyncApplicationError::Io {
                    stage: "target write",
                    source: io::Error::new(io::ErrorKind::WriteZero, "target write returned zero"),
                });
            }
            self.counters.bytes_up.fetch_add(
                u64::try_from(written).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            remaining = remaining
                .get(written..)
                .ok_or_else(|| H1AsyncApplicationError::Io {
                    stage: "target write",
                    source: io::Error::other("target write overreported progress"),
                })?;
        }
        Ok(())
    }

    async fn downlink(
        &self,
        control: &XhttpH2ApplicationDownlink,
        mut target: ReadHalf<'_>,
        cancellation: &CancellationToken,
        stop: &CancellationToken,
    ) -> Result<(), XhttpVlessDirectionError> {
        let _live = Live::start(
            &self.counters.active_relay_futures,
            &self.counters.peak_relay_futures,
        );
        let relay = async {
            let mut buffer = [0; RELAY_BUFFER_BYTES];
            loop {
                let read = self
                    .step(
                        "target read",
                        WaitKind::Read,
                        Instant::now() + self.policy.io_timeout,
                        cancellation,
                        async {
                            target.read(&mut buffer).await.map_err(|source| {
                                H1AsyncApplicationError::Io {
                                    stage: "target read",
                                    source,
                                }
                            })
                        },
                    )
                    .await?;
                if read == 0 {
                    return Ok(());
                }
                let Some(filled) = buffer.get(..read) else {
                    return Err(H1AsyncApplicationError::Io {
                        stage: "target read",
                        source: io::Error::other("target read overreported length"),
                    });
                };
                self.step(
                    "actor write",
                    WaitKind::Write,
                    Instant::now() + self.policy.io_timeout,
                    cancellation,
                    async {
                        self.write_actor(control, Bytes::copy_from_slice(filled))
                            .await
                    },
                )
                .await?;
                self.counters
                    .bytes_down
                    .fetch_add(u64::try_from(read).unwrap_or(u64::MAX), Ordering::Relaxed);
            }
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => Ok(()),
            result = relay => result.map_err(direction_error),
        }
    }
}

fn direction_error(error: H1AsyncApplicationError) -> XhttpVlessDirectionError {
    match error {
        H1AsyncApplicationError::Io { source, .. } => XhttpVlessDirectionError::Io(source),
        H1AsyncApplicationError::Close(error) => XhttpVlessDirectionError::ReliableDownlink(error),
        H1AsyncApplicationError::Cancelled => XhttpVlessDirectionError::Io(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "application cancellation",
        )),
        H1AsyncApplicationError::Timeout(stage) => {
            XhttpVlessDirectionError::Io(io::Error::new(io::ErrorKind::TimedOut, stage))
        }
        error => XhttpVlessDirectionError::Io(io::Error::other(error)),
    }
}

fn direction(
    direction: XhttpVlessDirection,
    result: Result<(), XhttpVlessDirectionError>,
    before_shutdown: bool,
) -> WorkerOutcome {
    WorkerOutcome::Direction {
        outcome: classify_direction_result(direction, result),
        completed_before_shutdown: before_shutdown,
    }
}

/// Only the existing VLESS decoder/authenticator can consume this finite
/// prefix. Exhaustion is EOF, never a blocking callback into the application.
struct BufferedHeader {
    input: Cursor<Vec<u8>>,
    response: Vec<u8>,
    consumed: usize,
}

impl Read for BufferedHeader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let read = Read::read(&mut self.input, output)?;
        self.consumed += read;
        Ok(read)
    }
}

impl Write for BufferedHeader {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.response.len().saturating_add(bytes.len()) > 257 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS response exceeds wire bound",
            ));
        }
        self.response.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
