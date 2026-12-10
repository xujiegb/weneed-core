// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nonblocking TCP connect completion, native H1 connect telemetry, and lifetime checks.

use std::io;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(not(windows))]
use mio::net::TcpStream as MioTcpStream;
#[cfg(not(windows))]
use mio::{Events, Interest, Poll, Token};
use socket2::Socket;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "experimental-h1-async-client")]
use super::{
    NativeH1ConnectEvent, NativeH1ConnectIdentity, NativeH1ConnectResult, NativeH1ConnectStage,
};
#[cfg(all(
    any(test, feature = "test-support"),
    windows,
    feature = "experimental-h1-async-client"
))]
use super::NativeH1WritablePending;
use super::{FailureOrigin, PlatformCounters, PlatformNetworkError, PlatformNetworkInner};

#[cfg(not(windows))]
const CONNECT_TOKEN: Token = Token(0);

pub(super) struct PlatformTcpConnectAttempt {
    pub(super) socket: Socket,
    pub(super) immediately_connected: bool,
    pub(super) tcp_no_delay: bool,
    pub(super) counters: Arc<PlatformNetworkInner>,
    pub(super) path_lease: Option<crate::PathLease>,
    pub(super) resolved_bind_interface: Option<Box<str>>,
    pub(super) record_connected_egress: bool,
    pub(super) netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    pub(super) netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

async fn wait_for_path_loss(lease: Option<&crate::PathLease>) {
    if let Some(lease) = lease {
        lease.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(all(any(test, feature = "test-support"), windows, feature = "experimental-h1-async-client"))]
async fn observe_native_h1_writable_pending<F: std::future::Future>(
    future: F,
    pending: &mut Option<tokio::sync::oneshot::Sender<NativeH1WritablePending>>,
    deadline: Instant,
) -> F::Output {
    tokio::pin!(future);
    std::future::poll_fn(|context| {
        let result = std::future::Future::poll(future.as_mut(), context);
        if result.is_pending()
            && let Some(send) = pending.take()
        {
            let _ = send.send(NativeH1WritablePending {
                polled_at: Instant::now(),
                deadline,
            });
        }
        result
    })
    .await
}

impl PlatformTcpConnectAttempt {
    pub(super) fn finish(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
    ) -> Result<TcpStream, PlatformNetworkError> {
        self.finish_inner(deadline, poll_interval, cancellation, None)
    }

    pub(super) fn finish_with_lease(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: &crate::PathLease,
    ) -> Result<TcpStream, PlatformNetworkError> {
        self.finish_inner(deadline, poll_interval, cancellation, Some(lease))
    }

    fn finish_inner(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        let owned_lease = self.path_lease.clone();
        let lease = lease.or(owned_lease.as_ref());
        let counters = Arc::clone(&self.counters);
        let result = check_lifetime_with_lease(deadline, cancellation, lease).and_then(|()| {
            if self.immediately_connected {
                let stream: TcpStream = self.socket.into();
                finalize_stream(stream, self.tcp_no_delay)
            } else {
                self.wait(deadline, poll_interval, cancellation, lease)
            }
        });
        match result {
            Ok(stream) => {
                counters
                    .counters
                    .connects_completed
                    .fetch_add(1, Ordering::AcqRel);
                Ok(stream)
            }
            Err(error) => Err(counters.counters.fail(FailureOrigin::FinishSync, error)),
        }
    }

    #[cfg(windows)]
    fn wait(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        // Keep the physical socket out of Mio's Windows AFD registration
        // path. SO_ERROR surfaces a failed connect. A one-byte MSG_PEEK does
        // not consume application data: WSAENOTCONN means that connect is
        // still pending, while WSAEWOULDBLOCK means that the socket is
        // connected and currently has no readable data. The bounded sleep
        // preserves prompt cancellation without another socket owner.
        let stream: TcpStream = self.socket.into();
        let mut byte = [0_u8; 1];
        loop {
            check_lifetime_with_lease(deadline, cancellation, lease)?;
            if let Some(error) = stream.take_error().map_err(|error| {
                observe_connect_io_error("sync_take_error", &error);
                wait_error(error.kind())
            })? {
                observe_connect_io_error("sync_pending_so_error", &error);
                return Err(PlatformNetworkError::Connect {
                    kind: error.kind().into(),
                });
            }
            match stream.peek(&mut byte) {
                Ok(_) => {
                    check_lifetime_with_lease(deadline, cancellation, lease)?;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    check_lifetime_with_lease(deadline, cancellation, lease)?;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    observe_connect_io_error("sync_pending_peek", &error);
                    return Err(PlatformNetworkError::Connect {
                        kind: error.kind().into(),
                    });
                }
            }
            let timeout = remaining(deadline, cancellation)?.min(poll_interval);
            std::thread::sleep(timeout);
        }
        finalize_stream(stream, self.tcp_no_delay)
    }

    #[cfg(not(windows))]
    fn wait(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        let stream: TcpStream = self.socket.into();
        let mut stream = MioTcpStream::from_std(stream);
        let mut poll = Poll::new().map_err(|error| wait_error(error.kind()))?;
        poll.registry()
            .register(&mut stream, CONNECT_TOKEN, Interest::WRITABLE)
            .map_err(|error| wait_error(error.kind()))?;
        let mut events = Events::with_capacity(4);
        loop {
            let timeout = remaining(deadline, cancellation)?.min(poll_interval);
            events.clear();
            match poll.poll(&mut events, Some(timeout)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(wait_error(error.kind())),
            }
            check_lifetime_with_lease(deadline, cancellation, lease)?;
            if let Some(error) = stream
                .take_error()
                .map_err(|error| wait_error(error.kind()))?
            {
                return Err(PlatformNetworkError::Connect {
                    kind: error.kind().into(),
                });
            }
            if !events.iter().any(|event| event.token() == CONNECT_TOKEN) {
                continue;
            }
            match stream.peer_addr() {
                Ok(_) => break,
                Err(error) if is_connect_pending(&error) => {}
                Err(error) => {
                    return Err(PlatformNetworkError::Connect {
                        kind: error.kind().into(),
                    });
                }
            }
        }
        poll.registry()
            .deregister(&mut stream)
            .map_err(|error| finalize_error(error.kind()))?;
        let stream = TcpStream::from(stream);
        finalize_stream(stream, self.tcp_no_delay)
    }

    pub(super) async fn finish_tokio(
        self,
        deadline: Instant,
        cancellation: &CancellationToken,
        mut cancellation_wake: watch::Receiver<bool>,
    ) -> Result<TokioTcpStream, PlatformNetworkError> {
        let check_wake = cancellation_wake.clone();
        self.finish_tokio_wait(
            deadline,
            || check_tokio_lifetime(deadline, cancellation, &check_wake),
            async move {
                let _ = cancellation_wake.changed().await;
            },
        )
        .await
    }

    pub(super) async fn finish_tokio_wait<C, F>(
        self,
        deadline: Instant,
        check: C,
        cancelled: F,
    ) -> Result<TokioTcpStream, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError>,
        F: std::future::Future<Output = ()>,
    {
        let counters = Arc::clone(&self.counters);
        let tcp_no_delay = self.tcp_no_delay;
        let path_lease = self.path_lease.clone();
        let egress_meta = ConnectedEgressMeta::from_parts(
            self.record_connected_egress,
            self.resolved_bind_interface,
            self.netns_name,
            #[cfg(target_os = "linux")]
            self.netns_handle,
        );
        let check = || check_path_lease_active(&check, path_lease.as_ref());
        let path_cancelled = wait_for_path_loss(path_lease.as_ref());
        #[cfg(all(any(test, feature = "test-support"), windows, feature = "experimental-h1-async-client"))]
        let mut pending_observer = {
            counters
                .native_h1_writable_pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        };
        tokio::pin!(cancelled);
        tokio::pin!(path_cancelled);
        let result = async {
            check()?;
            let stream: TcpStream = self.socket.into();
            let stream =
                TokioTcpStream::from_std(stream).map_err(|error| finalize_error(error.kind()))?;
            if !self.immediately_connected {
                loop {
                    check()?;
                    let writable = stream.writable();
                    #[cfg(all(any(test, feature = "test-support"), windows, feature = "experimental-h1-async-client"))]
                    let writable = observe_native_h1_writable_pending(
                        writable,
                        &mut pending_observer,
                        deadline,
                    );
                    let deadline = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        biased;
                        () = &mut cancelled => {
                            return Err(PlatformNetworkError::Cancelled);
                        }
                        () = &mut path_cancelled => {
                            return Err(PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::StaleCandidate));
                        }
                        () = tokio::time::sleep_until(deadline) => {
                            return Err(PlatformNetworkError::DeadlineExceeded);
                        }
                        ready = writable => {
                            ready.map_err(|error| wait_error(error.kind()))?;
                        }
                    }
                    check()?;
                    if let Some(error) = stream
                        .take_error()
                        .map_err(|error| wait_error(error.kind()))?
                    {
                        return Err(PlatformNetworkError::Connect {
                            kind: error.kind().into(),
                        });
                    }
                    match stream.peer_addr() {
                        Ok(_) => break,
                        Err(error) if is_connect_pending(&error) => {}
                        Err(error) => {
                            return Err(PlatformNetworkError::Connect {
                                kind: error.kind().into(),
                            });
                        }
                    }
                }
            }
            stream
                .set_nodelay(tcp_no_delay)
                .map_err(|error| finalize_error(error.kind()))?;
            check()?;
            egress_meta.record_for_stream(&stream);
            Ok(stream)
        }
        .await;
        match result {
            Ok(stream) => {
                counters
                    .counters
                    .connects_completed
                    .fetch_add(1, Ordering::AcqRel);
                Ok(stream)
            }
            Err(error) => Err(counters.counters.fail(FailureOrigin::FinishTokio, error)),
        }
    }
}

fn check_path_lease_active<C>(
    check: &C,
    path_lease: Option<&crate::PathLease>,
) -> Result<(), PlatformNetworkError>
where
    C: Fn() -> Result<(), PlatformNetworkError>,
{
    check()?;
    if path_lease.is_some_and(crate::PathLease::is_cancelled) {
        return Err(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleCandidate,
        ));
    }
    Ok(())
}

struct ConnectedEgressMeta {
    enabled: bool,
    bind_interface: Option<Box<str>>,
    netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

impl ConnectedEgressMeta {
    fn from_parts(
        enabled: bool,
        bind_interface: Option<Box<str>>,
        netns_name: Option<Box<str>>,
        #[cfg(target_os = "linux")] netns_handle: Option<
            Arc<crate::netns_runtime::LinuxNetnsHandle>,
        >,
    ) -> Self {
        Self {
            enabled,
            bind_interface,
            netns_name,
            #[cfg(target_os = "linux")]
            netns_handle,
        }
    }

    fn record_for_stream(self, stream: &TokioTcpStream) {
        if self.enabled
            && let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr())
        {
            crate::anti_dpi::tcp_fragment::record_connected_tcp_egress(
                local,
                peer,
                crate::anti_dpi::tcp_fragment::ConnectedTcpEgressRecord {
                    bind_interface: self.bind_interface,
                    netns_name: self.netns_name,
                    #[cfg(target_os = "linux")]
                    netns_handle: self.netns_handle,
                },
            );
        }
    }
}

#[cfg(feature = "experimental-h1-async-client")]
pub(super) struct NativeConnectCompletion<'a> {
    pub(super) diagnostics: Option<&'a dyn crate::hooks::H1ConnectDiagnosticsSink>,
    pub(super) network: &'a PlatformNetworkInner,
    pub(super) identity: NativeH1ConnectIdentity,
    pub(super) platform_attempt_id: Option<u64>,
    pub(super) stage: NativeH1ConnectStage,
    pub(super) started: Instant,
    pub(super) complete: bool,
}

#[cfg(feature = "experimental-h1-async-client")]
impl<'a> NativeConnectCompletion<'a> {
    pub(super) fn new(network: &'a PlatformNetworkInner, identity: NativeH1ConnectIdentity) -> Self {
        {
            let mut observation = network
                .native_h1
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(role) = observation.snapshot.roles.get_mut(identity.role.index()) {
                role.started += 1;
                role.active += 1;
            }
        }
        Self {
            diagnostics: None,
            network,
            identity,
            platform_attempt_id: None,
            stage: NativeH1ConnectStage::Precheck,
            started: Instant::now(),
            complete: false,
        }
    }

    pub(super) fn complete(&mut self, result: Result<(), PlatformNetworkError>) {
        self.record(match result {
            Ok(()) => NativeH1ConnectResult::Completed,
            Err(PlatformNetworkError::Cancelled) => NativeH1ConnectResult::Cancelled,
            Err(error) => NativeH1ConnectResult::Error(error),
        });
    }

    fn record(&mut self, result: NativeH1ConnectResult) {
        debug_assert!(
            !self.complete,
            "native connect must have exactly one terminal event"
        );
        self.complete = true;
        let mut observation = self
            .network
            .native_h1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(role) = observation
            .snapshot
            .roles
            .get_mut(self.identity.role.index())
        {
            debug_assert!(role.active > 0);
            role.active -= 1;
            if result == NativeH1ConnectResult::Completed {
                role.completed += 1;
            } else {
                let stage = match self.stage {
                    NativeH1ConnectStage::Precheck => &mut role.precheck,
                    NativeH1ConnectStage::Begin => &mut role.begin,
                    NativeH1ConnectStage::FinishTokio => &mut role.finish_tokio,
                };
                match result {
                    NativeH1ConnectResult::Cancelled => stage.cancelled += 1,
                    NativeH1ConnectResult::Error(_) => stage.errors += 1,
                    NativeH1ConnectResult::Dropped => stage.dropped += 1,
                    NativeH1ConnectResult::Completed => {}
                }
            }
        }
        if observation.snapshot.trace_capacity > 0 {
            if observation.events.len() < observation.snapshot.trace_capacity {
                observation.events.push(NativeH1ConnectEvent {
                    session: self.identity.session,
                    operation: self.identity.operation,
                    attempt: self.identity.attempt,
                    role: self.identity.role,
                    platform_attempt_id: self.platform_attempt_id,
                    stage: self.stage,
                    result,
                    elapsed: self.started.elapsed(),
                });
                observation.snapshot.trace_events = observation.events.len();
            } else {
                observation.snapshot.trace_dropped += 1;
            }
        }
        drop(observation);
        if result != NativeH1ConnectResult::Completed
            && let Some(sink) = self.diagnostics
        {
            sink.record_connect_failure(
                Instant::now(),
                NativeH1ConnectEvent {
                    session: self.identity.session,
                    operation: self.identity.operation,
                    attempt: self.identity.attempt,
                    role: self.identity.role,
                    platform_attempt_id: self.platform_attempt_id,
                    stage: self.stage,
                    result,
                    elapsed: self.started.elapsed(),
                },
            );
        }
    }
}

#[cfg(feature = "experimental-h1-async-client")]
impl Drop for NativeConnectCompletion<'_> {
    fn drop(&mut self) {
        if !self.complete {
            // Preserve the pre-existing raw report contract: only dropping
            // native completion after begin contributes a cancelled failure.
            // Precheck and begin add no synthetic raw-report increment here.
            if self.stage == NativeH1ConnectStage::FinishTokio {
                self.network
                    .counters
                    .fail(FailureOrigin::FinishTokio, PlatformNetworkError::Cancelled);
            }
            self.record(NativeH1ConnectResult::Dropped);
        }
    }
}

pub(super) fn observe_connect_io_error(stage: &'static str, error: &io::Error) {
    // Preserve the original failure before its public stable-category mapping.
    // The existing opt-in observer bounds retained events and logs no payload.
    crate::h2_diag_observe::note_lifecycle_event("platform:connect_io_error", || {
        format!(
            "stage={stage};kind={:?};raw_os_error={:?}",
            error.kind(),
            error.raw_os_error()
        )
    });
}

fn finalize_stream(
    stream: TcpStream,
    tcp_no_delay: bool,
) -> Result<TcpStream, PlatformNetworkError> {
    stream.set_nonblocking(false).map_err(|error| {
        observe_connect_io_error("finalize_blocking", &error);
        finalize_error(error.kind())
    })?;
    stream.set_nodelay(tcp_no_delay).map_err(|error| {
        observe_connect_io_error("finalize_nodelay", &error);
        finalize_error(error.kind())
    })?;
    Ok(stream)
}

fn wait_error(kind: io::ErrorKind) -> PlatformNetworkError {
    PlatformNetworkError::Wait { kind: kind.into() }
}

fn finalize_error(kind: io::ErrorKind) -> PlatformNetworkError {
    PlatformNetworkError::Finalize { kind: kind.into() }
}

pub(super) fn selected_lease_source(
    lease: &crate::PathLease,
    configured: Option<IpAddr>,
    target_is_ipv4: bool,
) -> Result<Option<IpAddr>, PlatformNetworkError> {
    let selected = lease.path().local_address;
    let additional = lease.path().additional_local_addresses();
    match (selected, configured) {
        (None, configured) => Ok(configured),
        (Some(primary), Some(cfg)) => {
            if cfg.is_ipv4() != target_is_ipv4 {
                return Err(PlatformNetworkError::SourceFamilyMismatch);
            }
            if cfg != primary && !additional.contains(&cfg) {
                return Err(PlatformNetworkError::SourceSelectionConflict);
            }
            Ok(Some(cfg))
        }
        (Some(primary), None) => {
            if primary.is_ipv4() == target_is_ipv4 {
                return Ok(Some(primary));
            }
            if let Some(&alt) = additional.iter().find(|addr| addr.is_ipv4() == target_is_ipv4) {
                return Ok(Some(alt));
            }
            Err(PlatformNetworkError::SourceFamilyMismatch)
        }
    }
}
pub(super) fn check_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), PlatformNetworkError> {
    remaining(deadline, cancellation).map(|_| ())
}

pub(super) fn check_lifetime_with_lease(
    deadline: Instant,
    cancellation: &CancellationToken,
    lease: Option<&crate::PathLease>,
) -> Result<(), PlatformNetworkError> {
    check_lifetime(deadline, cancellation)?;
    if lease.is_some_and(crate::PathLease::is_cancelled) {
        return Err(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleCandidate,
        ));
    }
    Ok(())
}

pub(super) fn check_tokio_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
    cancellation_wake: &watch::Receiver<bool>,
) -> Result<(), PlatformNetworkError> {
    if *cancellation_wake.borrow() {
        return Err(PlatformNetworkError::Cancelled);
    }
    check_lifetime(deadline, cancellation)
}

pub(super) fn check_lifetime_counted(
    deadline: Instant,
    cancellation: &CancellationToken,
    counters: &PlatformCounters,
) -> Result<(), PlatformNetworkError> {
    match check_lifetime(deadline, cancellation) {
        Ok(()) => Ok(()),
        Err(error) => Err(counters.fail(FailureOrigin::Begin, error)),
    }
}

pub(super) fn check_tcp_lifetime_counted(
    deadline: Instant,
    cancellation: &CancellationToken,
    counters: &PlatformCounters,
) -> Result<(), PlatformNetworkError> {
    check_lifetime(deadline, cancellation)
        .map_err(|error| counters.fail(FailureOrigin::BeginTcpLifetime, error))
}

fn remaining(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Duration, PlatformNetworkError> {
    if cancellation.is_cancelled() {
        return Err(PlatformNetworkError::Cancelled);
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(PlatformNetworkError::DeadlineExceeded);
    }
    Ok(deadline.duration_since(now))
}

pub(super) fn is_connect_pending(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS | libc::EALREADY)
        )
    }
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(10035..=10037))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}
