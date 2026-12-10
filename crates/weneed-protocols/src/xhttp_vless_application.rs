// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::task::JoinError;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vision_core::RawBypassCapability;

use crate::plain_vless_tcp::{VlessTcpDispatch, VlessTcpService};
use crate::server_network::ServerTcpTarget;
use crate::vision_direct::VisionDirectIo;
use crate::vision_relay::{
    VisionDownlink, VisionUplink, vision_direction_transforms_with_options,
};
#[cfg(test)]
use crate::vision_relay::vision_direction_transforms_with_capability;
use crate::xhttp_h1_application_router::{XhttpH1VlessApplication, XhttpH1VlessApplicationInner};
use crate::xhttp_h2_legacy::{LegacySessionControl, XhttpH2LegacyApplication, XhttpH2LegacyDuplex};
use crate::{
    EstablishedVlessInbound, PlainVlessTcpServiceError, RealityH2ReliableDownlinkRegistryError,
    VisionRelayError, VlessBodyMode, VlessTransport, XhttpH2ApplicationDownlink,
    XhttpH2ApplicationSession,
};

#[cfg(feature = "experimental-h1-async-socks")]
#[path = "xhttp_vless_application/remote_fixture.rs"]
pub mod remote_fixture;
const RELAY_BUFFER_BYTES: usize = 16 * 1024;
const LEGACY_DOWNLINK_READ_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
pub mod bridge_observation;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
#[path = "xhttp_vless_application/controlled_close_observation.rs"]
pub mod controlled_close_observation;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
use bridge_observation::{BridgeEventKind, BridgeProbe, BridgeWorkerTrace};

#[cfg(feature = "experimental-h1-async")]
#[path = "xhttp_h1_async_application.rs"]
mod h1_async;
#[cfg(feature = "experimental-h1-async")]
pub use h1_async::{
    H1AsyncApplicationDriver, H1AsyncApplicationError, H1AsyncApplicationPolicy,
    H1AsyncApplicationSnapshot,
};

/// Terminal outcome of one enhanced XHTTP-to-VLESS application lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpVlessApplicationTermination {
    EndOfStream,
    Cancelled,
    Blocked,
}

/// Direction of a terminal application worker result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpVlessDirection {
    Uplink,
    Downlink,
}

/// One direction-local relay failure.
#[derive(Debug)]
pub enum XhttpVlessDirectionError {
    Io(io::Error),
    ReliableDownlink(RealityH2ReliableDownlinkRegistryError),
    Vision(VisionRelayError),
}

impl fmt::Display for XhttpVlessDirectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::ReliableDownlink(error) => error.fmt(formatter),
            Self::Vision(error) => error.fmt(formatter),
        }
    }
}

impl Error for XhttpVlessDirectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::ReliableDownlink(error) => Some(error),
            Self::Vision(error) => Some(error),
        }
    }
}

/// Failure before or during one enhanced XHTTP VLESS lifecycle.
#[derive(Debug)]
pub enum XhttpVlessApplicationError {
    NoTokioRuntime,
    Establish(PlainVlessTcpServiceError),
    TargetClone(io::Error),
    Direction {
        direction: XhttpVlessDirection,
        source: XhttpVlessDirectionError,
    },
    Close(RealityH2ReliableDownlinkRegistryError),
    Worker {
        phase: &'static str,
        source: JoinError,
    },
}

impl fmt::Display for XhttpVlessApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokioRuntime => formatter.write_str("no Tokio runtime is active"),
            Self::Establish(error) => {
                write!(formatter, "XHTTP VLESS establishment failed: {error}")
            }
            Self::TargetClone(error) => {
                write!(formatter, "cloning the target socket failed: {error}")
            }
            Self::Direction { direction, source } => {
                write!(formatter, "XHTTP VLESS {direction:?} failed: {source}")
            }
            Self::Close(error) => {
                write!(formatter, "closing the XHTTP application failed: {error}")
            }
            Self::Worker { phase, source } => {
                write!(formatter, "XHTTP VLESS {phase} worker failed: {source}")
            }
        }
    }
}

impl Error for XhttpVlessApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Establish(error) => Some(error),
            Self::TargetClone(error) => Some(error),
            Self::Direction { source, .. } => Some(source),
            Self::Close(error) => Some(error),
            Self::Worker { source, .. } => Some(source),
            Self::NoTokioRuntime => None,
        }
    }
}

struct XhttpApplicationDuplex {
    runtime: Handle,
    application: XhttpH2ApplicationSession,
    downlink: XhttpH2ApplicationDownlink,
}

impl XhttpApplicationDuplex {
    fn new(runtime: Handle, application: XhttpH2ApplicationSession) -> Self {
        let downlink = application.downlink();
        Self {
            runtime,
            application,
            downlink,
        }
    }

    fn into_parts(
        self,
    ) -> (
        Handle,
        XhttpH2ApplicationSession,
        XhttpH2ApplicationDownlink,
    ) {
        let Self {
            runtime,
            application,
            downlink,
        } = self;
        (runtime, application, downlink)
    }
}

struct XhttpApplicationDownlinkWriter {
    runtime: Handle,
    downlink: XhttpH2ApplicationDownlink,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
    controlled_close_probe: Option<BridgeProbe>,
}

fn unsupported_xhttp_direct() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Vision cannot bypass the logical XHTTP carrier",
    ))
}

impl VisionDirectIo for XhttpApplicationDownlinkWriter {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }
}

impl Write for XhttpApplicationDownlinkWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let result = self
            .runtime
            .block_on(self.downlink.write(Bytes::copy_from_slice(input)));
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
        if let (Some(probe), Err(error)) = (&self.controlled_close_probe, &result) {
            probe.observe_controlled_write_error(error, std::time::Instant::now());
        }
        result.map_err(io::Error::other)?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for XhttpApplicationDuplex {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.application.read(output)
    }
}

impl Write for XhttpApplicationDuplex {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.runtime
            .block_on(self.downlink.write(Bytes::copy_from_slice(input)))
            .map_err(io::Error::other)?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum UplinkTransform {
    Plain,
    Vision(Box<VisionUplink>),
}

enum DownlinkTransform {
    Plain,
    Vision(Box<VisionDownlink>),
}

struct UplinkCompletion {
    application: VlessTransport<XhttpH2ApplicationSession>,
    completion: DirectionCompletion,
}

struct DirectionCompletion {
    result: Result<(), XhttpVlessDirectionError>,
    completed_before_shutdown: bool,
}

enum FirstCompletion {
    Uplink(Box<Result<UplinkCompletion, JoinError>>),
    Downlink(Result<DirectionCompletion, JoinError>),
}

trait RelayAbortControl {
    fn abort_relay(&self);
}

impl RelayAbortControl for XhttpH2ApplicationDownlink {
    fn abort_relay(&self) {
        self.abort_application();
    }
}

impl RelayAbortControl for LegacySessionControl {
    fn abort_relay(&self) {
        self.cancel();
    }
}

struct ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    control: C,
    target_shutdown: Option<Arc<ServerTcpTarget<TcpStream>>>,
    shutdown_started: Arc<AtomicBool>,
    armed: bool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    observation: Option<BridgeProbe>,
}

impl<C> ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    fn new(control: C, shutdown_started: Arc<AtomicBool>) -> Self {
        Self {
            control,
            target_shutdown: None,
            shutdown_started,
            armed: true,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            observation: None,
        }
    }

    fn attach_target(&mut self, target_shutdown: Arc<ServerTcpTarget<TcpStream>>) {
        debug_assert!(self.target_shutdown.is_none());
        self.target_shutdown = Some(target_shutdown);
    }

    fn begin_shutdown(&self) {
        self.shutdown_started.store(true, Ordering::SeqCst);
        if let Some(target) = self.target_shutdown.as_ref() {
            #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client")))]
            let _ = target.shutdown(Shutdown::Both);
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            {
                if let Some(observation) = &self.observation {
                    observation.target_handle(
                        BridgeEventKind::TargetShutdownHandleBefore,
                        "target_shutdown",
                        target,
                    );
                }
                let invoked = std::time::Instant::now();
                let result = target.shutdown(Shutdown::Both);
                let returned = std::time::Instant::now();
                if let Some(observation) = &self.observation {
                    observation.shutdown_returned(invoked, returned, &result);
                    observation.target_handle(
                        BridgeEventKind::TargetShutdownHandleAfter,
                        "target_shutdown",
                        target,
                    );
                }
                // Keep the original compatible handling; a captured error is
                // never converted to success by the diagnostic fixture.
                let _ = result;
            }
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<C> Drop for ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.begin_shutdown();
        self.control.abort_relay();
    }
}

struct PreparedVlessConnection<T> {
    established: EstablishedVlessInbound<T>,
    target: Arc<ServerTcpTarget<TcpStream>>,
    target_uplink: Arc<ServerTcpTarget<TcpStream>>,
    target_shutdown: Arc<ServerTcpTarget<TcpStream>>,
}

fn prepare_vless_dispatch<R, D, S, T>(
    service: &VlessTcpService<R, D, S>,
    duplex: T,
) -> Result<Option<PreparedVlessConnection<T>>, XhttpVlessApplicationError>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
    T: Read + Write,
{
    let dispatch = service
        .dispatch_stream(duplex)
        .map_err(XhttpVlessApplicationError::Establish)?;
    let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
        return Ok(None);
    };
    let (accepted, target) = (*accepted, *target);

    // Share the original connected descriptor across both directions and
    // shutdown. Windows duplicate descriptors can report NotConnected while
    // the original still serves I/O; ownership must not depend on those copies.
    let target = Arc::new(target);
    let target_uplink = Arc::clone(&target);
    let target_shutdown = Arc::clone(&target);
    let established = accepted
        .send_response()
        .map_err(PlainVlessTcpServiceError::from)
        .map_err(XhttpVlessApplicationError::Establish)?;

    Ok(Some(PreparedVlessConnection {
        established,
        target,
        target_uplink,
        target_shutdown,
    }))
}

async fn finish_application_establishment<T>(
    result: Result<
        Result<Option<PreparedVlessConnection<T>>, XhttpVlessApplicationError>,
        JoinError,
    >,
    control: &XhttpH2ApplicationDownlink,
    relay_guard: &mut ApplicationRelayGuard<XhttpH2ApplicationDownlink>,
) -> Result<Option<PreparedVlessConnection<T>>, XhttpVlessApplicationError> {
    match result {
        Err(source) => Err(XhttpVlessApplicationError::Worker {
            phase: "establishment",
            source,
        }),
        Ok(Err(error)) => {
            let _ = control.close_application().await;
            relay_guard.disarm();
            Err(error)
        }
        Ok(Ok(None)) => {
            let _ = control.close_application().await;
            relay_guard.disarm();
            Ok(None)
        }
        Ok(Ok(Some(dispatch))) => Ok(Some(dispatch)),
    }
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver + 'static,
    D: Dialer<Connection = TcpStream> + 'static,
    S: AddressSelector + 'static,
{
    /// Dispatches one response-committed H1 application while keeping its
    /// reliable or legacy stream-down selection behind the runtime boundary.
    ///
    /// # Errors
    ///
    /// Returns the selected application's typed establishment, relay, close,
    /// or worker-lifecycle failure.
    pub async fn handle_xhttp_h1_application(
        self: Arc<Self>,
        application: XhttpH1VlessApplication,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        match application.into_inner() {
            XhttpH1VlessApplicationInner::Reliable(application) => {
                self.handle_xhttp_application(application).await
            }
            XhttpH1VlessApplicationInner::Legacy(application) => {
                self.handle_xhttp_legacy_application(application).await
            }
        }
    }

    /// Runs the same default H1 bridge with an explicit bounded test observer.
    /// # Errors
    /// Returns the original establishment, relay or lifecycle failure.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    pub async fn handle_xhttp_h1_application_observed_for_test(
        self: Arc<Self>,
        application: XhttpH1VlessApplication,
        observation: BridgeProbe,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        match application.into_inner() {
            XhttpH1VlessApplicationInner::Reliable(application) => {
                self.handle_xhttp_application_inner(application, Some(observation))
                    .await
            }
            XhttpH1VlessApplicationInner::Legacy(application) => {
                self.handle_xhttp_legacy_application(application).await
            }
        }
    }

    /// Authenticates, routes, dials once, responds, and relays one enhanced
    /// H2 XHTTP application session.
    ///
    /// The unique application handoff is consumed exactly once. Legacy XHTTP
    /// requests never enter this API. The first terminal application direction
    /// closes the whole logical session because the current wire has no
    /// independently negotiated upload half-close.
    ///
    /// # Errors
    ///
    /// Returns a typed establishment, target-socket, direction, actor-close,
    /// or worker-lifecycle failure. No ambiguous application payload is
    /// retried by this bridge.
    #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client")))]
    pub async fn handle_xhttp_application(
        self: Arc<Self>,
        application: XhttpH2ApplicationSession,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        let runtime =
            Handle::try_current().map_err(|_| XhttpVlessApplicationError::NoTokioRuntime)?;
        let control = application.downlink();
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let mut relay_guard =
            ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
        let duplex = XhttpApplicationDuplex::new(runtime.clone(), application);
        let service = Arc::clone(&self);
        let dispatch =
            tokio::task::spawn_blocking(move || prepare_vless_dispatch(service.as_ref(), duplex))
                .await;
        let Some(dispatch) =
            finish_application_establishment(dispatch, &control, &mut relay_guard).await?
        else {
            return Ok(XhttpVlessApplicationTermination::Blocked);
        };
        let PreparedVlessConnection {
            established,
            target,
            target_uplink,
            target_shutdown,
        } = dispatch;
        relay_guard.attach_target(target_shutdown);

        let body_mode = established.body_mode();
        let vision_padding = crate::vless::vision_padding_params(established.vision_padding());
        let (application, downlink_writer, _downlink) =
            established.into_inner().split_with(|duplex| {
                let (runtime, application, downlink) = duplex.into_parts();
                let writer = XhttpApplicationDownlinkWriter {
                    runtime: runtime.clone(),
                    downlink: downlink.clone(),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
                    controlled_close_probe: None,
                };
                (application, writer, downlink)
            });
        let (uplink_transform, downlink_transform) = body_transforms(
            body_mode,
            downlink_writer.direct_capability(),
            vision_padding,
        );

        let uplink_shutdown = Arc::clone(&shutdown_started);
        let downlink_shutdown = Arc::clone(&shutdown_started);
        let mut uplink = tokio::task::spawn_blocking(move || {
            run_uplink(
                application,
                target_uplink.as_ref(),
                uplink_transform,
                &uplink_shutdown,
            )
        });
        let mut downlink = tokio::task::spawn_blocking(move || {
            run_downlink(
                target.as_ref(),
                downlink_writer,
                downlink_transform,
                &downlink_shutdown,
            )
        });

        let first = tokio::select! {
            result = &mut uplink => FirstCompletion::Uplink(Box::new(result)),
            result = &mut downlink => FirstCompletion::Downlink(result),
        };
        relay_guard.begin_shutdown();

        let (first_outcome, mut application) = match first {
            FirstCompletion::Uplink(result) => split_uplink_completion(*result),
            FirstCompletion::Downlink(result) => (
                worker_outcome(XhttpVlessDirection::Downlink, "downlink", result),
                None,
            ),
        };

        let mut close_error = if let Some(owner) = application.take() {
            owner.close().await
        } else {
            control.close_application().await
        }
        .err();

        let second_outcome = match first_outcome.direction() {
            XhttpVlessDirection::Uplink => {
                worker_outcome(XhttpVlessDirection::Downlink, "downlink", downlink.await)
            }
            XhttpVlessDirection::Downlink => {
                let (outcome, owner) = split_uplink_completion(uplink.await);
                if let Some(owner) = owner
                    && let Err(error) = owner.close().await
                    && close_error.is_none()
                {
                    close_error = Some(error);
                }
                outcome
            }
        };

        relay_guard.disarm();
        finalize_lifecycle(first_outcome, second_outcome, close_error)
    }

    /// Uses the original default bridge with observation disabled.
    /// # Errors
    /// Returns the original establishment, relay or lifecycle failure.
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    pub async fn handle_xhttp_application(
        self: Arc<Self>,
        application: XhttpH2ApplicationSession,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        self.handle_xhttp_application_inner(application, None).await
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the original bridge ordering and its source observations in one test-only body"
    )]
    async fn handle_xhttp_application_inner(
        self: Arc<Self>,
        application: XhttpH2ApplicationSession,
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))] observation: Option<
            BridgeProbe,
        >,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        let runtime =
            Handle::try_current().map_err(|_| XhttpVlessApplicationError::NoTokioRuntime)?;
        let control = application.downlink();
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let mut relay_guard =
            ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        {
            relay_guard.observation = observation.clone();
        }
        let duplex = XhttpApplicationDuplex::new(runtime.clone(), application);
        let service = Arc::clone(&self);
        let dispatch =
            tokio::task::spawn_blocking(move || prepare_vless_dispatch(service.as_ref(), duplex))
                .await;
        let Some(dispatch) =
            finish_application_establishment(dispatch, &control, &mut relay_guard).await?
        else {
            return Ok(XhttpVlessApplicationTermination::Blocked);
        };
        let PreparedVlessConnection {
            established,
            target,
            target_uplink,
            target_shutdown,
        } = dispatch;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        if let Some(observation) = &observation {
            observation.bind_target_handles(&target, &target_uplink, &target_shutdown);
        }
        relay_guard.attach_target(target_shutdown);

        let body_mode = established.body_mode();
        let vision_padding = crate::vless::vision_padding_params(established.vision_padding());
        let (application, downlink_writer, _downlink) =
            established.into_inner().split_with(|duplex| {
                let (runtime, application, downlink) = duplex.into_parts();
                let writer = XhttpApplicationDownlinkWriter {
                    runtime: runtime.clone(),
                    downlink: downlink.clone(),
                    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-socks"))]
                    controlled_close_probe: observation.clone(),
                };
                (application, writer, downlink)
            });
        let (uplink_transform, downlink_transform) = body_transforms(
            body_mode,
            downlink_writer.direct_capability(),
            vision_padding,
        );

        let uplink_shutdown = Arc::clone(&shutdown_started);
        let downlink_shutdown = Arc::clone(&shutdown_started);
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        let uplink_observation = observation.clone();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        let downlink_observation = observation.clone();
        let mut uplink = tokio::task::spawn_blocking(move || {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            let mut worker_trace = BridgeWorkerTrace::new(uplink_observation.as_ref());
            let completion = run_uplink(
                application,
                target_uplink.as_ref(),
                uplink_transform,
                &uplink_shutdown,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
                &mut worker_trace,
            );
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            worker_trace.finish(
                BridgeEventKind::UplinkWorkerReturned,
                std::time::Instant::now(),
                &completion.completion,
            );
            completion
        });
        let mut downlink = tokio::task::spawn_blocking(move || {
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            let mut worker_trace = BridgeWorkerTrace::new(downlink_observation.as_ref());
            let completion = run_downlink(
                target.as_ref(),
                downlink_writer,
                downlink_transform,
                &downlink_shutdown,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
                &mut worker_trace,
            );
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            worker_trace.finish(
                BridgeEventKind::DownlinkWorkerReturned,
                std::time::Instant::now(),
                &completion,
            );
            completion
        });

        let first = tokio::select! {
            result = &mut uplink => FirstCompletion::Uplink(Box::new(result)),
            result = &mut downlink => FirstCompletion::Downlink(result),
        };
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        if let Some(observation) = &observation {
            let kind = match &first {
                FirstCompletion::Uplink(_) => BridgeEventKind::FirstUplinkCompletion,
                FirstCompletion::Downlink(_) => BridgeEventKind::FirstDownlinkCompletion,
            };
            observation.point(kind, std::time::Instant::now());
        }
        relay_guard.begin_shutdown();

        let (first_outcome, mut application) = match first {
            FirstCompletion::Uplink(result) => split_uplink_completion(*result),
            FirstCompletion::Downlink(result) => (
                worker_outcome(XhttpVlessDirection::Downlink, "downlink", result),
                None,
            ),
        };

        let mut close_error = if let Some(owner) = application.take() {
            owner.close().await
        } else {
            control.close_application().await
        }
        .err();

        let second_outcome = match first_outcome.direction() {
            XhttpVlessDirection::Uplink => {
                worker_outcome(XhttpVlessDirection::Downlink, "downlink", downlink.await)
            }
            XhttpVlessDirection::Downlink => {
                let (outcome, owner) = split_uplink_completion(uplink.await);
                if let Some(owner) = owner
                    && let Err(error) = owner.close().await
                    && close_error.is_none()
                {
                    close_error = Some(error);
                }
                outcome
            }
        };

        relay_guard.disarm();
        finalize_lifecycle(first_outcome, second_outcome, close_error)
    }

    async fn establish_legacy_application(
        self: Arc<Self>,
        application: XhttpH2LegacyApplication,
    ) -> Result<Option<PreparedVlessConnection<XhttpH2LegacyDuplex>>, XhttpVlessApplicationError>
    {
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let trace84 = application.registry_read_trace84();
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(trace) = &trace84 {
            trace.bind_application();
        }
        let duplex = application.into_duplex();
        tokio::task::spawn_blocking(move || {
            let result = prepare_vless_dispatch(self.as_ref(), duplex);
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
            let result = crate::core_remote_remaining84::capture_dispatch(result, trace84.as_ref());
            result
        })
        .await
        .map_err(|source| XhttpVlessApplicationError::Worker {
            phase: "Legacy establishment",
            source,
        })?
    }

    /// Authenticates, routes, dials, responds, and relays one legacy XHTTP application session.
    ///
    /// # Errors
    ///
    /// Returns a typed establishment, direction, or worker-lifecycle failure if the session fails.
    pub async fn handle_xhttp_legacy_application(
        self: Arc<Self>,
        application: XhttpH2LegacyApplication,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        let control = application.control();
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let mut relay_guard =
            ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
        let dispatch = Arc::clone(&self)
            .establish_legacy_application(application)
            .await?;
        let Some(PreparedVlessConnection {
            established,
            target,
            target_uplink,
            target_shutdown,
        }) = dispatch
        else {
            return Ok(XhttpVlessApplicationTermination::Blocked);
        };
        relay_guard.attach_target(target_shutdown);

        let body_mode = established.body_mode();
        let vision_padding = crate::vless::vision_padding_params(established.vision_padding());
        let (upload, downlink, application_control) = established
            .into_inner()
            .split_with(XhttpH2LegacyDuplex::into_parts);
        let (uplink_transform, downlink_transform) =
            body_transforms(body_mode, downlink.direct_capability(), vision_padding);

        let uplink_shutdown = Arc::clone(&shutdown_started);
        let downlink_shutdown = Arc::clone(&shutdown_started);
        let downlink_control = application_control.clone();
        let mut uplink = tokio::task::spawn_blocking(move || {
            let target = target_uplink.as_ref();
            run_legacy_uplink(upload, target, uplink_transform, &uplink_shutdown)
        });
        let mut downlink = tokio::task::spawn_blocking(move || {
            run_legacy_downlink(
                target.as_ref(),
                downlink,
                downlink_transform,
                &downlink_control,
                &downlink_shutdown,
            )
        });

        let first = tokio::select! {
            result = &mut uplink => LegacyFirstCompletion::Uplink(result),
            result = &mut downlink => LegacyFirstCompletion::Downlink(result),
        };

        let first_outcome = legacy_first_outcome(first);
        let preserve_downlink = preserve_legacy_downlink(&first_outcome);
        if !preserve_downlink {
            relay_guard.begin_shutdown();
            // Only a genuine direction/worker failure (observed before any
            // shutdown) error-terminates the session; normal end-of-stream,
            // caller cancellation and teardown keep the graceful mapping.
            if legacy_failed_before_shutdown(&first_outcome) {
                control.cancel_with_error();
            } else {
                control.cancel();
            }
        }
        let mut cancelled_while_preserving_downlink = false;
        let second_outcome = match first_outcome.direction() {
            XhttpVlessDirection::Uplink if preserve_downlink => {
                let (result, cancelled) = await_preserved_legacy_downlink(
                    &mut downlink,
                    &application_control,
                    &relay_guard,
                )
                .await;
                cancelled_while_preserving_downlink = cancelled;
                worker_outcome(XhttpVlessDirection::Downlink, "Legacy downlink", result)
            }
            XhttpVlessDirection::Uplink => worker_outcome(
                XhttpVlessDirection::Downlink,
                "Legacy downlink",
                downlink.await,
            ),
            XhttpVlessDirection::Downlink => {
                worker_outcome(XhttpVlessDirection::Uplink, "Legacy uplink", uplink.await)
            }
        };
        // A client-initiated upload reset (a peer stream CANCEL surfaced
        // through the legacy upload channel as ConnectionReset) is caller
        // cancellation, not an uplink failure — unless the target-driven
        // downlink also failed with a real target reset, which only a
        // genuine fault produces (channel teardown surfaces BrokenPipe and
        // session cancellation surfaces ConnectionAborted).
        let downlink_target_fault = legacy_target_reset(&first_outcome, &second_outcome);
        let first_outcome = legacy_cancel_uplink_reset(first_outcome, downlink_target_fault);
        let second_outcome = legacy_cancel_uplink_reset(second_outcome, downlink_target_fault);
        relay_guard.begin_shutdown();
        control.cancel();
        relay_guard.disarm();
        resolve_legacy_lifecycle(
            first_outcome,
            second_outcome,
            cancelled_while_preserving_downlink,
        )
    }
}

fn legacy_first_outcome(first: LegacyFirstCompletion) -> WorkerOutcome {
    match first {
        LegacyFirstCompletion::Uplink(result) => {
            worker_outcome(XhttpVlessDirection::Uplink, "Legacy uplink", result)
        }
        LegacyFirstCompletion::Downlink(result) => {
            worker_outcome(XhttpVlessDirection::Downlink, "Legacy downlink", result)
        }
    }
}

fn resolve_legacy_lifecycle(
    first: WorkerOutcome,
    second: WorkerOutcome,
    cancelled_while_preserving_downlink: bool,
) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
    let termination = resolve_lifecycle(first, second)?;
    if cancelled_while_preserving_downlink {
        Ok(XhttpVlessApplicationTermination::Cancelled)
    } else {
        Ok(termination)
    }
}

fn preserve_legacy_downlink(outcome: &WorkerOutcome) -> bool {
    matches!(
        outcome,
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::End(XhttpVlessDirection::Uplink),
            completed_before_shutdown: true,
        }
    )
}

fn legacy_failed_before_shutdown(outcome: &WorkerOutcome) -> bool {
    matches!(
        outcome,
        WorkerOutcome::Failed { .. }
            | WorkerOutcome::Direction {
                outcome: DirectionOutcome::Failed { .. },
                completed_before_shutdown: true,
            }
    )
}

fn legacy_target_reset(first: &WorkerOutcome, second: &WorkerOutcome) -> bool {
    [first, second].iter().any(|outcome| {
        matches!(outcome, WorkerOutcome::Direction {
            outcome: DirectionOutcome::Failed {
                direction: XhttpVlessDirection::Downlink,
                source: XhttpVlessDirectionError::Io(error),
            },
            completed_before_shutdown: true,
        } if error.kind() == io::ErrorKind::ConnectionReset)
    })
}

fn body_transforms(
    body_mode: VlessBodyMode,
    capability: RawBypassCapability,
    vision_padding: weneed_vision_core::PaddingParameters,
) -> (UplinkTransform, DownlinkTransform) {
    match body_mode {
        VlessBodyMode::Plain => (UplinkTransform::Plain, DownlinkTransform::Plain),
        VlessBodyMode::Vision { user_id } => {
            let (uplink, downlink) = vision_direction_transforms_with_options(
                user_id,
                capability,
                vision_padding,
                false,
            );
            (
                UplinkTransform::Vision(Box::new(uplink)),
                DownlinkTransform::Vision(Box::new(downlink)),
            )
        }
    }
}

async fn await_preserved_legacy_downlink(
    downlink: &mut tokio::task::JoinHandle<DirectionCompletion>,
    control: &LegacySessionControl,
    relay_guard: &ApplicationRelayGuard<LegacySessionControl>,
) -> (Result<DirectionCompletion, JoinError>, bool) {
    tokio::select! {
        result = &mut *downlink => (result, false),
        () = control.cancelled() => {
            relay_guard.begin_shutdown();
            let result = (&mut *downlink).await;
            let cancellation_preceded_completion = !matches!(
                &result,
                Ok(DirectionCompletion {
                    result: Ok(()),
                    completed_before_shutdown: true,
                })
            );
            (result, cancellation_preceded_completion)
        }
    }
}

enum LegacyFirstCompletion {
    Uplink(Result<DirectionCompletion, JoinError>),
    Downlink(Result<DirectionCompletion, JoinError>),
}

enum DirectionOutcome {
    End(XhttpVlessDirection),
    Cancelled(XhttpVlessDirection),
    Failed {
        direction: XhttpVlessDirection,
        source: XhttpVlessDirectionError,
    },
}

enum WorkerOutcome {
    Direction {
        outcome: DirectionOutcome,
        completed_before_shutdown: bool,
    },
    Failed {
        direction: XhttpVlessDirection,
        phase: &'static str,
        source: JoinError,
    },
}

impl WorkerOutcome {
    const fn direction(&self) -> XhttpVlessDirection {
        match self {
            Self::Direction { outcome, .. } => outcome.direction(),
            Self::Failed { direction, .. } => *direction,
        }
    }
}

fn split_uplink_completion(
    result: Result<UplinkCompletion, JoinError>,
) -> (WorkerOutcome, Option<XhttpH2ApplicationSession>) {
    match result {
        Ok(completion) => {
            let application = completion.application.into_inner().ok();
            (
                WorkerOutcome::Direction {
                    outcome: classify_direction_result(
                        XhttpVlessDirection::Uplink,
                        completion.completion.result,
                    ),
                    completed_before_shutdown: completion.completion.completed_before_shutdown,
                },
                application,
            )
        }
        Err(source) => (
            WorkerOutcome::Failed {
                direction: XhttpVlessDirection::Uplink,
                phase: "uplink",
                source,
            },
            None,
        ),
    }
}

fn worker_outcome(
    direction: XhttpVlessDirection,
    phase: &'static str,
    result: Result<DirectionCompletion, JoinError>,
) -> WorkerOutcome {
    match result {
        Ok(completion) => WorkerOutcome::Direction {
            outcome: classify_direction_result(direction, completion.result),
            completed_before_shutdown: completion.completed_before_shutdown,
        },
        Err(source) => WorkerOutcome::Failed {
            direction,
            phase,
            source,
        },
    }
}

fn completed_direction(
    result: Result<(), XhttpVlessDirectionError>,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    DirectionCompletion {
        result,
        completed_before_shutdown: !shutdown_started.load(Ordering::SeqCst),
    }
}

fn legacy_cancel_uplink_reset(
    outcome: WorkerOutcome,
    downlink_target_fault: bool,
) -> WorkerOutcome {
    match outcome {
        WorkerOutcome::Direction {
            outcome:
                DirectionOutcome::Failed {
                    direction: XhttpVlessDirection::Uplink,
                    source: XhttpVlessDirectionError::Io(error),
                },
            completed_before_shutdown: true,
        } if !downlink_target_fault && error.kind() == io::ErrorKind::ConnectionReset => {
            WorkerOutcome::Direction {
                outcome: DirectionOutcome::Cancelled(XhttpVlessDirection::Uplink),
                completed_before_shutdown: true,
            }
        }
        other => other,
    }
}

fn resolve_lifecycle(
    first: WorkerOutcome,
    second: WorkerOutcome,
) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
    let first_cancelled = assess_worker(first)?;
    let second_cancelled = assess_worker(second)?;
    if first_cancelled || second_cancelled {
        Ok(XhttpVlessApplicationTermination::Cancelled)
    } else {
        Ok(XhttpVlessApplicationTermination::EndOfStream)
    }
}

fn finalize_lifecycle(
    first: WorkerOutcome,
    second: WorkerOutcome,
    close_error: Option<RealityH2ReliableDownlinkRegistryError>,
) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
    let termination = resolve_lifecycle(first, second)?;
    if close_error.as_ref().is_some_and(is_registry_cancellation) {
        return Ok(XhttpVlessApplicationTermination::Cancelled);
    }
    if termination == XhttpVlessApplicationTermination::EndOfStream
        && let Some(error) = close_error
    {
        return Err(XhttpVlessApplicationError::Close(error));
    }
    Ok(termination)
}

fn assess_worker(outcome: WorkerOutcome) -> Result<bool, XhttpVlessApplicationError> {
    match outcome {
        WorkerOutcome::Failed { phase, source, .. } => {
            Err(XhttpVlessApplicationError::Worker { phase, source })
        }
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::Failed { direction, source },
            completed_before_shutdown,
        } if completed_before_shutdown || !is_expected_after_shutdown(&source) => {
            Err(XhttpVlessApplicationError::Direction { direction, source })
        }
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::Cancelled(_),
            completed_before_shutdown,
        } => Ok(completed_before_shutdown),
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::End(_) | DirectionOutcome::Failed { .. },
            ..
        } => Ok(false),
    }
}

impl DirectionOutcome {
    const fn direction(&self) -> XhttpVlessDirection {
        match self {
            Self::End(direction) | Self::Cancelled(direction) | Self::Failed { direction, .. } => {
                *direction
            }
        }
    }
}

fn classify_direction_result(
    direction: XhttpVlessDirection,
    result: Result<(), XhttpVlessDirectionError>,
) -> DirectionOutcome {
    match result {
        Ok(()) => DirectionOutcome::End(direction),
        Err(source) if is_cancellation(&source) => DirectionOutcome::Cancelled(direction),
        Err(source) => DirectionOutcome::Failed { direction, source },
    }
}

fn is_registry_cancellation(error: &RealityH2ReliableDownlinkRegistryError) -> bool {
    matches!(
        error,
        RealityH2ReliableDownlinkRegistryError::Server(
            crate::RealityH2ReliableDownlinkServerError::Cancelled
        )
    )
}

fn is_cancellation(error: &XhttpVlessDirectionError) -> bool {
    match error {
        XhttpVlessDirectionError::Io(error) => error.kind() == io::ErrorKind::ConnectionAborted,
        XhttpVlessDirectionError::ReliableDownlink(
            RealityH2ReliableDownlinkRegistryError::Server(
                crate::RealityH2ReliableDownlinkServerError::Cancelled,
            ),
        ) => true,
        XhttpVlessDirectionError::ReliableDownlink(_) | XhttpVlessDirectionError::Vision(_) => {
            false
        }
    }
}

fn is_expected_after_shutdown(error: &XhttpVlessDirectionError) -> bool {
    match error {
        XhttpVlessDirectionError::Io(error) => matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::NotConnected
                | io::ErrorKind::UnexpectedEof
        ),
        XhttpVlessDirectionError::ReliableDownlink(
            RealityH2ReliableDownlinkRegistryError::ApplicationClosed
            | RealityH2ReliableDownlinkRegistryError::SessionNotFound
            | RealityH2ReliableDownlinkRegistryError::Server(
                crate::RealityH2ReliableDownlinkServerError::Cancelled
                | crate::RealityH2ReliableDownlinkServerError::ActorUnavailable,
            ),
        ) => true,
        XhttpVlessDirectionError::ReliableDownlink(_) | XhttpVlessDirectionError::Vision(_) => {
            false
        }
    }
}

fn run_uplink(
    mut application: VlessTransport<XhttpH2ApplicationSession>,
    mut target: &TcpStream,
    transform: UplinkTransform,
    shutdown_started: &AtomicBool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))] observation: &mut BridgeWorkerTrace,
) -> UplinkCompletion {
    let result = match transform {
        UplinkTransform::Plain => copy_uplink_plain(
            &mut application,
            &mut target,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            observation,
        ),
        UplinkTransform::Vision(transform) => {
            copy_uplink_vision(&mut application, &mut target, *transform)
        }
    };
    UplinkCompletion {
        application,
        completion: completed_direction(result, shutdown_started),
    }
}

fn run_legacy_uplink<R: Read + VisionDirectIo>(
    mut upload: R,
    mut target: &TcpStream,
    transform: UplinkTransform,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
    let mut observation = BridgeWorkerTrace::new(None);
    let result = match transform {
        UplinkTransform::Plain => copy_uplink_plain(
            &mut upload,
            &mut target,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            &mut observation,
        ),
        UplinkTransform::Vision(transform) => {
            copy_uplink_vision(&mut upload, &mut target, *transform)
        }
    }
    .and_then(|()| {
        target
            .shutdown(Shutdown::Write)
            .map_err(XhttpVlessDirectionError::Io)
    });
    completed_direction(result, shutdown_started)
}

fn read_slice(buffer: &[u8], read: usize) -> Result<&[u8], XhttpVlessDirectionError> {
    buffer.get(..read).ok_or_else(|| {
        XhttpVlessDirectionError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP relay read exceeded buffer length",
        ))
    })
}

fn copy_uplink_plain<R>(
    application: &mut R,
    target: &mut impl Write,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))] observation: &mut BridgeWorkerTrace,
) -> Result<(), XhttpVlessDirectionError>
where
    R: Read,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client")))]
        let read = application
            .read(&mut buffer)
            .map_err(XhttpVlessDirectionError::Io)?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        let read = {
            observation.point(
                BridgeEventKind::UplinkReadEntered,
                std::time::Instant::now(),
            );
            let invoked = std::time::Instant::now();
            let result = application.read(&mut buffer);
            let returned = std::time::Instant::now();
            observation.read_returned(
                BridgeEventKind::UplinkReadReturned,
                invoked,
                returned,
                &result,
            );
            result.map_err(XhttpVlessDirectionError::Io)?
        };
        if read == 0 {
            return Ok(());
        }
        let chunk = read_slice(&buffer, read)?;
        target
            .write_all(chunk)
            .map_err(XhttpVlessDirectionError::Io)?;
    }
}

fn copy_uplink_vision<R>(
    application: &mut R,
    target: &mut impl Write,
    mut transform: VisionUplink,
) -> Result<(), XhttpVlessDirectionError>
where
    R: Read + VisionDirectIo,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        while !transform.is_idle() {
            let written = target
                .write(transform.output())
                .map_err(XhttpVlessDirectionError::Io)?;
            if written == 0 {
                return Err(XhttpVlessDirectionError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Vision uplink target write returned zero",
                )));
            }
            transform
                .consume(written)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
        if transform.take_direct_transition() {
            application
                .enter_direct_read()
                .map_err(XhttpVlessDirectionError::Io)?;
        }
        if !transform.can_accept_input() {
            return Ok(());
        }
        let read = application
            .read(&mut buffer)
            .map_err(XhttpVlessDirectionError::Io)?;
        if read == 0 {
            transform
                .finish()
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        } else {
            let chunk = read_slice(&buffer, read)?;
            transform
                .push(chunk)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
    }
}

fn run_downlink(
    mut target: &TcpStream,
    mut downlink: VlessTransport<XhttpApplicationDownlinkWriter>,
    transform: DownlinkTransform,
    shutdown_started: &AtomicBool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))] observation: &mut BridgeWorkerTrace,
) -> DirectionCompletion {
    let result = match transform {
        DownlinkTransform::Plain => copy_downlink_plain(
            &mut target,
            &mut downlink,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            observation,
        ),
        DownlinkTransform::Vision(transform) => {
            copy_downlink_vision(&mut target, &mut downlink, *transform)
        }
    };
    completed_direction(result, shutdown_started)
}

fn run_legacy_downlink<W: Write + VisionDirectIo>(
    mut target: &TcpStream,
    mut downlink: W,
    transform: DownlinkTransform,
    control: &LegacySessionControl,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    let result = target
        .set_read_timeout(Some(LEGACY_DOWNLINK_READ_POLL_INTERVAL))
        .map_err(XhttpVlessDirectionError::Io)
        .and_then(|()| match transform {
            DownlinkTransform::Plain => {
                copy_legacy_downlink_plain(&mut target, &mut downlink, control)
            }
            DownlinkTransform::Vision(transform) => {
                copy_legacy_downlink_vision(&mut target, &mut downlink, *transform, control)
            }
        });
    if let Err(error) = &result {
        // A genuine target failure (not cancellation, not shutdown teardown)
        // error-terminates this legacy session. Mark it here, before the
        // downlink writer drop can close the response channel, so the
        // connection-side pumps reset the affected streams instead of the
        // graceful END_STREAM used for normal end-of-stream.
        if !is_cancellation(error) && !shutdown_started.load(Ordering::SeqCst) {
            control.mark_error_termination();
        }
    }
    completed_direction(result, shutdown_started)
}

fn copy_legacy_downlink_plain<W>(
    target: &mut impl Read,
    downlink: &mut W,
    control: &LegacySessionControl,
) -> Result<(), XhttpVlessDirectionError>
where
    W: Write,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        let read = read_legacy_target(target, &mut buffer, control)?;
        if read == 0 {
            return Ok(());
        }
        let chunk = read_slice(&buffer, read)?;
        downlink
            .write_all(chunk)
            .map_err(XhttpVlessDirectionError::Io)?;
    }
}

fn copy_legacy_downlink_vision<W>(
    target: &mut impl Read,
    downlink: &mut W,
    mut transform: VisionDownlink,
    control: &LegacySessionControl,
) -> Result<(), XhttpVlessDirectionError>
where
    W: Write + VisionDirectIo,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        if transform.is_idle() {
            let read = read_legacy_target(target, &mut buffer, control)?;
            if read == 0 {
                return Ok(());
            }
            let chunk = read_slice(&buffer, read)?;
            transform
                .start(chunk)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
        let output_len = transform.output().len();
        if let Err(error) = downlink.write_all(transform.output()) {
            transform.fail_pending_frame();
            return Err(XhttpVlessDirectionError::Io(error));
        }
        transform
            .consume(output_len)
            .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        if transform.take_direct_transition() {
            downlink.flush().map_err(XhttpVlessDirectionError::Io)?;
            downlink
                .enter_direct_write()
                .map_err(XhttpVlessDirectionError::Io)?;
        }
    }
}

fn read_legacy_target(
    target: &mut impl Read,
    buffer: &mut [u8],
    control: &LegacySessionControl,
) -> Result<usize, XhttpVlessDirectionError> {
    loop {
        match target.read(buffer) {
            Ok(read) => return Ok(read),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if control.is_cancelled() {
                    return Err(XhttpVlessDirectionError::Io(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "Legacy XHTTP downlink was cancelled",
                    )));
                }
            }
            Err(error) => return Err(XhttpVlessDirectionError::Io(error)),
        }
    }
}

fn copy_downlink_plain<W: Write>(
    target: &mut impl Read,
    downlink: &mut W,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))] observation: &mut BridgeWorkerTrace,
) -> Result<(), XhttpVlessDirectionError> {
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client")))]
        let read = target
            .read(&mut buffer)
            .map_err(XhttpVlessDirectionError::Io)?;
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
        let read = {
            observation.point(
                BridgeEventKind::DownlinkReadEntered,
                std::time::Instant::now(),
            );
            let invoked = std::time::Instant::now();
            let result = target.read(&mut buffer);
            let returned = std::time::Instant::now();
            observation.read_returned(
                BridgeEventKind::DownlinkReadReturned,
                invoked,
                returned,
                &result,
            );
            result.map_err(XhttpVlessDirectionError::Io)?
        };
        if read == 0 {
            return Ok(());
        }
        let chunk = read_slice(&buffer, read)?;
        downlink
            .write_all(chunk)
            .map_err(XhttpVlessDirectionError::Io)?;
    }
}

fn copy_downlink_vision<W: Write + VisionDirectIo>(
    target: &mut impl Read,
    downlink: &mut W,
    mut transform: VisionDownlink,
) -> Result<(), XhttpVlessDirectionError> {
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        if transform.is_idle() {
            let read = target
                .read(&mut buffer)
                .map_err(XhttpVlessDirectionError::Io)?;
            if read == 0 {
                return Ok(());
            }
            let chunk = read_slice(&buffer, read)?;
            transform
                .start(chunk)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
        let output_len = transform.output().len();
        if let Err(error) = downlink.write_all(transform.output()) {
            transform.fail_pending_frame();
            return Err(XhttpVlessDirectionError::Io(error));
        }
        transform
            .consume(output_len)
            .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        if transform.take_direct_transition() {
            downlink.flush().map_err(XhttpVlessDirectionError::Io)?;
            downlink
                .enter_direct_write()
                .map_err(XhttpVlessDirectionError::Io)?;
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_vless_direct_tests.rs"]
mod direct_tests;
