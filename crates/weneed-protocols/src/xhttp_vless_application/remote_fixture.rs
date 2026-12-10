// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit zero-payload SOCKS-cancellation fixture observation.
//! This module is absent unless the SOCKS prototype feature is enabled. No
//! ordinary service entry point calls it and the observer owns no live socket.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
use super::BridgeWorkerTrace;
use super::{
    AddressSelector, ApplicationRelayGuard, Arc, AtomicBool, Dialer, FirstCompletion, Handle,
    Ordering, PreparedVlessConnection, Read, RealityH2ReliableDownlinkRegistryError, Resolver,
    ServerTcpTarget, Shutdown, TcpStream, UplinkCompletion, VlessBodyMode, VlessTcpService, Write,
    XhttpApplicationDownlinkWriter, XhttpApplicationDuplex, XhttpH1VlessApplication,
    XhttpH1VlessApplicationInner, XhttpH2ApplicationDownlink, XhttpVlessApplicationError,
    XhttpVlessApplicationTermination, XhttpVlessDirection, XhttpVlessDirectionError,
    completed_direction, copy_downlink_plain, copy_uplink_plain, finalize_lifecycle,
    finish_application_establishment, io, prepare_vless_dispatch, split_uplink_completion,
    worker_outcome,
};

const EVENT_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1RemoteFixtureDirection {
    Uplink,
    Downlink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1RemoteFixtureOperation {
    ApplicationRead,
    TargetWrite,
    TargetRead,
    ApplicationWrite,
    ApplicationAbort,
    TargetShutdownBoth,
    OriginalTargetShutdownBoth,
    ApplicationClose,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1RemoteFixtureValue {
    Entered,
    Bytes(usize),
    Returned,
    Io {
        kind: io::ErrorKind,
        raw_os_error: Option<i32>,
    },
    RegistryServerCancelled,
    RegistryOther,
}

#[derive(Clone, Debug)]
pub struct H1RemoteFixtureEvent {
    pub source_sequence: u64,
    pub at: Instant,
    pub operation_id: u64,
    pub operation: H1RemoteFixtureOperation,
    pub value: H1RemoteFixtureValue,
    pub stop_receipt: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1RemoteFixtureStop {
    pub nonce: String,
    pub protocol_session_id: String,
    pub proof_id: String,
    pub tcp_client: SocketAddr,
    pub tcp_server: SocketAddr,
    pub receipt_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1RemoteFixtureTerminal {
    EndOfStream,
    Cancelled,
    Blocked,
    Error,
}

#[derive(Clone, Debug)]
pub struct H1RemoteFixtureSnapshot {
    pub protocol_session_id: String,
    pub tcp_client: Option<SocketAddr>,
    pub tcp_server: Option<SocketAddr>,
    pub same_target_handle: bool,
    pub target_handle_identity: Option<usize>,
    pub stop: Option<H1RemoteFixtureStop>,
    pub stop_invoked: Option<Instant>,
    pub stop_returned: Option<Instant>,
    pub affected_operations: Vec<u64>,
    pub events: Vec<H1RemoteFixtureEvent>,
    pub events_dropped: usize,
    pub active_operations: usize,
    pub application_read_bytes: usize,
    pub target_write_bytes: usize,
    pub target_read_bytes: usize,
    pub application_write_bytes: usize,
    pub io_errors: usize,
    pub application_abort_calls: usize,
    pub target_shutdown_calls: usize,
    pub target_shutdown_errors: usize,
    pub stop_failures: usize,
    pub original_shutdown_calls: usize,
    pub original_shutdown_errors: usize,
    pub original_completion_operation_id: Option<u64>,
    pub close_errors: usize,
    pub unsupported_close_errors: usize,
    pub terminal: Option<H1RemoteFixtureTerminal>,
    pub terminal_at: Option<Instant>,
    pub workers_joined: bool,
}

struct State {
    snapshot: H1RemoteFixtureSnapshot,
    next_sequence: u64,
    next_operation: u64,
    active: BTreeMap<u64, H1RemoteFixtureOperation>,
}

/// Only numbers, copied identities and the explicit fixture notification are
/// retained. The service's local owners retain the application and socket.
#[derive(Clone)]
pub struct H1RemoteFixtureObservation {
    state: Arc<Mutex<State>>,
    stop: crate::CancellationToken,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl H1RemoteFixtureObservation {
    /// Creates a bounded observer for one actual protocol session.
    ///
    /// # Errors
    /// Returns an error for an empty or oversized session identity.
    pub fn new(protocol_session_id: String) -> io::Result<Self> {
        if protocol_session_id.is_empty() || protocol_session_id.len() > 256 {
            return Err(invalid(
                "remote fixture requires one bounded actual protocol identity",
            ));
        }
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                snapshot: H1RemoteFixtureSnapshot {
                    protocol_session_id,
                    tcp_client: None,
                    tcp_server: None,
                    same_target_handle: false,
                    target_handle_identity: None,
                    stop: None,
                    stop_invoked: None,
                    stop_returned: None,
                    affected_operations: Vec::new(),
                    events: Vec::new(),
                    events_dropped: 0,
                    active_operations: 0,
                    application_read_bytes: 0,
                    target_write_bytes: 0,
                    target_read_bytes: 0,
                    application_write_bytes: 0,
                    io_errors: 0,
                    application_abort_calls: 0,
                    target_shutdown_calls: 0,
                    target_shutdown_errors: 0,
                    stop_failures: 0,
                    original_shutdown_calls: 0,
                    original_shutdown_errors: 0,
                    original_completion_operation_id: None,
                    close_errors: 0,
                    unsupported_close_errors: 0,
                    terminal: None,
                    terminal_at: None,
                    workers_joined: false,
                },
                next_sequence: 0,
                next_operation: 0,
                active: BTreeMap::new(),
            })),
            stop: crate::CancellationToken::new(),
        })
    }

    pub fn snapshot(&self) -> H1RemoteFixtureSnapshot {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .clone()
    }

    /// The caller must independently validate local ACK/session/Core completion
    /// before supplying this capability. This API cannot read sampler evidence.
    ///
    /// # Errors
    /// Rejects mismatched identities, repeated commands, prior hard failures,
    /// missing target ownership evidence, and nonzero application payload.
    pub fn request_stop(&self, ticket: H1RemoteFixtureStop) -> io::Result<()> {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let s = &mut state.snapshot;
            if ticket.receipt_sequence == 0
                || ticket.nonce.is_empty()
                || ticket.nonce.len() > 128
                || ticket.proof_id.len() != 64
                || !ticket.proof_id.bytes().all(|byte| byte.is_ascii_hexdigit())
                || s.protocol_session_id != ticket.protocol_session_id
                || s.tcp_client != Some(ticket.tcp_client)
                || s.tcp_server != Some(ticket.tcp_server)
                || !s.same_target_handle
                || s.stop.is_some()
                || s.io_errors != 0
                || s.events_dropped != 0
                || s.terminal == Some(H1RemoteFixtureTerminal::Error)
                || s.application_read_bytes != 0
                || s.target_write_bytes != 0
            {
                return Err(invalid(
                    "remote stop identity, binding, proof or prior outcome is invalid",
                ));
            }
            s.stop = Some(ticket);
        }
        self.stop.cancel();
        Ok(())
    }

    fn bind(
        &self,
        session: &str,
        target: &Arc<ServerTcpTarget<TcpStream>>,
        uplink: &Arc<ServerTcpTarget<TcpStream>>,
        shutdown: &Arc<ServerTcpTarget<TcpStream>>,
    ) -> io::Result<()> {
        let local = target.local_addr()?;
        let peer = target.peer_addr()?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = &mut state.snapshot;
        if s.protocol_session_id != session
            || s.tcp_client.is_some()
            || !Arc::ptr_eq(target, uplink)
            || !Arc::ptr_eq(target, shutdown)
        {
            return Err(invalid(
                "remote fixture lost the original target handle or session",
            ));
        }
        s.tcp_client = Some(local);
        s.tcp_server = Some(peer);
        s.same_target_handle = true;
        // Identity of the same Arc allocation used by original read/write/stop;
        // not ownership and not an OS-handle count.
        s.target_handle_identity = Some(Arc::as_ptr(target) as usize);
        Ok(())
    }

    fn event(
        state: &mut State,
        operation_id: u64,
        operation: H1RemoteFixtureOperation,
        value: H1RemoteFixtureValue,
    ) {
        state.next_sequence += 1;
        let event = H1RemoteFixtureEvent {
            source_sequence: state.next_sequence,
            at: Instant::now(),
            operation_id,
            operation,
            value,
            stop_receipt: state.snapshot.stop_invoked.and_then(|_| {
                state
                    .snapshot
                    .stop
                    .as_ref()
                    .map(|stop| stop.receipt_sequence)
            }),
        };
        if state.snapshot.events.len() < EVENT_LIMIT {
            state.snapshot.events.push(event);
        } else {
            state.snapshot.events_dropped += 1;
        }
    }

    fn entered(&self, operation: H1RemoteFixtureOperation) -> u64 {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.next_operation += 1;
        let id = state.next_operation;
        state.active.insert(id, operation);
        state.snapshot.active_operations = state.active.len();
        Self::event(&mut state, id, operation, H1RemoteFixtureValue::Entered);
        id
    }

    fn returned(&self, id: u64, operation: H1RemoteFixtureOperation, result: &io::Result<usize>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active.remove(&id) != Some(operation) {
            state.snapshot.events_dropped += 1;
        }
        state.snapshot.active_operations = state.active.len();
        let value = match result {
            Ok(bytes) => {
                match operation {
                    H1RemoteFixtureOperation::ApplicationRead => {
                        state.snapshot.application_read_bytes += bytes;
                    }
                    H1RemoteFixtureOperation::TargetWrite => {
                        state.snapshot.target_write_bytes += bytes;
                    }
                    H1RemoteFixtureOperation::TargetRead => {
                        state.snapshot.target_read_bytes += bytes;
                    }
                    H1RemoteFixtureOperation::ApplicationWrite => {
                        state.snapshot.application_write_bytes += bytes;
                    }
                    _ => {
                        state.snapshot.events_dropped += 1;
                    }
                }
                H1RemoteFixtureValue::Bytes(*bytes)
            }
            Err(error) => {
                // No raw io::ErrorKind, including ConnectionAborted, is excused.
                state.snapshot.io_errors += 1;
                H1RemoteFixtureValue::Io {
                    kind: error.kind(),
                    raw_os_error: error.raw_os_error(),
                }
            }
        };
        Self::event(&mut state, id, operation, value);
    }

    fn invoke_stop(
        &self,
        control: &XhttpH2ApplicationDownlink,
        target: &TcpStream,
        shutdown: &AtomicBool,
    ) -> io::Result<()> {
        let prior_invalid = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prior_invalid = state.snapshot.stop.is_none()
                || state.snapshot.stop_invoked.is_some()
                || state.snapshot.io_errors != 0;
            state.snapshot.affected_operations = state.active.keys().copied().collect();
            state.snapshot.stop_invoked = Some(Instant::now());
            state.snapshot.application_abort_calls += 1;
            Self::event(
                &mut state,
                0,
                H1RemoteFixtureOperation::ApplicationAbort,
                H1RemoteFixtureValue::Entered,
            );
            prior_invalid
        };
        shutdown.store(true, Ordering::SeqCst);
        // Exact generation-safe existing local retirement, no new remote Close.
        control.abort_application();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::event(
                &mut state,
                0,
                H1RemoteFixtureOperation::ApplicationAbort,
                H1RemoteFixtureValue::Returned,
            );
            state.snapshot.target_shutdown_calls += 1;
            Self::event(
                &mut state,
                0,
                H1RemoteFixtureOperation::TargetShutdownBoth,
                H1RemoteFixtureValue::Entered,
            );
        }
        let result = target.shutdown(Shutdown::Both);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = match &result {
            Ok(()) => H1RemoteFixtureValue::Returned,
            Err(error) => {
                state.snapshot.target_shutdown_errors += 1;
                H1RemoteFixtureValue::Io {
                    kind: error.kind(),
                    raw_os_error: error.raw_os_error(),
                }
            }
        };
        Self::event(
            &mut state,
            0,
            H1RemoteFixtureOperation::TargetShutdownBoth,
            value,
        );
        state.snapshot.stop_returned = Some(Instant::now());
        if prior_invalid {
            Err(invalid(
                "remote stop raced a prior hard failure; cleanup executed but qualification must fail",
            ))
        } else {
            result
        }
    }

    fn stop_failed(&self, error: &io::Error) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.stop_failures += 1;
        Self::event(
            &mut state,
            0,
            H1RemoteFixtureOperation::TargetShutdownBoth,
            H1RemoteFixtureValue::Io {
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
            },
        );
    }

    fn original_shutdown(
        &self,
        direction: XhttpVlessDirection,
        target: &TcpStream,
        shutdown: &AtomicBool,
    ) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let read = match direction {
                XhttpVlessDirection::Uplink => H1RemoteFixtureOperation::ApplicationRead,
                XhttpVlessDirection::Downlink => H1RemoteFixtureOperation::TargetRead,
            };
            state.snapshot.original_completion_operation_id = state
                .snapshot
                .events
                .iter()
                .rev()
                .find(|event| {
                    event.operation == read && event.value == H1RemoteFixtureValue::Bytes(0)
                })
                .map(|event| event.operation_id);
            state.snapshot.original_shutdown_calls += 1;
            Self::event(
                &mut state,
                0,
                H1RemoteFixtureOperation::OriginalTargetShutdownBoth,
                H1RemoteFixtureValue::Entered,
            );
        }
        shutdown.store(true, Ordering::SeqCst);
        let result = target.shutdown(Shutdown::Both);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = match result {
            Ok(()) => H1RemoteFixtureValue::Returned,
            Err(error) => {
                state.snapshot.original_shutdown_errors += 1;
                H1RemoteFixtureValue::Io {
                    kind: error.kind(),
                    raw_os_error: error.raw_os_error(),
                }
            }
        };
        Self::event(
            &mut state,
            0,
            H1RemoteFixtureOperation::OriginalTargetShutdownBoth,
            value,
        );
    }

    fn close_returned(&self, error: Option<&RealityH2ReliableDownlinkRegistryError>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = match error {
            None => H1RemoteFixtureValue::Returned,
            Some(RealityH2ReliableDownlinkRegistryError::Server(
                crate::RealityH2ReliableDownlinkServerError::Cancelled,
            )) if state.snapshot.stop_invoked.is_some() => {
                state.snapshot.close_errors += 1;
                H1RemoteFixtureValue::RegistryServerCancelled
            }
            Some(_) => {
                state.snapshot.close_errors += 1;
                state.snapshot.unsupported_close_errors += 1;
                H1RemoteFixtureValue::RegistryOther
            }
        };
        Self::event(
            &mut state,
            0,
            H1RemoteFixtureOperation::ApplicationClose,
            value,
        );
    }

    fn finished(
        &self,
        result: &Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError>,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.terminal = Some(match result {
            Ok(XhttpVlessApplicationTermination::EndOfStream) => {
                H1RemoteFixtureTerminal::EndOfStream
            }
            Ok(XhttpVlessApplicationTermination::Cancelled) => H1RemoteFixtureTerminal::Cancelled,
            Ok(XhttpVlessApplicationTermination::Blocked) => H1RemoteFixtureTerminal::Blocked,
            Err(_) => H1RemoteFixtureTerminal::Error,
        });
        state.snapshot.terminal_at = Some(Instant::now());
        state.snapshot.workers_joined = true;
    }
}

impl H1RemoteFixtureSnapshot {
    /// Exact zero-payload plain fixture scope. This does not classify arbitrary
    /// application errors and does not prove the sampler's local completion.
    #[must_use]
    pub fn qualified(&self, banner_bytes: usize) -> bool {
        self.same_target_handle
            && self.tcp_client.is_some()
            && self.tcp_server.is_some()
            && self.application_read_bytes == 0
            && self.target_write_bytes == 0
            && self.target_read_bytes == banner_bytes
            && self.application_write_bytes == banner_bytes
            && self.io_errors == 0
            && self.events_dropped == 0
            && self.active_operations == 0
            && self.target_shutdown_errors == 0
            && self.stop_failures == 0
            && self.original_shutdown_errors == 0
            && self.unsupported_close_errors == 0
            && self.workers_joined
            && matches!(
                self.terminal,
                Some(H1RemoteFixtureTerminal::EndOfStream | H1RemoteFixtureTerminal::Cancelled)
            )
            && match (&self.stop, self.stop_invoked) {
                (Some(_), Some(_)) => {
                    self.stop_returned.is_some()
                        && self.application_abort_calls == 1
                        && self.target_shutdown_calls == 1
                }
                (Some(_), None) => {
                    self.terminal == Some(H1RemoteFixtureTerminal::EndOfStream)
                        && self.close_errors == 0
                        && self.original_shutdown_calls == 1
                        && self.original_completion_operation_id.is_some()
                }
                _ => false,
            }
    }
}

struct ObservedRead<'a, R> {
    inner: &'a mut R,
    observation: &'a H1RemoteFixtureObservation,
    operation: H1RemoteFixtureOperation,
}
impl<R: Read> Read for ObservedRead<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let id = self.observation.entered(self.operation);
        let result = self.inner.read(output);
        self.observation.returned(id, self.operation, &result);
        result
    }
}
struct ObservedWrite<'a, W> {
    inner: &'a mut W,
    observation: &'a H1RemoteFixtureObservation,
    operation: H1RemoteFixtureOperation,
}
impl<W: Write> Write for ObservedWrite<'_, W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let id = self.observation.entered(self.operation);
        let result = self.inner.write(input);
        self.observation.returned(id, self.operation, &result);
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver + 'static,
    D: Dialer<Connection = TcpStream> + 'static,
    S: AddressSelector + 'static,
{
    /// Explicit diagnostic-only default bridge. Ordinary H1 methods never call
    /// this method. It accepts reliable plain bodies and records raw outcomes.
    /// The caller supplies the fresh per-application observer, never a shared
    /// global observer, and keeps this future until both original workers join.
    ///
    /// # Errors
    /// Returns actual establishment, relay, close or join failures, and rejects
    /// applications outside the reliable H1 plain-body diagnostic scope.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the single diagnostic application's exact worker and shutdown ownership together"
    )]
    pub async fn handle_xhttp_h1_application_remote_fixture(
        self: Arc<Self>,
        application: XhttpH1VlessApplication,
        observation: H1RemoteFixtureObservation,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        let XhttpH1VlessApplicationInner::Reliable(application) = application.into_inner() else {
            return Err(XhttpVlessApplicationError::Direction {
                direction: XhttpVlessDirection::Uplink,
                source: XhttpVlessDirectionError::Io(invalid(
                    "remote fixture requires reliable H1",
                )),
            });
        };
        let session = application.session_id().to_owned();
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
        observation
            .bind(&session, &target, &target_uplink, &target_shutdown)
            .map_err(|error| XhttpVlessApplicationError::Direction {
                direction: XhttpVlessDirection::Uplink,
                source: XhttpVlessDirectionError::Io(error),
            })?;
        relay_guard.attach_target(Arc::clone(&target_shutdown));
        if !matches!(established.body_mode(), VlessBodyMode::Plain) {
            return Err(XhttpVlessApplicationError::Direction {
                direction: XhttpVlessDirection::Uplink,
                source: XhttpVlessDirectionError::Io(invalid("remote fixture requires plain body")),
            });
        }
        let (mut application, mut downlink_writer, _downlink) =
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
        let up_observation = observation.clone();
        let up_shutdown = Arc::clone(&shutdown_started);
        let mut uplink = tokio::task::spawn_blocking(move || {
            let mut target: &TcpStream = target_uplink.as_ref();
            let mut reader = ObservedRead {
                inner: &mut application,
                observation: &up_observation,
                operation: H1RemoteFixtureOperation::ApplicationRead,
            };
            let mut writer = ObservedWrite {
                inner: &mut target,
                observation: &up_observation,
                operation: H1RemoteFixtureOperation::TargetWrite,
            };
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            let mut trace = BridgeWorkerTrace::new(None);
            let result = copy_uplink_plain(
                &mut reader,
                &mut writer,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
                &mut trace,
            );
            UplinkCompletion {
                application,
                completion: completed_direction(result, &up_shutdown),
            }
        });
        let down_observation = observation.clone();
        let down_shutdown = Arc::clone(&shutdown_started);
        let mut downlink = tokio::task::spawn_blocking(move || {
            let mut target: &TcpStream = target.as_ref();
            let mut reader = ObservedRead {
                inner: &mut target,
                observation: &down_observation,
                operation: H1RemoteFixtureOperation::TargetRead,
            };
            let mut writer = ObservedWrite {
                inner: &mut downlink_writer,
                observation: &down_observation,
                operation: H1RemoteFixtureOperation::ApplicationWrite,
            };
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
            let mut trace = BridgeWorkerTrace::new(None);
            let result = copy_downlink_plain(
                &mut reader,
                &mut writer,
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h1-async-client"))]
                &mut trace,
            );
            completed_direction(result, &down_shutdown)
        });
        let mut remotely_stopped = false;
        let first = tokio::select! {
            biased;
            result = &mut uplink => FirstCompletion::Uplink(Box::new(result)),
            result = &mut downlink => FirstCompletion::Downlink(result),
            () = observation.stop.cancelled() => {
                remotely_stopped = true;
                if let Err(error) = observation.invoke_stop(&control, target_shutdown.as_ref(), &shutdown_started) {
                    observation.stop_failed(&error);
                }
                // Even a failed stop remains a failure, but the same owned
                // workers still join. No detach or replacement service.
                tokio::select! {
                    result = &mut uplink => FirstCompletion::Uplink(Box::new(result)),
                    result = &mut downlink => FirstCompletion::Downlink(result),
                }
            }
        };
        if !remotely_stopped {
            let direction = match &first {
                FirstCompletion::Uplink(_) => XhttpVlessDirection::Uplink,
                FirstCompletion::Downlink(_) => XhttpVlessDirection::Downlink,
            };
            observation.original_shutdown(direction, target_shutdown.as_ref(), &shutdown_started);
        }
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
        observation.close_returned(close_error.as_ref());
        let second_outcome = match first_outcome.direction() {
            XhttpVlessDirection::Uplink => {
                worker_outcome(XhttpVlessDirection::Downlink, "downlink", downlink.await)
            }
            XhttpVlessDirection::Downlink => {
                let (outcome, owner) = split_uplink_completion(uplink.await);
                if let Some(owner) = owner {
                    let closed = owner.close().await;
                    observation.close_returned(closed.as_ref().err());
                    if let Err(error) = closed
                        && close_error.is_none()
                    {
                        close_error = Some(error);
                    }
                }
                outcome
            }
        };
        relay_guard.disarm();
        let result = finalize_lifecycle(first_outcome, second_outcome, close_error);
        observation.finished(&result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound_synthetic() -> H1RemoteFixtureObservation {
        let observation = H1RemoteFixtureObservation::new("synthetic-session".to_owned()).unwrap();
        let mut state = observation.state.lock().unwrap();
        state.snapshot.tcp_client = Some("127.0.0.1:41001".parse().unwrap());
        state.snapshot.tcp_server = Some("127.0.0.1:41002".parse().unwrap());
        state.snapshot.same_target_handle = true;
        state.snapshot.target_handle_identity = Some(1);
        drop(state);
        observation
    }

    fn ticket() -> H1RemoteFixtureStop {
        H1RemoteFixtureStop {
            nonce: "synthetic-nonce".to_owned(),
            protocol_session_id: "synthetic-session".to_owned(),
            proof_id: "A".repeat(64),
            tcp_client: "127.0.0.1:41001".parse().unwrap(),
            tcp_server: "127.0.0.1:41002".parse().unwrap(),
            receipt_sequence: 7,
        }
    }

    #[test]
    fn remote_fixture_synthetic_stop_rejects_early_identity_tuple_and_bad_proof() {
        let early = H1RemoteFixtureObservation::new("synthetic-session".to_owned()).unwrap();
        assert!(early.request_stop(ticket()).is_err());
        assert!(!early.stop.is_cancelled());
        for mutate in 0..3 {
            let observation = bound_synthetic();
            let mut stop = ticket();
            match mutate {
                0 => stop.protocol_session_id = "wrong-session".to_owned(),
                1 => stop.tcp_server = "127.0.0.1:41003".parse().unwrap(),
                _ => stop.proof_id = "missing-proof".to_owned(),
            }
            assert!(observation.request_stop(stop).is_err());
            assert!(!observation.stop.is_cancelled());
            assert!(observation.snapshot().stop.is_none());
        }
    }

    #[test]
    fn remote_fixture_synthetic_stop_does_not_excuse_prior_or_late_io_and_timeout() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::TimedOut,
        ] {
            let before = bound_synthetic();
            let id = before.entered(H1RemoteFixtureOperation::ApplicationRead);
            before.returned(
                id,
                H1RemoteFixtureOperation::ApplicationRead,
                &Err(io::Error::new(kind, "synthetic original I/O failure")),
            );
            assert!(before.request_stop(ticket()).is_err());
            assert_eq!(before.snapshot().io_errors, 1);
            let after = bound_synthetic();
            after.request_stop(ticket()).unwrap();
            let id = after.entered(H1RemoteFixtureOperation::TargetRead);
            after.returned(
                id,
                H1RemoteFixtureOperation::TargetRead,
                &Err(io::Error::new(kind, "synthetic failure after command")),
            );
            after.finished(&Ok(XhttpVlessApplicationTermination::Cancelled));
            assert!(!after.snapshot().qualified(8));
        }
    }

    #[test]
    fn remote_fixture_synthetic_classifier_requires_zero_payload_exact_cleanup_and_join() {
        let observation = bound_synthetic();
        observation.request_stop(ticket()).unwrap();
        {
            let mut state = observation.state.lock().unwrap();
            // Constructed classifier input only: no actual stop/I/O was run.
            let s = &mut state.snapshot;
            s.stop_invoked = Some(Instant::now());
            s.stop_returned = Some(Instant::now());
            s.application_abort_calls = 1;
            s.target_shutdown_calls = 1;
            s.target_read_bytes = 8;
            s.application_write_bytes = 8;
        }
        observation.finished(&Ok(XhttpVlessApplicationTermination::EndOfStream));
        let original = observation.snapshot();
        assert!(original.qualified(8));
        for mutate in 0..5 {
            let mut changed = original.clone();
            match mutate {
                0 => changed.application_read_bytes = 1,
                1 => changed.workers_joined = false,
                2 => changed.active_operations = 1,
                3 => changed.unsupported_close_errors = 1,
                _ => changed.stop_failures = 1,
            }
            assert!(!changed.qualified(8));
        }
    }
}
