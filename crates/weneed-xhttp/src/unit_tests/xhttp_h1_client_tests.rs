// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::{XmuxPlan, parse_native_config_json};
use weneed_transport_core::{
    AmbiguousPacketFailure, PacketParent, PacketReady, PacketTerminalFailure,
};

use super::*;
use crate::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection, PlannedPacketHttpDriver,
    ResolvedPacketFetchHeaders,
};
use crate::xhttp_packet_up::{PacketRetryWait, PacketRetryWaitError, drive_packet_up};

enum ReadAction {
    Data(Vec<u8>),
    Eof,
    Error(io::Error),
    Interrupted,
    PollTimeoutOnce,
    PollTimeout,
    WaitUntilAbort,
}

enum WriteAction {
    AcceptAtMost(usize),
    Zero,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AbortGate {
    Open,
    Armed,
    Waiting,
    Released,
}

struct TestIoState {
    reads: VecDeque<ReadAction>,
    write_actions: VecDeque<WriteAction>,
    written: Vec<u8>,
    flushes: usize,
    aborts: usize,
    aborted: bool,
    abort_gate: AbortGate,
    read_started: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

struct TestIoShared {
    state: Mutex<TestIoState>,
    changed: Condvar,
}

#[derive(Clone)]
struct TestConnection {
    shared: Arc<TestIoShared>,
}

impl TestConnection {
    fn new(reads: impl IntoIterator<Item = ReadAction>) -> Self {
        Self {
            shared: Arc::new(TestIoShared {
                state: Mutex::new(TestIoState {
                    reads: reads.into_iter().collect(),
                    write_actions: VecDeque::new(),
                    written: Vec::new(),
                    flushes: 0,
                    aborts: 0,
                    aborted: false,
                    abort_gate: AbortGate::Open,
                    read_started: false,
                    read_timeout: None,
                    write_timeout: None,
                }),
                changed: Condvar::new(),
            }),
        }
    }

    fn with_write_actions(self, actions: impl IntoIterator<Item = WriteAction>) -> Self {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_actions = actions.into_iter().collect();
        self
    }

    fn with_blocking_abort(self) -> Self {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_gate = AbortGate::Armed;
        self
    }

    fn established(&self) -> H1EstablishedConnection<TestStream> {
        let stream = TestStream {
            shared: Arc::clone(&self.shared),
        };
        let abort_shared = Arc::clone(&self.shared);
        let abort = Arc::new(move || {
            let mut state = abort_shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.aborts = state.aborts.saturating_add(1);
            state.aborted = true;
            if state.abort_gate == AbortGate::Armed {
                state.abort_gate = AbortGate::Waiting;
            }
            abort_shared.changed.notify_all();
            while state.abort_gate == AbortGate::Waiting {
                state = abort_shared
                    .changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        });
        H1EstablishedConnection::new(stream, abort)
    }

    fn written(&self) -> Vec<u8> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .written
            .clone()
    }

    fn aborts(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .aborts
    }

    fn wait_for_read(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !state.read_started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "test stream never entered read");
            state = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    fn wait_for_abort(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !matches!(state.abort_gate, AbortGate::Waiting | AbortGate::Released) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "test abort never started");
            state = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    fn release_abort(&self) {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_gate = AbortGate::Released;
        self.shared.changed.notify_all();
    }
}

struct TestStream {
    shared: Arc<TestIoShared>,
}

impl Read for TestStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.read_started = true;
        self.shared.changed.notify_all();
        if state.aborted {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "test connection aborted",
            ));
        }
        match state.reads.pop_front().unwrap_or(ReadAction::Eof) {
            ReadAction::Data(bytes) => {
                let copied = output.len().min(bytes.len());
                output[..copied].copy_from_slice(&bytes[..copied]);
                if copied < bytes.len() {
                    state
                        .reads
                        .push_front(ReadAction::Data(bytes[copied..].to_vec()));
                }
                Ok(copied)
            }
            ReadAction::Eof => Ok(0),
            ReadAction::Error(error) => Err(error),
            ReadAction::Interrupted => Err(io::Error::from(io::ErrorKind::Interrupted)),
            ReadAction::PollTimeoutOnce => {
                let timeout = state.read_timeout.unwrap_or(IO_CANCELLATION_POLL);
                let (state, _) = self
                    .shared
                    .changed
                    .wait_timeout(state, timeout)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.aborted {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "test connection aborted",
                    ));
                }
                Err(io::Error::from(io::ErrorKind::TimedOut))
            }
            ReadAction::PollTimeout => {
                let timeout = state.read_timeout.unwrap_or(IO_CANCELLATION_POLL);
                let (mut state, _) = self
                    .shared
                    .changed
                    .wait_timeout(state, timeout)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.aborted {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "test connection aborted",
                    ));
                }
                state.reads.push_front(ReadAction::PollTimeout);
                Err(io::Error::from(io::ErrorKind::TimedOut))
            }
            ReadAction::WaitUntilAbort => {
                while !state.aborted {
                    state = self
                        .shared
                        .changed
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "test connection aborted",
                ))
            }
        }
    }
}

impl Write for TestStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.aborted {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "test connection aborted",
            ));
        }
        let accepted = match state.write_actions.pop_front() {
            Some(WriteAction::AcceptAtMost(limit)) => input.len().min(limit),
            Some(WriteAction::Zero) => return Ok(0),
            None => input.len(),
        };
        state.written.extend_from_slice(&input[..accepted]);
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.aborted {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "test connection aborted",
            ));
        }
        state.flushes = state.flushes.saturating_add(1);
        Ok(())
    }
}

impl H1ConnectionIo for TestStream {
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read_timeout = timeout;
        Ok(())
    }

    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_timeout = timeout;
        Ok(())
    }
}

#[derive(Clone)]
struct TestConnector {
    connections: Arc<Mutex<VecDeque<TestConnection>>>,
    connects: Arc<AtomicUsize>,
}

impl TestConnector {
    fn new(connections: impl IntoIterator<Item = TestConnection>) -> Self {
        Self {
            connections: Arc::new(Mutex::new(connections.into_iter().collect())),
            connects: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
}

impl H1PacketConnector for TestConnector {
    type Stream = TestStream;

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
        if Instant::now() >= deadline {
            return Err(H1ConnectError::TimedOut);
        }
        self.connects.fetch_add(1, Ordering::SeqCst);
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .map(|connection| connection.established())
            .ok_or_else(|| H1ConnectError::Io(io::Error::other("no scripted connection")))
    }
}

struct TestConnectGateState {
    entered: bool,
    released: bool,
}

struct TestConnectGate {
    state: Mutex<TestConnectGateState>,
    changed: Condvar,
}

#[derive(Clone)]
struct BlockingConnector {
    connection: TestConnection,
    gate: Arc<TestConnectGate>,
}

#[derive(Clone, Default)]
struct CancellationPollingConnector {
    entered: Arc<AtomicUsize>,
}

impl CancellationPollingConnector {
    fn wait_for_connect(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while self.entered.load(Ordering::Acquire) == 0 {
            assert!(
                Instant::now() < deadline,
                "test connector was never entered"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl H1PacketConnector for CancellationPollingConnector {
    type Stream = TestStream;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        self.entered.fetch_add(1, Ordering::Release);
        loop {
            if endpoint_cancellation.is_cancelled()
                || request_cancellation.is_some_and(CancellationToken::is_cancelled)
            {
                return Err(H1ConnectError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(H1ConnectError::TimedOut);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl BlockingConnector {
    fn new(connection: TestConnection) -> Self {
        Self {
            connection,
            gate: Arc::new(TestConnectGate {
                state: Mutex::new(TestConnectGateState {
                    entered: false,
                    released: false,
                }),
                changed: Condvar::new(),
            }),
        }
    }

    fn wait_for_connect(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !state.entered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "test connector was never entered");
            state = self
                .gate
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    fn release(&self) {
        self.gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .released = true;
        self.gate.changed.notify_all();
    }
}

impl H1PacketConnector for BlockingConnector {
    type Stream = TestStream;

    fn connect(
        &self,
        _deadline: Instant,
        _endpoint_cancellation: &CancellationToken,
        _request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entered = true;
        self.gate.changed.notify_all();
        while !state.released {
            state = self
                .gate
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        Ok(self.connection.established())
    }
}

#[derive(Clone, Copy)]
struct PanickingConnector;

impl H1PacketConnector for PanickingConnector {
    type Stream = TestStream;

    fn connect(
        &self,
        _deadline: Instant,
        _endpoint_cancellation: &CancellationToken,
        _request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        panic!("scripted connector panic")
    }
}

fn policy(limit: usize, drain_timeout: Duration) -> H1PacketPoolPolicy {
    H1PacketPoolPolicy::new(
        Some(limit),
        Duration::from_secs(1),
        Duration::from_secs(30),
        Duration::from_mins(1),
        drain_timeout,
        Duration::from_secs(1),
        H1CodecLimits::default(),
    )
    .unwrap()
}

fn prepared(response_timeout: Duration) -> H1PreparedPacketRequest {
    let headers = [H1Header::new("X-Test", b"one".to_vec()).unwrap()];
    let encoded = encode_h1_request(
        H1RequestToEncode::new("POST", "/packet", "example.com", &headers, b"abc"),
        H1CodecLimits::default(),
    )
    .unwrap();
    H1PreparedPacketRequest {
        encoded,
        method: "POST".to_owned(),
        write_timeout: Duration::from_secs(1),
        response_timeout,
    }
}

fn physical(connection: &TestConnection) -> H1PhysicalConnection<TestStream> {
    let established = connection.established();
    H1PhysicalConnection {
        id: 1,
        generation: 1,
        stream: established.stream,
        abort: established.abort,
        born: Instant::now(),
        last_used: Instant::now(),
        read_buffer: Vec::new(),
    }
}

fn execute(
    connection: &mut H1PhysicalConnection<TestStream>,
    prepared: &H1PreparedPacketRequest,
    endpoint: &CancellationToken,
    request: Option<&CancellationToken>,
) -> H1ExchangeExecution {
    let request = request.cloned().map(XhttpRequestCancellation::single);
    let pool = CancellationToken::new();
    execute_packet_exchange(
        connection,
        prepared,
        H1CancellationContext {
            endpoint,
            pool: &pool,
            request: request.as_ref(),
        },
        None,
        H1CodecLimits::default(),
    )
}

struct FixedRandom;

impl PacketRequestRandom for FixedRandom {
    fn sample_inclusive(&mut self, from: i32, _to: i32) -> Result<i32, PacketRequestRandomError> {
        Ok(from)
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

struct NoRetryWait;

impl PacketRetryWait for NoRetryWait {
    fn wait(&mut self, _delay: Duration) -> Result<(), PacketRetryWaitError> {
        Ok(())
    }
}

#[test]
fn policy_is_bounded_and_rejects_every_zero_budget() {
    let defaults = H1PacketPoolPolicy::default();
    assert_eq!(defaults.connection_limit(), AUTOMATIC_CONNECTION_LIMIT);
    assert_eq!(defaults.drain_timeout(), DEFAULT_DRAIN_TIMEOUT);

    let valid = policy(1, Duration::from_secs(1));
    assert_eq!(valid.connection_limit(), 1);
    assert_eq!(
        H1PacketPoolPolicy::new(
            Some(0),
            valid.acquire_timeout(),
            valid.idle_timeout(),
            valid.max_lifetime(),
            valid.drain_timeout(),
            valid.shutdown_report_threshold(),
            valid.codec(),
        ),
        Err(H1PacketPoolPolicyError::ZeroConnections)
    );
    assert_eq!(
        H1PacketPoolPolicy::new(
            Some(AUTOMATIC_CONNECTION_LIMIT + 1),
            valid.acquire_timeout(),
            valid.idle_timeout(),
            valid.max_lifetime(),
            valid.drain_timeout(),
            valid.shutdown_report_threshold(),
            valid.codec(),
        ),
        Err(H1PacketPoolPolicyError::ConnectionLimitTooLarge(
            AUTOMATIC_CONNECTION_LIMIT + 1
        ))
    );
    assert_eq!(
        H1PacketPoolPolicy::new(
            Some(1),
            valid.acquire_timeout(),
            valid.idle_timeout(),
            valid.max_lifetime(),
            Duration::ZERO,
            valid.shutdown_report_threshold(),
            valid.codec(),
        ),
        Err(H1PacketPoolPolicyError::ZeroDrainTimeout)
    );
}

#[test]
fn xmux_mapping_pins_the_physical_pool_at_six_across_topologies() {
    // Automatic: no XMUX topology fields at all.
    let automatic = XmuxPlan::default();
    assert_eq!(
        h1_physical_connection_limit_for_xmux(&automatic),
        AUTOMATIC_CONNECTION_LIMIT
    );
    assert_eq!(
        H1PacketPoolPolicy::for_xmux(&automatic),
        H1PacketPoolPolicy::default()
    );

    // Explicit and boundary topologies: the physical H1 pool mapping stays pinned
    // at AUTOMATIC_CONNECTION_LIMIT regardless of the XHTTP XMUX configuration.
    for transport_settings in [
        r#"{"httpVersion":"h1","xmux":{"maxEntries":4}}"#,
        r#"{"httpVersion":"h1","xmux":{"maxConnectionsPerEntry":6}}"#,
        r#"{"httpVersion":"h2","xmux":{"maxConnections":4}}"#,
        r#"{"httpVersion":"h2","xmux":{"maxConnections":0}}"#,
        r#"{"httpVersion":"h2","xmux":{"maxConnections":1}}"#,
        r#"{"httpVersion":"h2","xmux":{"maxConnections":64}}"#,
        r#"{"httpVersion":"h2","xmux":{"scaleUpStreams":8}}"#,
        r#"{"httpVersion":"h2","xmux":{"scaleUpStreams":{"min":16,"max":32},"maxConnections":3}}"#,
    ] {
        let core = parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "proxy",
                    "protocol": "vless",
                    "server": {{"address": "example.com", "port": 80}},
                    "settings": {{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}},
                    "transport": {{"type": "xhttp", "settings": {transport_settings}}},
                    "security": {{"type": "none"}}
                }}],
                "route": {{"final": "proxy"}}
            }}"#
        ))
        .unwrap();
        let plan = core.outbounds()[0].stream().unwrap().xhttp().unwrap().xmux();
        assert_eq!(
            h1_physical_connection_limit_for_xmux(plan),
            AUTOMATIC_CONNECTION_LIMIT,
            "topology {transport_settings} must keep the fixed physical pool"
        );
        assert_eq!(
            H1PacketPoolPolicy::for_xmux(plan).connection_limit(),
            AUTOMATIC_CONNECTION_LIMIT,
            "topology {transport_settings} must keep the fixed physical pool"
        );
    }

    // Operator-explicit narrowing stays available through `new`.
    let defaults = H1PacketPoolPolicy::default();
    let narrowed = H1PacketPoolPolicy::new(
        Some(3),
        defaults.acquire_timeout(),
        defaults.idle_timeout(),
        defaults.max_lifetime(),
        defaults.drain_timeout(),
        defaults.shutdown_report_threshold(),
        defaults.codec(),
    )
    .unwrap();
    assert_eq!(narrowed.connection_limit(), 3);
}

#[test]
fn content_length_response_drains_for_reuse() {
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    let scripted = TestConnection::new([ReadAction::Data(wire.to_vec())])
        .with_write_actions([WriteAction::AcceptAtMost(7)]);
    let mut connection = physical(&scripted);
    let endpoint = CancellationToken::new();
    let request = prepared(Duration::from_secs(1));
    let result = execute(&mut connection, &request, &endpoint, None);

    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Response { status: 200 }
    );
    assert!(result.reusable);
    assert_eq!(result.failure, None);
    assert_eq!(result.read, wire.len());
    assert_eq!(connection.read_buffer, [] as [u8; 0]);
    assert_eq!(scripted.written(), request.encoded.bytes());
}

#[test]
fn chunked_response_survives_fragmentation_and_interrupted_read() {
    let chunked = TestConnection::new([
        ReadAction::Data(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nte".to_vec(),
        ),
        ReadAction::Interrupted,
        ReadAction::Data(b"st\r\n0\r\nX-End: yes\r\n\r\n".to_vec()),
    ]);
    let mut connection = physical(&chunked);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Response { status: 200 }
    );
    assert!(result.reusable);
    assert_eq!(connection.read_buffer, [] as [u8; 0]);
}

#[test]
fn informational_and_no_body_responses_are_incremental() {
    let scripted = TestConnection::new([
        ReadAction::Data(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
        ReadAction::Interrupted,
        ReadAction::Data(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()),
    ]);
    let mut connection = physical(&scripted);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Response { status: 204 }
    );
    assert!(result.reusable);
}

#[test]
fn delayed_response_within_budget_preserves_exact_status() {
    let delayed = TestConnection::new([
        ReadAction::PollTimeoutOnce,
        ReadAction::Data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
    ]);
    let mut connection = physical(&delayed);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );

    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Response { status: 200 }
    );
    assert!(result.reusable);
    assert_eq!(result.failure, None);
}

#[test]
fn close_delimited_and_unexpected_bytes_are_never_reused() {
    let close_delimited = TestConnection::new([
        ReadAction::Data(b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec()),
        ReadAction::Eof,
    ]);
    let mut connection = physical(&close_delimited);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert!(!result.reusable);
    assert_eq!(result.failure, None);

    let extra = TestConnection::new([ReadAction::Data(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nextra".to_vec(),
    )]);
    let mut connection = physical(&extra);
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert!(!result.reusable);
    assert_eq!(result.failure, Some(H1ClientFailureKind::UnexpectedBytes));
}

#[test]
fn malformed_head_and_zero_write_are_committed_ambiguities() {
    let malformed = TestConnection::new([ReadAction::Data(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )]);
    let mut connection = physical(&malformed);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::Transport)
    );
    assert_eq!(
        result.failure,
        Some(H1ClientFailureKind::Framing(
            H1CodecError::RepeatedContentLength
        ))
    );

    let zero = TestConnection::new([]).with_write_actions([WriteAction::Zero]);
    let mut connection = physical(&zero);
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert_eq!(result.written, 0);
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
    );
}

#[test]
fn early_close_after_ack_preserves_response_but_retires_parent() {
    let scripted = TestConnection::new([
        ReadAction::Data(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx".to_vec()),
        ReadAction::Eof,
    ]);
    let mut connection = physical(&scripted);
    let endpoint = CancellationToken::new();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        None,
    );
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Response { status: 200 }
    );
    assert!(!result.reusable);
    assert_eq!(result.failure, Some(H1ClientFailureKind::EarlyClose));
}

#[test]
fn response_deadline_and_request_cancellation_are_distinct() {
    let timeout = TestConnection::new([ReadAction::PollTimeout]);
    let mut connection = physical(&timeout);
    let endpoint = CancellationToken::new();
    let deadline = execute(
        &mut connection,
        &prepared(Duration::from_millis(5)),
        &endpoint,
        None,
    );
    assert_eq!(
        deadline.outcome,
        PacketCommittedOutcome::Ambiguous(AmbiguousPacketFailure::WriteOrResponseTimeout)
    );
    assert_eq!(deadline.failure, Some(H1ClientFailureKind::Deadline));

    let cancelled = TestConnection::new([ReadAction::PollTimeout]);
    let mut connection = physical(&cancelled);
    let request_cancellation = CancellationToken::new();
    request_cancellation.cancel();
    let result = execute(
        &mut connection,
        &prepared(Duration::from_secs(1)),
        &endpoint,
        Some(&request_cancellation),
    );
    assert_eq!(
        result.outcome,
        PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
    );
    assert_eq!(result.written, 0);
}

#[test]
fn staged_exchange_writes_only_on_commit_and_reuses_clean_connection() {
    let first = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let second = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let connection = TestConnection::new([
        ReadAction::Data(first.to_vec()),
        ReadAction::Data(second.to_vec()),
    ]);
    let connector = TestConnector::new([connection.clone()]);
    let mut pool = H1PacketParentPool::new(
        connector.clone(),
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );

    let lease = pool.acquire(PacketParent::Existing).unwrap();
    let exchange = H1PacketParentExchange {
        lease,
        prepared: prepared(Duration::from_secs(1)),
    };
    assert_eq!(connection.written(), [] as [u8; 0]);
    assert!(matches!(
        exchange.commit(),
        PacketCommittedOutcome::Response { status: 200, .. }
    ));

    let lease = pool.acquire(PacketParent::Existing).unwrap();
    let exchange = H1PacketParentExchange {
        lease,
        prepared: prepared(Duration::from_secs(1)),
    };
    assert!(matches!(
        exchange.commit(),
        PacketCommittedOutcome::Response { status: 200, .. }
    ));
    let snapshot = pool.snapshot();
    assert_eq!(connector.connects(), 1);
    assert_eq!(snapshot.reuses(), 1);
    assert_eq!(snapshot.requests(), 2);
    assert_eq!(snapshot.responses(), 2);
    assert_eq!(snapshot.live_requests(), 0);
    assert_eq!(snapshot.idle_connections(), 1);

    let report = pool.shutdown();
    assert_eq!(report.snapshot().lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(report.snapshot().live_pools(), 0);
    assert_eq!(report.snapshot().live_connections(), 0);
    assert_eq!(report.snapshot().live_workers(), 0);
}

#[test]
fn planned_packet_pipeline_materializes_and_commits_real_h1_request() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let connection = TestConnection::new([ReadAction::Data(response.to_vec())]);
    let connector = TestConnector::new([connection.clone()]);
    let pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::Http, "example.com").unwrap();
    let headers = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("X-Resolved", b"yes".to_vec()).unwrap(),
    ])
    .unwrap();
    let core = parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "proxy",
                "protocol": "vless",
                "server": {"address": "example.com", "port": 80},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "transport": {
                    "type": "xhttp",
                    "settings": {"mode": "packet-up", "padding": {"bytes": 1}}
                },
                "security": {"type": "none"}
            }],
            "route": {"final": "proxy"}
        }"#,
    )
    .unwrap();
    let plan = core.outbounds()[0].stream().unwrap().xhttp().unwrap();
    let template =
        PacketRequestTemplate::from_xhttp(plan, PacketUpSelection::Explicit, endpoint, headers)
            .unwrap();
    let mut driver = PlannedPacketHttpDriver::new(template, "session", FixedRandom, pool);
    let packet = PacketReady::new(7, b"payload".to_vec()).unwrap();

    let delivery = drive_packet_up(packet, &mut driver, &mut NoRetryWait).unwrap();
    assert_eq!(delivery.sequence(), 7);
    let wire = connection.written();
    assert!(wire.starts_with(b"POST "));
    assert!(
        wire.windows(b" HTTP/1.1\r\n".len())
            .any(|part| part == b" HTTP/1.1\r\n")
    );
    assert!(
        wire.windows(b"Host: example.com\r\n".len())
            .any(|part| part == b"Host: example.com\r\n")
    );
    assert!(
        wire.windows(b"X-Resolved: yes\r\n".len())
            .any(|part| part == b"X-Resolved: yes\r\n")
    );
    assert!(wire.ends_with(b"payload"));
    assert_eq!(driver.pool().snapshot().responses(), 1);
    assert_eq!(driver.pool().shutdown().snapshot().live_connections(), 0);
}

#[test]
fn fresh_requirement_retires_idle_parent_before_connecting() {
    let first = TestConnection::new([]);
    let second = TestConnection::new([]);
    let connector = TestConnector::new([first.clone(), second.clone()]);
    let mut pool = H1PacketParentPool::new(
        connector.clone(),
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );

    let first_lease = pool.acquire(PacketParent::Existing).unwrap();
    let first_id = first_lease.id;
    drop(first_lease);
    let second_lease = pool.acquire(PacketParent::Fresh).unwrap();
    assert_ne!(second_lease.id, first_id);
    assert_eq!(connector.connects(), 2);
    assert_eq!(first.aborts(), 1);
    drop(second_lease);
    let report = pool.shutdown();
    assert_eq!(report.snapshot().live_connections(), 0);
}

#[test]
fn saturated_waiter_cancels_without_disturbing_existing_lease() {
    let connection = TestConnection::new([]);
    let connector = TestConnector::new([connection.clone()]);
    let mut owner = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let lease = owner.acquire(PacketParent::Existing).unwrap();
    let waiter_pool = owner.clone();
    let request_cancellation = CancellationToken::new();
    let waiter_cancellation = request_cancellation.clone();
    let waiter = thread::spawn(move || {
        waiter_pool.acquire_with_context(
            PacketParent::Existing,
            waiter_cancellation,
            Some(Instant::now() + Duration::from_secs(1)),
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while owner.snapshot().queued_waiters() == 0 {
        assert!(Instant::now() < wait_deadline, "waiter was not queued");
        thread::yield_now();
    }
    request_cancellation.cancel();
    assert!(matches!(
        waiter.join().unwrap(),
        Err(PacketPreflightFailure::Cancelled)
    ));
    assert_eq!(connection.aborts(), 0);
    assert_eq!(owner.snapshot().leased_connections(), 1);
    drop(lease);
    assert_eq!(owner.shutdown().snapshot().live_connections(), 0);
}

#[test]
fn linked_request_authorities_cancel_an_inflight_connect() {
    let connector = CancellationPollingConnector::default();
    let endpoint_cancellation = CancellationToken::new();
    let pool = H1PacketParentPool::new(
        connector.clone(),
        endpoint_cancellation.clone(),
        policy(1, Duration::from_secs(1)),
    );
    let request_cancellation = CancellationToken::new();
    let session_cancellation = CancellationToken::new();
    let acquiring_pool = pool.clone();
    let acquiring_request = request_cancellation.clone();
    let acquiring_session = session_cancellation.clone();
    let started = Instant::now();
    let acquiring = thread::spawn(move || {
        acquiring_pool.acquire_with_cancellations(
            PacketParent::Fresh,
            XhttpRequestCancellation::from_tokens([acquiring_request, acquiring_session]),
            Some(Instant::now() + Duration::from_secs(1)),
        )
    });

    connector.wait_for_connect();
    session_cancellation.cancel();
    assert!(matches!(
        acquiring.join().unwrap(),
        Err(PacketPreflightFailure::Cancelled)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(!endpoint_cancellation.is_cancelled());
    assert!(!request_cancellation.is_cancelled());
    assert_eq!(pool.shutdown().snapshot().live_connections(), 0);
    assert!(!endpoint_cancellation.is_cancelled());
}

#[test]
fn upstream_endpoint_authority_cancels_an_inflight_connect() {
    let connector = CancellationPollingConnector::default();
    let endpoint_cancellation = CancellationToken::new();
    let pool = H1PacketParentPool::new(
        connector.clone(),
        endpoint_cancellation.clone(),
        policy(1, Duration::from_secs(1)),
    );
    let acquiring_pool = pool.clone();
    let started = Instant::now();
    let acquiring = thread::spawn(move || {
        acquiring_pool.acquire_with_context(
            PacketParent::Fresh,
            CancellationToken::new(),
            Some(Instant::now() + Duration::from_secs(1)),
        )
    });

    connector.wait_for_connect();
    endpoint_cancellation.cancel();
    assert!(matches!(
        acquiring.join().unwrap(),
        Err(PacketPreflightFailure::Cancelled)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(pool.shutdown().snapshot().live_connections(), 0);
}

#[test]
fn streaming_body_outlives_its_establishment_deadline() {
    let connection = TestConnection::new([
        ReadAction::Data(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec()),
        ReadAction::Data(b"body".to_vec()),
    ]);
    let connector = TestConnector::new([connection]);
    let pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let request = http::Request::builder()
        .method("GET")
        .uri("http://example.com/down")
        .version(http::Version::HTTP_11)
        .body(())
        .unwrap();
    let establishment_deadline = Instant::now() + Duration::from_millis(50);
    let pending = pool
        .stage_streaming_request_with_cancellations(
            PacketParent::Fresh,
            &request,
            XhttpRequestCancellation::from_tokens([
                CancellationToken::new(),
                CancellationToken::new(),
            ]),
            Duration::from_secs(1),
            Some(establishment_deadline),
        )
        .unwrap();
    let mut body = pending.wait().unwrap().into_body();
    while Instant::now() <= establishment_deadline {
        thread::sleep(Duration::from_millis(1));
    }

    let mut output = [0_u8; 4];
    body.read_exact(&mut output).unwrap();
    assert_eq!(&output, b"body");
    assert_eq!(body.read(&mut [0_u8; 1]).unwrap(), 0);
    assert_eq!(pool.shutdown().snapshot().live_connections(), 0);
}

#[test]
fn streaming_close_delimited_body_preserves_the_transport_error() {
    const RAW_OS_ERROR: i32 = 12_345;
    let expected = io::Error::from_raw_os_error(RAW_OS_ERROR);
    let expected_kind = expected.kind();
    let expected_message = expected.to_string();
    let connection = TestConnection::new([
        ReadAction::Data(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody".to_vec()),
        ReadAction::Error(expected),
    ]);
    let connector = TestConnector::new([connection]);
    let pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let request = http::Request::builder()
        .method("GET")
        .uri("http://example.com/down")
        .version(http::Version::HTTP_11)
        .body(())
        .unwrap();
    let pending = pool
        .stage_streaming_request(
            PacketParent::Fresh,
            &request,
            CancellationToken::new(),
            Duration::from_secs(1),
        )
        .unwrap();
    let mut body = pending.wait().unwrap().into_body();

    let mut output = [0_u8; 4];
    body.read_exact(&mut output).unwrap();
    assert_eq!(&output, b"body");
    let error = body.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(error.kind(), expected_kind);
    assert_eq!(error.raw_os_error(), Some(RAW_OS_ERROR));
    assert_eq!(error.to_string(), expected_message);
    assert_eq!(pool.shutdown().snapshot().live_connections(), 0);
}

#[test]
fn idle_and_max_lifetime_expiry_retire_without_a_reaper() {
    let first = TestConnection::new([]);
    let second = TestConnection::new([]);
    let third = TestConnection::new([]);
    let connector = TestConnector::new([first.clone(), second.clone(), third]);
    let mut pool = H1PacketParentPool::new(
        connector.clone(),
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );

    let lease = pool.acquire(PacketParent::Existing).unwrap();
    drop(lease);
    {
        let mut state = pool.inner.lock_state();
        state.idle.front_mut().unwrap().last_used =
            Instant::now().checked_sub(Duration::from_mins(1)).unwrap();
    }
    let mut lifetime_lease = pool.acquire(PacketParent::Existing).unwrap();
    assert_eq!(first.aborts(), 1);
    lifetime_lease.connection.as_mut().unwrap().born =
        Instant::now().checked_sub(Duration::from_mins(2)).unwrap();
    drop(lifetime_lease);
    assert_eq!(second.aborts(), 1);

    let lease = pool.acquire(PacketParent::Existing).unwrap();
    assert_eq!(connector.connects(), 3);
    drop(lease);
    assert_eq!(pool.shutdown().snapshot().live_connections(), 0);
}

#[test]
fn connector_panic_reclaims_reserved_slot() {
    let mut pool = H1PacketParentPool::new(
        PanickingConnector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = pool.acquire(PacketParent::Existing);
    }));
    assert!(result.is_err());
    assert_eq!(pool.snapshot().connecting(), 0);
    let report = pool.shutdown();
    assert_eq!(report.snapshot().lifecycle(), H1PacketPoolLifecycle::Closed);
}

#[test]
fn shutdown_escalates_then_joins_blocked_request_to_terminal_zero() {
    let connection = TestConnection::new([ReadAction::WaitUntilAbort]);
    let connector = TestConnector::new([connection.clone()]);
    let mut owner = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_millis(10)),
    );
    let lease = owner.acquire(PacketParent::Existing).unwrap();
    let exchange = H1PacketParentExchange {
        lease,
        prepared: prepared(Duration::from_secs(5)),
    };
    let worker = thread::spawn(move || exchange.commit());
    connection.wait_for_read();

    let report = owner.shutdown();
    assert_eq!(
        worker.join().unwrap(),
        PacketCommittedOutcome::Terminal(PacketTerminalFailure::Cancelled)
    );
    assert!(connection.aborts() >= 1);
    let terminal = report.snapshot();
    assert_eq!(terminal.lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(terminal.live_pools(), 0);
    assert_eq!(terminal.live_connections(), 0);
    assert_eq!(terminal.idle_connections(), 0);
    assert_eq!(terminal.leased_connections(), 0);
    assert_eq!(terminal.connecting(), 0);
    assert_eq!(terminal.queued_waiters(), 0);
    assert_eq!(terminal.live_requests(), 0);
    assert_eq!(terminal.live_workers(), 0);
}

#[test]
fn closed_state_waits_for_physical_abort_completion() {
    let connection = TestConnection::new([]).with_blocking_abort();
    let connector = TestConnector::new([connection.clone()]);
    let mut pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let lease = pool.acquire(PacketParent::Existing).unwrap();
    drop(lease);

    let draining_pool = pool.clone();
    let draining = thread::spawn(move || draining_pool.begin_draining());
    connection.wait_for_abort();
    let during_close = pool.snapshot();
    assert_eq!(during_close.lifecycle(), H1PacketPoolLifecycle::Draining);
    assert_eq!(during_close.closing_connections(), 1);
    assert_eq!(during_close.live_connections(), 1);

    connection.release_abort();
    draining.join().unwrap();
    let closed = pool.snapshot();
    assert_eq!(closed.lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(closed.closing_connections(), 0);
    assert_eq!(closed.live_connections(), 0);
}

#[test]
fn draining_generation_keeps_connect_slot_until_rejected_stream_is_closed() {
    let connection = TestConnection::new([]).with_blocking_abort();
    let connector = BlockingConnector::new(connection.clone());
    let pool = H1PacketParentPool::new(
        connector.clone(),
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let mut acquiring_pool = pool.clone();
    let acquiring = thread::spawn(move || acquiring_pool.acquire(PacketParent::Existing));
    connector.wait_for_connect();
    assert_eq!(pool.snapshot().connecting(), 1);

    pool.begin_draining();
    assert_eq!(pool.snapshot().lifecycle(), H1PacketPoolLifecycle::Draining);
    connector.release();
    connection.wait_for_abort();
    let rejecting = pool.snapshot();
    assert_eq!(rejecting.lifecycle(), H1PacketPoolLifecycle::Draining);
    assert_eq!(rejecting.connecting(), 1);

    connection.release_abort();
    assert!(matches!(
        acquiring.join().unwrap(),
        Err(PacketPreflightFailure::Unavailable)
    ));
    let closed = pool.snapshot();
    assert_eq!(closed.lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(closed.connecting(), 0);
    assert_eq!(closed.live_connections(), 0);
}

#[test]
fn draining_pool_rejects_new_work_and_closes_idle_connections() {
    let connection = TestConnection::new([]);
    let connector = TestConnector::new([connection.clone()]);
    let mut pool = H1PacketParentPool::new(
        connector,
        CancellationToken::new(),
        policy(1, Duration::from_secs(1)),
    );
    let lease = pool.acquire(PacketParent::Existing).unwrap();
    drop(lease);
    pool.begin_draining();
    assert_eq!(pool.snapshot().lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(connection.aborts(), 1);
    assert!(matches!(
        pool.acquire(PacketParent::Existing),
        Err(PacketPreflightFailure::Unavailable)
    ));
    assert_eq!(
        pool.snapshot().last_failure(),
        Some(H1ClientFailureKind::PoolClosed)
    );
}
