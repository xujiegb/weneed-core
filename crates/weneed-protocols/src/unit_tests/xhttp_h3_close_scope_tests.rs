// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Close completion scope on two independent sessions on one actual QUIC.
//!
//! The completion gate delays publication of a real transport completion. It
//! does not drop packets or claim that an already observed QUIC ACK was lost.

use std::{
    collections::VecDeque,
    fmt::Debug,
    future::Future,
    io::Read as _,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Buf as _, Bytes};
use http::{HeaderMap, Request, StatusCode};
use weneed_h3_transport::{
    client::{H3ClientConnection, H3Response, recv_full_body},
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, immediate_rebind},
    error::H3Error,
    h3, h3_quinn,
    task_runtime::{LiveCounts, LiveGuard, Snapshot, TrackedRuntime},
    tls,
};
use weneed_transport_core::downlink::{DownlinkFrame, DownlinkFrameDecoder, DownlinkFrameType};

use super::{Harness, SERVER_NAME};
use crate::{XhttpH2ApplicationDownlink, XhttpH2ApplicationSession};

const PROBE: Duration = Duration::from_secs(2);
const EXERCISE_BUDGET: Duration = Duration::from_secs(40);
const RELIABLE: &str = "x-xhttp-reliable-downlink";
const ACK: &str = "x-xhttp-reliable-downlink-ack";
const ACK_ONLY: &str = "x-xhttp-reliable-downlink-ack-only";
const CLOSE: &str = "x-xhttp-reliable-downlink-close";
const FENCING: &str = "x-xhttp-reliable-downlink-fencing";
const ATTEMPT: &str = "x-xhttp-reliable-downlink-attempt";
const ACK_APPLIED: &str = "x-xhttp-reliable-downlink-ack-applied";
const SESSION_A: &str = "close-scope-a";
const SESSION_B: &str = "close-scope-b";

type ResponseStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn probe<F, T, E>(stage: &str, future: F) -> Result<T, String>
where
    F: Future<Output = Result<T, E>>,
    E: Debug,
{
    tokio::time::timeout(PROBE, future)
        .await
        .map_err(|_| format!("{stage}: fixture probe exceeded {PROBE:?}"))?
        .map_err(|error| format!("{stage}: {error:?}"))
}

fn require(condition: bool, detail: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(detail.into())
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn reliable_get(
    harness: &Harness,
    session: &str,
    ack: Option<u64>,
    attempt: Option<u64>,
) -> Result<Request<()>, String> {
    let mut builder = Request::get(harness.absolute(&format!("/xhttp/{session}")))
        .header(RELIABLE, "1")
        .header(FENCING, "1");
    if let Some(ack) = ack {
        builder = builder.header(ACK, ack.to_string());
    }
    if let Some(attempt) = attempt {
        builder = builder.header(ATTEMPT, attempt.to_string());
    }
    builder.body(()).map_err(|error| error.to_string())
}

fn control_get(
    harness: &Harness,
    session: &str,
    kind: &'static str,
    offset: u64,
) -> Result<Request<()>, String> {
    Request::get(harness.absolute(&format!("/xhttp/{session}")))
        .header(RELIABLE, "1")
        .header(kind, "1")
        .header(ACK, offset.to_string())
        .body(())
        .map_err(|error| error.to_string())
}

/// Owns both the real wire stream and an incremental decoder. A resumed body
/// starts at its requested offset, while `delivered` is the client application
/// transcript shared across body generations.
struct Downlink {
    stream: ResponseStream,
    decoder: DownlinkFrameDecoder,
    frames: VecDeque<DownlinkFrame>,
    next_offset: u64,
    stream_id: u64,
    _guard: LiveGuard,
}

impl Downlink {
    async fn open(
        client: &H3ClientConnection,
        counts: &Arc<LiveCounts>,
        request: Request<()>,
        resume_offset: u64,
        produced: u64,
        attempt: Option<u64>,
    ) -> Result<Self, String> {
        let guard = LiveCounts::guard(&counts.requests);
        let mut sender = client.send_request_handle();
        let mut stream = probe("downlink HEADERS", sender.send_request(request)).await?;
        probe("downlink request FIN", stream.finish()).await?;
        let response = probe("downlink response HEADERS", stream.recv_response()).await?;
        require(
            response.status() == StatusCode::OK,
            format!("downlink status: {}", response.status()),
        )?;
        require(
            header(response.headers(), RELIABLE) == Some("1"),
            "missing reliable echo",
        )?;
        require(
            header(response.headers(), FENCING) == Some("1"),
            "missing fencing echo",
        )?;
        let expected_attempt = attempt.map(|value| value.to_string());
        require(
            header(response.headers(), ATTEMPT) == expected_attempt.as_deref(),
            format!("wrong attempt echo: {:?}", response.headers()),
        )?;
        if attempt.is_some() {
            require(
                header(response.headers(), ACK_APPLIED) == Some(resume_offset.to_string().as_str()),
                format!("wrong resume ACK applied: {:?}", response.headers()),
            )?;
        }
        let stream_id = stream.id().into_inner();
        let mut downlink = Self {
            stream,
            decoder: DownlinkFrameDecoder::new(),
            frames: VecDeque::new(),
            next_offset: resume_offset,
            stream_id,
            _guard: guard,
        };
        let hello = downlink.frame().await?;
        require(
            hello.kind() == DownlinkFrameType::Hello
                && hello.value() == produced
                && hello.payload().is_empty(),
            format!("unexpected reliable Hello: {hello:?}"),
        )?;
        Ok(downlink)
    }

    async fn frame(&mut self) -> Result<DownlinkFrame, String> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Ok(frame);
            }
            let mut bytes = probe("reliable frame DATA", self.stream.recv_data())
                .await?
                .ok_or("reliable body ended without the expected frame")?;
            let bytes = bytes.copy_to_bytes(bytes.remaining());
            let mut consumed = 0;
            while consumed < bytes.len() {
                let decoded = self
                    .decoder
                    .push(&bytes[consumed..])
                    .map_err(|error| format!("reliable decoder: {error:?}"))?;
                require(decoded.consumed() > 0, "reliable decoder made no progress")?;
                consumed += decoded.consumed();
                if let Some(frame) = decoded.into_frame() {
                    self.frames.push_back(frame);
                }
            }
        }
    }

    async fn receive(&mut self, expected: &[u8], delivered: &mut Vec<u8>) -> Result<(), String> {
        let mut received = Vec::new();
        while received.len() < expected.len() {
            let frame = self.frame().await?;
            if matches!(
                frame.kind(),
                DownlinkFrameType::Ping | DownlinkFrameType::Pong | DownlinkFrameType::Pad
            ) {
                continue;
            }
            require(
                frame.kind() == DownlinkFrameType::Data && frame.value() == self.next_offset,
                format!(
                    "reliable offset/order mismatch: {frame:?}, expected {}",
                    self.next_offset
                ),
            )?;
            self.next_offset +=
                u64::try_from(frame.payload().len()).map_err(|error| error.to_string())?;
            received.extend_from_slice(frame.payload());
        }
        require(
            received == expected,
            format!("downlink payload mismatch: {received:?}"),
        )?;
        delivered.extend_from_slice(&received);
        Ok(())
    }

    fn cancel(&mut self) {
        self.stream
            .stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
}

/// This is the actual application handoff, used as the target sink. HTTP ACK
/// receipt is checked separately from these bytes read through the product's
/// ordered packet reader.
struct Target {
    application: Option<XhttpH2ApplicationSession>,
    writer: XhttpH2ApplicationDownlink,
    received: Vec<u8>,
    pending_read: Option<tokio::task::JoinHandle<TargetRead>>,
}

type TargetRead = (XhttpH2ApplicationSession, Result<Vec<u8>, String>);

impl Target {
    async fn take(harness: &Harness, expected_session: &str) -> Result<Self, String> {
        let application = probe("application handoff", async {
            loop {
                if let Some(application) = harness
                    .server
                    .take_ready_application()
                    .map_err(|error| format!("{error:?}"))?
                {
                    return Ok::<_, String>(application);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await?;
        require(
            application.session_id() == expected_session,
            format!("wrong target session: {}", application.session_id()),
        )?;
        let writer = application.downlink();
        Ok(Self {
            application: Some(application),
            writer,
            received: Vec::new(),
            pending_read: None,
        })
    }

    async fn receive(&mut self, expected: &[u8]) -> Result<(), String> {
        let mut application = self
            .application
            .take()
            .ok_or("target reader was already retired")?;
        let length = expected.len();
        self.pending_read = Some(tokio::task::spawn_blocking(move || {
            let mut bytes = vec![0; length];
            let read = application
                .read_exact(&mut bytes)
                .map_err(|error| format!("{error:?}"));
            (application, read.map(|()| bytes))
        }));
        let task = self
            .pending_read
            .as_mut()
            .ok_or("target task was not retained")?;
        let result = if let Ok(result) = tokio::time::timeout(PROBE, task).await {
            self.pending_read = None;
            result.map_err(|error| format!("target reader join: {error:?}"))?
        } else {
            // Retire the exact generation to wake its owned blocking read,
            // then join it before reporting this probe failure.
            let closed = self.writer.close_application().await;
            let task = self
                .pending_read
                .as_mut()
                .ok_or("target task ownership lost")?;
            let joined = probe("target reader after local retirement", task).await?;
            self.pending_read = None;
            self.application = Some(joined.0);
            return Err(format!(
                "target read timed out; generation close={closed:?}; read={:?}",
                joined.1
            ));
        };
        self.application = Some(result.0);
        let received = result.1?;
        require(
            received == expected,
            format!("target payload mismatch: {received:?}"),
        )?;
        self.received.extend_from_slice(&received);
        Ok(())
    }

    async fn close(&mut self) -> Result<(), String> {
        if self.pending_read.is_some() {
            // The whole-exercise timeout can interrupt `receive` at any await.
            // Its task remains here and is woken/joined through its own target.
            let closed = self.writer.close_application().await;
            let task = self
                .pending_read
                .as_mut()
                .ok_or("target task ownership lost during close")?;
            let joined = probe("target pending read cleanup", task).await?;
            self.pending_read = None;
            self.application = Some(joined.0);
            closed.map_err(|error| format!("target pending read retirement: {error:?}"))?;
        }
        match self.application.take() {
            Some(application) => probe("target application close", application.close()).await,
            None => Ok(()),
        }
    }
}

struct LogicalSession {
    id: &'static str,
    target: Target,
    downlink: Option<Downlink>,
    delivered: Vec<u8>,
}

impl LogicalSession {
    async fn open(
        harness: &Harness,
        client: &H3ClientConnection,
        counts: &Arc<LiveCounts>,
        id: &'static str,
    ) -> Result<Self, String> {
        let downlink = Downlink::open(
            client,
            counts,
            reliable_get(harness, id, None, None)?,
            0,
            0,
            None,
        )
        .await?;
        let target = Target::take(harness, id).await?;
        Ok(Self {
            id,
            target,
            downlink: Some(downlink),
            delivered: Vec::new(),
        })
    }

    async fn exchange(
        &mut self,
        harness: &Harness,
        client: &H3ClientConnection,
        counts: &Arc<LiveCounts>,
        sequence: u64,
        phase: &str,
    ) -> Result<(), String> {
        let uplink = format!("{}:up:{sequence}:{phase}|", self.id).into_bytes();
        let downlink = format!("{}:down:{sequence}:{phase}|", self.id).into_bytes();
        let request = Request::post(harness.absolute(&format!("/xhttp/{}/{sequence}", self.id)))
            .body(())
            .map_err(|error| error.to_string())?;
        let response =
            finite_exchange(client, counts, request, Bytes::from(uplink.clone())).await?;
        require(
            response.status == StatusCode::OK,
            format!("packet {sequence} status: {}", response.status),
        )?;
        require(
            header(&response.headers, "x-xhttp-packet-ack") == Some(sequence.to_string().as_str()),
            format!("packet {sequence} missed exact ACK"),
        )?;
        self.target.receive(&uplink).await?;
        probe(
            "target downlink write",
            self.target.writer.write(Bytes::from(downlink.clone())),
        )
        .await?;
        self.downlink
            .as_mut()
            .ok_or("missing active downlink")?
            .receive(&downlink, &mut self.delivered)
            .await?;
        eprintln!(
            "H3_CLOSE_SCOPE_EXCHANGE|session={}|phase={phase}|sequence={sequence}|client_quic={}|target_bytes={}|delivered_bytes={}",
            self.id,
            client.connection().stable_id(),
            self.target.received.len(),
            self.delivered.len()
        );
        Ok(())
    }

    async fn close(&mut self) -> Result<(), String> {
        if let Some(mut downlink) = self.downlink.take() {
            downlink.cancel();
        }
        self.target.close().await
    }
}

async fn finite_exchange(
    client: &H3ClientConnection,
    counts: &Arc<LiveCounts>,
    request: Request<()>,
    body: Bytes,
) -> Result<H3Response, String> {
    let _guard = LiveCounts::guard(&counts.requests);
    let mut sender = client.send_request_handle();
    let mut stream = probe("finite request HEADERS", sender.send_request(request)).await?;
    if !body.is_empty() {
        probe("finite request DATA", stream.send_data(body)).await?;
    }
    probe("finite request FIN", stream.finish()).await?;
    let response = probe("finite response HEADERS", stream.recv_response()).await?;
    let body = probe("finite response body/FIN", recv_full_body(&mut stream)).await?;
    require(
        body.is_empty(),
        "finite control/packet response had a nonempty body",
    )?;
    Ok(H3Response {
        status: response.status(),
        headers: response.headers().clone(),
        body,
    })
}

#[derive(Debug)]
struct CleanupEvidence {
    applications: Vec<Result<(), String>>,
    drivers: Vec<Result<(), String>>,
    endpoint: Result<SocketAddr, String>,
    rebind: Result<(), String>,
    transport: Snapshot,
}

struct ClientFixture {
    owner: Option<H3EndpointOwner>,
    counts: Arc<LiveCounts>,
    local_address: SocketAddr,
    clients: Vec<H3ClientConnection>,
    sessions: Vec<LogicalSession>,
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    NormalClose,
    CloseCompletionTimeout,
    ConnectionLoss,
}

#[derive(Debug)]
struct CaseEvidence {
    result: Result<(), String>,
    target_transcripts: Vec<(&'static str, Vec<u8>)>,
    delivered_transcripts: Vec<(&'static str, Vec<u8>)>,
    cleanup: CleanupEvidence,
}

#[test]
fn normal_close_keeps_same_quic_sessions_exact() {
    run_test(Scenario::NormalClose);
}

#[test]
fn close_completion_timeout_keeps_same_quic_session_usable() {
    run_test(Scenario::CloseCompletionTimeout);
}

#[test]
fn connection_loss_recovers_same_logical_session_without_duplicate_data() {
    run_test(Scenario::ConnectionLoss);
}

#[allow(
    clippy::too_many_lines,
    reason = "Assertions deliberately follow both owned endpoint terminal attempts"
)]
fn run_test(scenario: Scenario) {
    let harness = Harness::start();
    let observer = harness.server.observer();
    let gate = matches!(scenario, Scenario::CloseCompletionTimeout)
        .then(|| observer.install_close_finish_gate_for_test(SESSION_A));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Close scope fixture runtime");
    let started = Instant::now();
    let case = runtime.block_on(async {
        let mut fixture = ClientFixture::start(&harness)?;
        let exercise = async {
            fixture.establish_pair(&harness).await?;
            match scenario {
                Scenario::NormalClose => exercise_close(&harness, &mut fixture, None).await,
                Scenario::CloseCompletionTimeout => {
                    exercise_close(&harness, &mut fixture, gate.as_ref()).await
                }
                Scenario::ConnectionLoss => exercise_connection_loss(&harness, &mut fixture).await,
            }
        };
        // The fixture owns all endpoints, streams and application handles
        // outside this timeout, so a red assertion cannot skip their cleanup.
        let result = tokio::time::timeout(EXERCISE_BUDGET, exercise)
            .await
            .unwrap_or_else(|_| Err("whole exercise exceeded its 40-second budget".to_owned()));
        let target_transcripts = fixture
            .sessions
            .iter()
            .map(|session| (session.id, session.target.received.clone()))
            .collect();
        let delivered_transcripts = fixture
            .sessions
            .iter()
            .map(|session| (session.id, session.delivered.clone()))
            .collect();
        if let Some(gate) = &gate {
            gate.release();
        }
        let cleanup = fixture.cleanup().await;
        Ok::<_, String>(CaseEvidence {
            result,
            target_transcripts,
            delivered_transcripts,
            cleanup,
        })
    });
    // Preserve business outcomes until both real endpoint shutdown sequences
    // complete. No product assertion precedes these owned terminal attempts.
    let terminal = harness.server.shutdown();
    let final_snapshot = observer.snapshot();
    let observations = observer.observations();
    drop(runtime);
    eprintln!(
        "H3_CLOSE_SCOPE_CASE|scenario={scenario:?}|elapsed={:?}|case={case:?}|terminal={terminal:?}|final={final_snapshot:?}|requests={observations:?}",
        started.elapsed()
    );
    let case = case.expect("Close scope fixture initialization");
    for (session, transcript) in &case.target_transcripts {
        eprintln!(
            "H3_CLOSE_SCOPE_TARGET|session={session}|bytes={}|transcript={:?}",
            transcript.len(),
            String::from_utf8_lossy(transcript)
        );
    }
    for (session, transcript) in &case.delivered_transcripts {
        eprintln!(
            "H3_CLOSE_SCOPE_DELIVERED|session={session}|bytes={}|transcript={:?}",
            transcript.len(),
            String::from_utf8_lossy(transcript)
        );
    }
    assert!(
        started.elapsed() < Duration::from_mins(1),
        "whole fixture exceeded 60 seconds"
    );
    assert!(
        case.cleanup.applications.iter().all(Result::is_ok),
        "{:?}",
        case.cleanup
    );
    assert!(
        case.cleanup.drivers.iter().all(Result::is_ok),
        "{:?}",
        case.cleanup
    );
    assert!(case.cleanup.endpoint.is_ok(), "{:?}", case.cleanup);
    assert!(case.cleanup.rebind.is_ok(), "{:?}", case.cleanup);
    assert_eq!(case.cleanup.transport, Snapshot::ZERO);
    assert_eq!(final_snapshot.transport, Snapshot::ZERO);
    let terminal =
        terminal.expect("server owned terminal must complete even for a red business outcome");
    assert_eq!(terminal.live_sessions(), 0);
    assert!(final_snapshot.close_deadline_coverage_complete);
    assert!(
        !final_snapshot
            .stages
            .iter()
            .any(|stage| stage.name == "forced_endpoint_close")
    );
    for stage in &final_snapshot.stages {
        if stage.succeeded == Some(false) {
            // A real peer error is retained by H3 shutdown even after its
            // request join and physical owner have ended successfully.
            assert!(matches!(scenario, Scenario::ConnectionLoss));
            assert_eq!(stage.name, "h3_close");
            assert!(final_snapshot.connection_closes.iter().any(|closed| {
                Some(closed.connection_id) == stage.connection_id
                    && closed.h3_shutdown_error.as_deref().is_some_and(|error| {
                        error.contains("ApplicationClosed")
                            && error.contains("error_code: 4660")
                            && error.contains("Close scope actual connection loss")
                    })
            }));
        }
    }
    assert!(case.result.is_ok(), "{scenario:?}: {:?}", case.result);
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the gate's before/during/after timeline in one scope"
)]
async fn exercise_close(
    harness: &Harness,
    fixture: &mut ClientFixture,
    gate: Option<&Arc<crate::xhttp_h3_server::CloseFinishGate>>,
) -> Result<(), String> {
    let observer = harness.server.observer();
    let client = fixture.clients.first().ok_or("missing original client")?;
    let original_id = client.connection().stable_id();
    let offset_a =
        u64::try_from(fixture.sessions[0].delivered.len()).map_err(|error| error.to_string())?;
    let close_started = Instant::now();
    let close = finite_exchange(
        client,
        &fixture.counts,
        control_get(harness, SESSION_A, CLOSE, offset_a)?,
        Bytes::new(),
    )
    .await?;
    require(
        close.status == StatusCode::OK,
        format!("Close status: {}", close.status),
    )?;
    if let Some(gate) = gate {
        let raw_end = probe("Close real transport completion before gate", async {
            Ok::<_, String>(gate.wait_observed().await)
        })
        .await?;
        require(
            raw_end == weneed_h3_transport::server::H3ResponseFinishPhase::Acknowledged,
            format!("Close gate did not observe a live-QUIC ACK: {raw_end:?}"),
        )?;
        eprintln!(
            "H3_CLOSE_SCOPE_GATE|session={SESSION_A}|raw_end={raw_end:?}|injection=completion-notification-delay|wire_ack_observed=true|budget={STEP_TIMEOUT:?}"
        );
    }
    fixture.sessions[1]
        .exchange(harness, client, &fixture.counts, 1, "during")
        .await?;
    require(
        client.connection().close_reason().is_none(),
        "QUIC ended before first healthy-path exchange",
    )?;
    if gate.is_some() {
        tokio::time::sleep(Duration::from_secs(3)).await;
        fixture.sessions[1]
            .exchange(
                harness,
                client,
                &fixture.counts,
                2,
                "during-held-completion",
            )
            .await?;
        let pending = observer.snapshot();
        require(
            pending.failed_requests == 0,
            format!("Close failed before its unchanged budget: {pending:?}"),
        )?;
        require(
            client.connection().close_reason().is_none(),
            "original QUIC stopped while the Close gate was held",
        )?;
        let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
        let failure = tokio::time::timeout_at(deadline, async {
            loop {
                if let Some(failure) = observer
                    .snapshot()
                    .request_failures
                    .iter()
                    .find(|failure| {
                        failure.request.session_id() == Some(SESSION_A)
                            && failure.request.role() == "close"
                    })
                    .cloned()
                {
                    return failure;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| "Close completion gate did not produce the production timeout".to_owned())?;
        require(
            close_started.elapsed() >= STEP_TIMEOUT,
            "Close timeout occurred before the production ten seconds",
        )?;
        require(
            failure.operation == crate::H3RequestOperation::ResponseFinish,
            format!("wrong Close operation: {failure:?}"),
        )?;
        require(
            failure.finish_phase
                == weneed_h3_transport::server::H3ResponseFinishPhase::WaitingForTransportCompletion,
            format!("wrong Close phase: {failure:?}"),
        )?;
        require(
            matches!(
                failure.error.as_ref(),
                H3Error::Timeout("server response finish")
            ),
            format!("wrong Close error: {failure:?}"),
        )?;
        require(
            failure.elapsed >= STEP_TIMEOUT,
            format!("Close timeout budget drift: {failure:?}"),
        )?;
        eprintln!(
            "H3_CLOSE_SCOPE_TIMEOUT|failure={failure:?}|healthy_exchange_completed_before_timeout=true"
        );
        // Give the request result to the connection owner before probing its
        // next stream. This is scheduling separation, not a timeout override.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sequence = if gate.is_some() { 3 } else { 2 };
    let after = fixture.sessions[1]
        .exchange(harness, client, &fixture.counts, sequence, "after")
        .await;
    let snapshot = observer.snapshot();
    eprintln!(
        "H3_CLOSE_SCOPE_AFTER|client_quic={original_id}|close_reason={:?}|exchange={after:?}|server={snapshot:?}",
        client.connection().close_reason()
    );
    after?;
    require(
        client.connection().stable_id() == original_id
            && client.connection().close_reason().is_none(),
        "successful after-Close exchange changed or retired the original QUIC",
    )?;
    require(
        snapshot.accepted_connections == 1 && snapshot.completed_connections == 0,
        format!("Close retired or replaced its shared QUIC: {snapshot:?}"),
    )?;
    if gate.is_some() {
        require(
            snapshot.failed_requests == 1 && snapshot.failed_connections == 0,
            format!("request completion timeout affected connection scope: {snapshot:?}"),
        )?;
    } else {
        require(
            snapshot.failed_requests == 0 && snapshot.failed_connections == 0,
            format!("normal Close recorded a failure: {snapshot:?}"),
        )?;
    }
    let b = &fixture.sessions[1];
    let ack = finite_exchange(
        client,
        &fixture.counts,
        control_get(
            harness,
            SESSION_B,
            ACK_ONLY,
            u64::try_from(b.delivered.len()).map_err(|error| error.to_string())?,
        )?,
        Bytes::new(),
    )
    .await?;
    require(
        ack.status == StatusCode::OK
            && header(&ack.headers, ACK_APPLIED) == Some(b.delivered.len().to_string().as_str()),
        format!("B ACK-only did not confirm the exact delivered offset: {ack:?}"),
    )?;
    Ok(())
}

/// Recovery is exercised at the existing reliable HTTP protocol boundary:
/// ACK-bearing attach, retained replay, monotonically newer fencing attempts,
/// and an old body retired after its replacement is live. It does not claim
/// that the Rust automatic reader currently negotiates fencing attempts.
#[allow(
    clippy::too_many_lines,
    reason = "One physical-loss/replay/fencing transcript retains all identities"
)]
async fn exercise_connection_loss(
    harness: &Harness,
    fixture: &mut ClientFixture,
) -> Result<(), String> {
    let old_client = fixture.clients.first().ok_or("missing original client")?;
    let old_id = old_client.connection().stable_id();
    let delivered_before = fixture.sessions[1].delivered.clone();
    let offset = u64::try_from(delivered_before.len()).map_err(|error| error.to_string())?;
    let ack = finite_exchange(
        old_client,
        &fixture.counts,
        control_get(harness, SESSION_B, ACK_ONLY, offset)?,
        Bytes::new(),
    )
    .await?;
    require(
        ack.status == StatusCode::OK
            && header(&ack.headers, ACK_APPLIED) == Some(offset.to_string().as_str()),
        format!("pre-loss exact ACK missing: {ack:?}"),
    )?;
    let replay_payload = b"close-scope-b:down:1:retained-before-loss|";
    probe(
        "retain downlink bytes before loss",
        fixture.sessions[1]
            .target
            .writer
            .write(Bytes::from_static(replay_payload)),
    )
    .await?;
    let produced =
        offset + u64::try_from(replay_payload.len()).map_err(|error| error.to_string())?;

    // Target consumption and sender confirmation are intentionally separate.
    // Send a real packet and read it at the target, but do not call the HTTP
    // response API before destroying its QUIC. Its ACK is unknown to this
    // sender, even if the network already carried response packets.
    let uncertain = b"close-scope-b:up:1:target-received-ack-unobserved|";
    let mut sender = old_client.send_request_handle();
    let request = Request::post(harness.absolute(&format!("/xhttp/{SESSION_B}/1")))
        .body(())
        .map_err(|error| error.to_string())?;
    let mut uncertain_stream =
        probe("unconfirmed packet HEADERS", sender.send_request(request)).await?;
    probe(
        "unconfirmed packet DATA",
        uncertain_stream.send_data(Bytes::from_static(uncertain)),
    )
    .await?;
    probe("unconfirmed packet FIN", uncertain_stream.finish()).await?;
    fixture.sessions[1].target.receive(uncertain).await?;
    eprintln!(
        "H3_CLOSE_SCOPE_UNCERTAIN|session={SESSION_B}|sequence=1|target_received={}|response_headers_consumed=false|exact_packet_ack_observed=false|outer_replay_count=0",
        uncertain.len()
    );
    old_client.close_abrupt(0x1234, b"Close scope actual connection loss");
    let lost_reason = old_client.connection().close_reason();
    require(
        lost_reason.is_some(),
        "real QUIC close did not become observable",
    )?;
    uncertain_stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    drop(uncertain_stream);
    drop(sender);
    // The old physical owner must retire before either replacement admission
    // or endpoint shutdown can help it. Logical application B remains owned.
    let observer = harness.server.observer();
    let old_server_id = observer
        .observations()
        .first()
        .ok_or("missing original server identity")?
        .connection_id();
    let retired = probe("old QUIC and request retirement before reconnect", async {
        loop {
            let snapshot = observer.snapshot();
            let joined = snapshot.stages.iter().any(|stage| {
                stage.connection_id == Some(old_server_id)
                    && stage.name == "request_join"
                    && stage.succeeded == Some(true)
            });
            let closed = snapshot.connection_closes.iter().any(|closed| {
                closed.connection_id == old_server_id
                    && closed.h3_shutdown_error.as_deref().is_some_and(|error| {
                        error.contains("ApplicationClosed") && error.contains("error_code: 4660")
                    })
            });
            if joined
                && closed
                && snapshot.completed_connections == 1
                && snapshot.transport.requests == 0
                && snapshot.transport.connections == 0
            {
                return Ok::<_, String>(snapshot);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await?;
    eprintln!(
        "H3_CLOSE_SCOPE_LOST_OWNER_RETIRED|old_server_quic={old_server_id}|before_reconnect=true|snapshot={retired:?}"
    );
    fixture.connect(harness).await?;
    let new_client = fixture.clients.last().ok_or("missing replacement client")?;
    let new_id = new_client.connection().stable_id();
    require(
        new_id != old_id,
        "connection-loss resume reused the lost physical parent",
    )?;
    let resume = Downlink::open(
        new_client,
        &fixture.counts,
        reliable_get(harness, SESSION_B, Some(offset), Some(1))?,
        offset,
        produced,
        Some(1),
    )
    .await?;
    let old_body = fixture.sessions[1].downlink.replace(resume);
    let b = &mut fixture.sessions[1];
    b.downlink
        .as_mut()
        .ok_or("missing resumed body")?
        .receive(replay_payload, &mut b.delivered)
        .await?;
    require(
        b.delivered == [delivered_before.as_slice(), replay_payload].concat(),
        "resume duplicated or lost delivered bytes",
    )?;

    // A stale fencing attempt must not apply its ACK or replace the active
    // body. Use an in-window offset so rejection is specifically stale attempt.
    let stale = finite_exchange(
        new_client,
        &fixture.counts,
        reliable_get(harness, SESSION_B, Some(offset), Some(1))?,
        Bytes::new(),
    )
    .await?;
    require(
        stale.status == StatusCode::CONFLICT
            && header(&stale.headers, ATTEMPT) == Some("1")
            && header(&stale.headers, ACK_APPLIED).is_none(),
        format!("stale fencing mutated ACK/sink: {stale:?}"),
    )?;
    let next = Downlink::open(
        new_client,
        &fixture.counts,
        reliable_get(harness, SESSION_B, Some(produced), Some(2))?,
        produced,
        produced,
        Some(2),
    )
    .await?;
    let superseded = b.downlink.replace(next);
    // Retire both stale handles after the newest sink is committed. Their
    // cancellation cannot clear the newest application's generation.
    drop(old_body);
    drop(superseded);

    // Repeating an already-confirmed seq=0 exercises the server duplicate
    // boundary; seq=1's unobserved ACK is never used to authorize replay.
    let original_uplink = format!("{SESSION_B}:up:0:before|");
    let duplicate = Request::post(harness.absolute(&format!("/xhttp/{SESSION_B}/0")))
        .body(())
        .map_err(|error| error.to_string())?;
    let duplicate = finite_exchange(
        new_client,
        &fixture.counts,
        duplicate,
        Bytes::from(original_uplink),
    )
    .await?;
    require(
        duplicate.status == StatusCode::OK
            && header(&duplicate.headers, "x-xhttp-packet-ack") == Some("0"),
        format!("duplicate confirmed packet was not acknowledged: {duplicate:?}"),
    )?;
    b.exchange(harness, new_client, &fixture.counts, 2, "after-recovery")
        .await?;
    let target_expected = [
        format!("{SESSION_B}:up:0:before|").as_bytes(),
        uncertain,
        format!("{SESSION_B}:up:2:after-recovery|").as_bytes(),
    ]
    .concat();
    require(
        b.target.received == target_expected,
        "target saw a duplicate/gap after physical parent loss",
    )?;
    let delivered_expected = [
        delivered_before.as_slice(),
        replay_payload,
        format!("{SESSION_B}:down:2:after-recovery|").as_bytes(),
    ]
    .concat();
    require(
        b.delivered == delivered_expected,
        "client application saw a duplicate/gap after replay/fencing",
    )?;
    let final_offset = u64::try_from(b.delivered.len()).map_err(|error| error.to_string())?;
    let final_ack = finite_exchange(
        new_client,
        &fixture.counts,
        control_get(harness, SESSION_B, ACK_ONLY, final_offset)?,
        Bytes::new(),
    )
    .await?;
    require(
        final_ack.status == StatusCode::OK
            && header(&final_ack.headers, ACK_APPLIED) == Some(final_offset.to_string().as_str()),
        format!("post-recovery exact ACK missing: {final_ack:?}"),
    )?;
    let observations = harness.server.observations();
    let attaches: Vec<_> = observations
        .iter()
        .filter(|request| {
            request.session_id() == Some(SESSION_B)
                && matches!(request.role(), "initial" | "resume")
        })
        .collect();
    let initial_server = attaches
        .first()
        .ok_or("missing initial server attach")?
        .connection_id();
    let resume_server = attaches
        .iter()
        .find(|request| request.attempt() == Some("1"))
        .ok_or("missing resume server attach")?
        .connection_id();
    require(
        initial_server != resume_server,
        format!("server resume stayed on lost QUIC: {attaches:?}"),
    )?;
    require(
        observations
            .iter()
            .filter(|request| {
                request.session_id() == Some(SESSION_B) && request.sequence() == Some("1")
            })
            .count()
            == 1,
        "unconfirmed packet was replayed by the outer fixture",
    )?;
    require(
        harness.server.observer().snapshot().accepted_connections == 2,
        "recovery created an unexpected number of physical parents",
    )?;
    eprintln!(
        "H3_CLOSE_SCOPE_RECOVERY|old_client_quic={old_id}|new_client_quic={new_id}|old_server_quic={initial_server}|new_server_quic={resume_server}|loss={lost_reason:?}|resume_offset={offset}|produced_at_resume={produced}|final_ack={final_offset}|target_exact_once=true|uncertain_outer_replays=0|attaches={attaches:?}"
    );
    Ok(())
}

impl ClientFixture {
    fn start(harness: &Harness) -> Result<Self, String> {
        let counts = Arc::new(LiveCounts::default());
        let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let owner = H3EndpointOwner::client(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            tls::client_config(harness.roots.clone()).map_err(|error| error.to_string())?,
            &counts,
            &tracked,
        )
        .map_err(|error| error.to_string())?;
        let local_address = owner.local_addr().map_err(|error| error.to_string())?;
        Ok(Self {
            owner: Some(owner),
            counts,
            local_address,
            clients: Vec::new(),
            sessions: Vec::new(),
        })
    }

    async fn connect(&mut self, harness: &Harness) -> Result<(), String> {
        let client = probe(
            "client QUIC connect",
            Box::pin(H3ClientConnection::connect(
                self.owner.as_ref().ok_or("endpoint already closed")?,
                harness.server.local_address(),
                SERVER_NAME,
                &self.counts,
            )),
        )
        .await?;
        self.clients.push(client);
        Ok(())
    }

    async fn establish_pair(&mut self, harness: &Harness) -> Result<(), String> {
        self.connect(harness).await?;
        let client = self.clients.last().ok_or("missing client")?;
        for id in [SESSION_A, SESSION_B] {
            self.sessions
                .push(LogicalSession::open(harness, client, &self.counts, id).await?);
        }
        self.sessions[0]
            .exchange(harness, client, &self.counts, 0, "before")
            .await?;
        self.sessions[1]
            .exchange(harness, client, &self.counts, 0, "before")
            .await?;
        let observations = harness.server.observations();
        let relevant: Vec<_> = observations
            .iter()
            .filter(|observation| matches!(observation.session_id(), Some(SESSION_A | SESSION_B)))
            .collect();
        let server_id = relevant
            .first()
            .ok_or("no server identity observations")?
            .connection_id();
        require(
            relevant.iter().all(|observation| {
                observation.connection_id() == server_id
                    && observation.remote_address() == self.local_address
            }),
            format!("pair was not on one server QUIC: {relevant:?}"),
        )?;
        require(
            harness.server.observer().snapshot().accepted_connections == 1,
            "establish_pair admitted more than one QUIC",
        )?;
        eprintln!(
            "H3_CLOSE_SCOPE_PAIR|client_quic={}|server_quic={server_id}|remote={}|a_stream={}|b_stream={}",
            client.connection().stable_id(),
            self.local_address,
            self.sessions[0]
                .downlink
                .as_ref()
                .ok_or("missing A stream")?
                .stream_id,
            self.sessions[1]
                .downlink
                .as_ref()
                .ok_or("missing B stream")?
                .stream_id
        );
        Ok(())
    }

    async fn cleanup(&mut self) -> CleanupEvidence {
        let mut applications = Vec::new();
        for session in &mut self.sessions {
            applications.push(session.close().await);
        }
        self.sessions.clear();
        let mut drivers = Vec::new();
        for client in self.clients.drain(..) {
            let reason = client.connection().close_reason();
            let result = client.close().await;
            drivers.push(match result {
                Ok(()) => Ok(()),
                Err(H3Error::H3Connection(error)) if reason.is_some() => {
                    eprintln!(
                        "H3_CLOSE_SCOPE_EXPECTED_DRIVER_END|reason={reason:?}|error={error:?}"
                    );
                    Ok(())
                }
                Err(error) => Err(format!("{error:?}")),
            });
        }
        let endpoint = match self.owner.take() {
            Some(owner) => owner
                .close_and_drain()
                .await
                .map_err(|error| format!("{error:?}")),
            None => Err("client endpoint was already consumed".to_owned()),
        };
        let rebind = immediate_rebind(self.local_address).map_err(|error| format!("{error:?}"));
        CleanupEvidence {
            applications,
            drivers,
            endpoint,
            rebind,
            transport: self.counts.snapshot(),
        }
    }
}
