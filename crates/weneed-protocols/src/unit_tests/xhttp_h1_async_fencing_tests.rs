// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fencing probes use the real H1 pool and the explicit async application
//! driver. These tests do not add negotiation to the automatic VLESS client.

use std::sync::Arc;

use http::{HeaderMap, Request};
use weneed_transport_core::downlink::{
    RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
};
use weneed_transport_core::{PacketAckScope, PacketDeliveryMode, PacketParent, PacketReady};

use super::*;
use crate::xhttp_h1_client::{
    H1PacketParentPool, H1PacketPoolPolicy, H1StreamingResponse, H1StreamingResponseBody,
    TcpH1PacketConnector,
};
use crate::xhttp_h1_test_hooks::{DownlinkHeadGate, DownlinkHeadObservation, DownlinkWriteFault};
use crate::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, PacketPreflightFailure, PacketRequestTemplate,
    PacketUpSelection, PlannedPacketHttpDriver, ResolvedPacketFetchHeaders,
    SystemPacketRequestRandom,
};
use crate::xhttp_packet_up::{
    PacketDriveError, PacketHttpAttemptDriver, PacketHttpAttemptOutcome, PacketRetryWait,
    PacketRetryWaitError, drive_packet_up,
};

const SESSION: &str = "async-fencing-main";
const INITIAL: &[u8] = b"abcdef";
const AFTER_FAILURE: &[u8] = b"ghi";
const UPLOAD: &[u8] = b"up-seq-0000";
const SIBLING: &str = "async-fencing-sibling";
const SIB_UPLOAD: &[u8] = b"sibling-seq-0000";
const SIB_ALIVE: &[u8] = b"sibling-after-main-close";
const UP_ONE: &[u8] = b"up-seq-0001";
const UP_TWO: &[u8] = b"up-seq-0002";
const NEW_UPLOAD: &[u8] = b"new-seq-0000";
const NEW_ALIVE: &[u8] = b"new-after-old-drop";
type Pool = H1PacketParentPool<TcpH1PacketConnector>;

fn pool(address: SocketAddr) -> Arc<Pool> {
    Arc::new(Pool::new(
        TcpH1PacketConnector::new(address),
        CancellationToken::new(),
        H1PacketPoolPolicy::new(
            Some(3),
            IO_BUDGET,
            IO_BUDGET,
            Duration::from_secs(10),
            Duration::from_secs(1),
            Duration::from_secs(1),
            H1CodecLimits::default(),
        )
        .unwrap(),
    ))
}

fn field<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    headers.get(name).map(http::HeaderValue::as_bytes)
}

fn attach_request(ack: Option<u64>, attempt: Option<u64>, offer: bool) -> io::Result<Request<()>> {
    attach_request_for(SESSION, ack, attempt, offer)
}

fn attach_request_for(
    session: &str,
    ack: Option<u64>,
    attempt: Option<u64>,
    offer: bool,
) -> io::Result<Request<()>> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("http://example.com/xhttp/{session}"))
        .header(
            RELIABLE_DOWNLINK_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        );
    if let Some(ack) = ack {
        builder = builder.header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, ack.to_string());
    }
    if offer || attempt.is_some() {
        builder = builder.header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME, "1");
    }
    if let Some(attempt) = attempt {
        builder = builder.header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME, attempt.to_string());
    }
    builder.body(()).map_err(diagnostic)
}

fn get(
    pool: &Pool,
    request: &Request<()>,
) -> io::Result<H1StreamingResponse<TcpH1PacketConnector>> {
    pool.stage_streaming_request(
        PacketParent::Existing,
        request,
        CancellationToken::new(),
        IO_BUDGET,
    )
    .map_err(|error| diagnostic(format!("streaming preflight {error:?}")))?
    .wait()
    .map_err(|error| diagnostic(format!("streaming response {error:?}")))
}

struct PoolDownlink {
    body: H1StreamingResponseBody<TcpH1PacketConnector>,
    decoder: DownlinkFrameDecoder,
    frames: VecDeque<DownlinkFrame>,
}

impl PoolDownlink {
    fn attach(
        pool: &Pool,
        ack: Option<u64>,
        attempt: Option<u64>,
        offer: bool,
    ) -> io::Result<Self> {
        Self::attach_for(pool, SESSION, ack, attempt, offer)
    }

    fn attach_for(
        pool: &Pool,
        session: &str,
        ack: Option<u64>,
        attempt: Option<u64>,
        offer: bool,
    ) -> io::Result<Self> {
        let response = get(pool, &attach_request_for(session, ack, attempt, offer)?)?;
        require(response.status() == 200, "fencing attach rejected")?;
        let headers = response.headers();
        require(
            field(headers, RELIABLE_DOWNLINK_FENCING_HEADER_NAME)
                == (offer || attempt.is_some()).then_some(b"1".as_slice()),
            "fencing offer/attempt echo changed",
        )?;
        let expected = attempt.map(|attempt| attempt.to_string());
        require(
            field(headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)
                == expected.as_deref().map(str::as_bytes),
            "attempt echo changed",
        )?;
        if let Some(ack) = ack {
            require(
                field(headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)
                    == Some(ack.to_string().as_bytes()),
                "resume ACK applied changed",
            )?;
        }
        Ok(Self {
            body: response.into_body(),
            decoder: DownlinkFrameDecoder::new(),
            frames: VecDeque::new(),
        })
    }

    fn frame(&mut self) -> io::Result<Option<DownlinkFrame>> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Ok(Some(frame));
            }
            let mut bytes = [0; 4096];
            let count = self.body.read(&mut bytes)?;
            if count == 0 {
                return Ok(None);
            }
            let mut offset = 0;
            while offset < count {
                let progress = self
                    .decoder
                    .push(&bytes[offset..count])
                    .map_err(diagnostic)?;
                require(progress.consumed() > 0, "fencing frame made no progress")?;
                offset += progress.consumed();
                if let Some(frame) = progress.into_frame() {
                    self.frames.push_back(frame);
                }
            }
        }
    }

    fn hello(&mut self, expected: u64) -> io::Result<()> {
        let frame = self.frame()?.ok_or_else(|| diagnostic("missing Hello"))?;
        require(
            frame.kind() == DownlinkFrameType::Hello && frame.value() == expected,
            "Hello current offset changed",
        )
    }

    fn data(&mut self, mut offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while bytes.len() < length {
            let frame = self
                .frame()?
                .ok_or_else(|| diagnostic("sink ended before data"))?;
            require(
                frame.kind() == DownlinkFrameType::Data && frame.value() == offset,
                "downlink data offset discontinuity",
            )?;
            bytes.extend_from_slice(frame.payload());
            offset += frame.payload().len() as u64;
        }
        require(bytes.len() == length, "unexpected extra downlink data")?;
        Ok(bytes)
    }

    fn finish(mut self, expected_offset: u64) -> io::Result<()> {
        let frame = self.frame()?.ok_or_else(|| diagnostic("missing Close"))?;
        require(
            frame.kind() == DownlinkFrameType::Close && frame.value() == expected_offset,
            "unexpected terminal reliable frame",
        )?;
        require(self.frame()?.is_none(), "data after reliable Close")
    }
}

struct NoUnexpectedRetry;

impl PacketRetryWait for NoUnexpectedRetry {
    fn wait(&mut self, _: Duration) -> Result<(), PacketRetryWaitError> {
        Err(PacketRetryWaitError::Cancelled)
    }
}

fn post(pool: &Pool, address: SocketAddr, sequence: u64, bytes: &[u8]) -> io::Result<()> {
    post_for(pool, address, SESSION, sequence, bytes)
}

fn post_for(
    pool: &Pool,
    address: SocketAddr,
    session: &str,
    sequence: u64,
    bytes: &[u8],
) -> io::Result<()> {
    post_scoped(
        pool,
        address,
        session,
        sequence,
        bytes,
        Arc::new(PacketAckScope::new()),
    )
}

fn post_scoped(
    pool: &Pool,
    address: SocketAddr,
    session: &str,
    sequence: u64,
    bytes: &[u8],
    scope: Arc<PacketAckScope>,
) -> io::Result<()> {
    let (delivery, _) = packet_operation(pool, address, session, sequence, bytes, scope)?;
    require(
        delivery.map_err(diagnostic)?.mode() == PacketDeliveryMode::ExactAck,
        "packet lacked exact ACK",
    )
}

struct ObservedPacketDriver<D> {
    inner: D,
    outcome: Option<PacketHttpAttemptOutcome>,
}

impl<D: PacketHttpAttemptDriver> PacketHttpAttemptDriver for ObservedPacketDriver<D> {
    fn execute(
        &mut self,
        attempt: &weneed_transport_core::PacketAttempt,
    ) -> PacketHttpAttemptOutcome {
        let outcome = self.inner.execute(attempt);
        self.outcome = Some(outcome.clone());
        outcome
    }
}

type PacketOperation = (
    Result<weneed_transport_core::PacketDelivery, PacketDriveError>,
    Option<PacketHttpAttemptOutcome>,
);

fn packet_operation(
    pool: &Pool,
    address: SocketAddr,
    session: &str,
    sequence: u64,
    bytes: &[u8],
    scope: Arc<PacketAckScope>,
) -> io::Result<PacketOperation> {
    let outbound = fixture_outbound(address);
    let template = PacketRequestTemplate::from_xhttp(
        outbound.stream().unwrap().xhttp().unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Http, "example.com").map_err(diagnostic)?,
        ResolvedPacketFetchHeaders::new(Vec::new()).map_err(diagnostic)?,
    )
    .map_err(diagnostic)?;
    let driver = PlannedPacketHttpDriver::new(
        template,
        session,
        SystemPacketRequestRandom::new(),
        pool.clone(),
    );
    let mut driver = ObservedPacketDriver {
        inner: driver,
        outcome: None,
    };
    let packet = PacketReady::new(scope, sequence, bytes.to_vec()).map_err(diagnostic)?;
    let delivery = drive_packet_up(packet, &mut driver, &mut NoUnexpectedRetry);
    Ok((delivery, driver.outcome))
}

fn rejected(pool: &Pool, attempt: Option<u64>) -> io::Result<()> {
    // A rejected resume carries an ACK that would trim all known bytes if it
    // reached the actor's mutation phase. Recovery at 3 later proves it did not.
    let response = get(pool, &attach_request(Some(11), attempt, false)?)?;
    require(
        response.status() == 409,
        "required/stale attempt was accepted",
    )?;
    require(
        field(
            response.headers(),
            RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
        )
        .is_none(),
        "rejected attempt authenticated an applied ACK",
    )?;
    require(
        field(response.headers(), RELIABLE_DOWNLINK_FENCING_HEADER_NAME)
            == attempt.map(|_| b"1".as_slice()),
        "stale fencing echo changed",
    )?;
    let expected = attempt.map(|value| value.to_string());
    require(
        field(response.headers(), RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)
            == expected.as_deref().map(str::as_bytes),
        "stale attempt echo changed",
    )?;
    let mut body = response.into_body();
    require(body.read(&mut [0; 1])? == 0, "rejection carried a body")
}

#[derive(Debug)]
struct CandidateWireEvidence {
    pool_owner: usize,
    preflight_cancelled: bool,
    initial: Vec<u8>,
    candidate: String,
    candidate_prefix: Vec<u8>,
    old_sink: Result<Vec<u8>, String>,
    replay: Vec<u8>,
}

fn candidate_caller(
    pool: &Arc<Pool>,
    address: SocketAddr,
    target_address: SocketAddr,
    finished: oneshot::Sender<()>,
    retained: &sync_mpsc::Receiver<()>,
    fault: DownlinkWriteFault,
) -> io::Result<CandidateWireEvidence> {
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let before = pool.snapshot();
    let preflight_cancelled = matches!(
        pool.acquire_with_context(
            PacketParent::Existing,
            cancelled,
            Some(Instant::now() + IO_BUDGET)
        ),
        Err(PacketPreflightFailure::Cancelled)
    );
    require(
        preflight_cancelled && pool.snapshot().requests() == before.requests(),
        "cancelled preflight submitted bytes",
    )?;
    let mut old = PoolDownlink::attach(pool, None, None, true)?;
    old.hello(0)?;
    let packet = wire_packet(
        Destination {
            port: target_address.port(),
            address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        },
        None,
        UPLOAD,
    );
    post(pool, address, 0, &packet)?;
    let initial = old.data(0, 2 + INITIAL.len())?;
    require(
        initial == [b"\0\0".as_slice(), INITIAL].concat(),
        "initial business bytes changed",
    )?;
    // The actor has a real offer, a real target and one short retained frame.
    // This request is prepared with ACK 3 / attempt 7 before its physical
    // response is deliberately cancelled at the response-head seam.
    let (candidate, candidate_prefix) = failed_candidate_response(pool, fault)?;
    let old_sink = old
        .data(8, AFTER_FAILURE.len())
        .map_err(|error| error.to_string());
    drop(old); // A late old-body Drop must not touch the following generation.
    retained.recv_timeout(IO_BUDGET).map_err(diagnostic)?;
    rejected(pool, None)?;
    rejected(pool, Some(7))?;
    let mut resumed = PoolDownlink::attach(pool, Some(3), Some(8), false)?;
    resumed.hello(11)?;
    let replay = resumed.data(3, 8)?;
    require(
        replay == b"bcdefghi",
        "failed prepare/rejection altered retained replay",
    )?;
    post(pool, address, 0, &packet)?; // Exact duplicate must not reach the target.
    finished
        .send(())
        .map_err(|()| diagnostic("target coordinator ended"))?;
    resumed.finish(11)?;
    Ok(CandidateWireEvidence {
        pool_owner: Arc::as_ptr(pool) as usize,
        preflight_cancelled,
        initial,
        candidate,
        candidate_prefix,
        old_sink,
        replay,
    })
}

async fn candidate_target(
    listener: tokio::net::TcpListener,
    continue_after_fault: oneshot::Receiver<()>,
    finished: oneshot::Receiver<()>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    bounded(async {
        let (mut socket, peer) = listener.accept().await?;
        let mut upload = vec![0; UPLOAD.len()];
        socket.read_exact(&mut upload).await?;
        socket.write_all(INITIAL).await?;
        continue_after_fault.await.map_err(diagnostic)?;
        socket.write_all(AFTER_FAILURE).await?;
        finished.await.map_err(diagnostic)?;
        socket.shutdown().await?;
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).await?;
        require(trailing.is_empty(), "duplicate POST reached target")?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "target redialed",
        )?;
        Ok((peer, upload))
    })
    .await
}

async fn cancel_candidate_head(
    gate: &DownlinkHeadGate,
    continued: oneshot::Sender<()>,
    retained: sync_mpsc::Sender<()>,
    driver: &H1AsyncApplicationDriver,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let result = bounded(async {
        gate.wait_entered().await;
        // A finite intervention window allows the independent endpoint actor
        // to run while this real HTTP head is withheld. No state is edited,
        // no replay is enlarged and no production timeout is changed.
        sleep(Duration::from_millis(20)).await;
        gate.disconnect();
        continued
            .send(())
            .map_err(|()| diagnostic("target ended before head fault"))?;
        // This driver counter advances only after the actor accepted the
        // target's bytes. It makes the next Hello/replay snapshot unambiguous.
        while driver.snapshot().bytes_down != (INITIAL.len() + AFTER_FAILURE.len()) as u64 {
            sleep(Duration::from_millis(1)).await;
        }
        retained.send(()).map_err(diagnostic)
    })
    .await;
    gate.release();
    if result.is_err() {
        cancellation.cancel();
    }
    result
}

fn identities_match(records: &[DownlinkHeadObservation], application_generation: usize) -> bool {
    records.len() == 3
        && records.iter().all(|record| {
            record.session_id == SESSION
                && record.status == 200
                && record.identity.application_generation == application_generation
                && record.identity.sink_generation > 0
                && record.fencing.as_deref() == Some("1")
                && record.bytes_written_before_head == 0
        })
        && records[0].identity.sink_generation < records[1].identity.sink_generation
        && records[1].identity.sink_generation < records[2].identity.sink_generation
        && records[0].connection_id != records[1].connection_id
        && records[1].connection_id != records[2].connection_id
        && records[1].attempt.as_deref() == Some("7")
        && records[1].applied.as_deref() == Some("3")
        && records[2].attempt.as_deref() == Some("8")
        && records[2].applied.as_deref() == Some("3")
}

async fn candidate_case(round: usize) -> io::Result<bool> {
    candidate_case_at(round, DownlinkWriteFault::Head).await
}

async fn candidate_case_at(round: usize, fault_point: DownlinkWriteFault) -> io::Result<bool> {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let address = fixture.server.local_address();
    let gate = fixture
        .server
        .install_downlink_write_gate_for_test(SESSION, 7, fault_point);
    let pool = pool(address);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target_address = listener.local_addr()?;
    let cancellation = CancellationToken::new();
    let (continue_tx, continue_rx) = oneshot::channel();
    let (finish_tx, finish_rx) = oneshot::channel();
    let (retained_tx, retained_rx) = sync_mpsc::channel();
    let caller_pool = Arc::clone(&pool);
    let caller_cancel = cancellation.clone();
    let caller = tokio::task::spawn_blocking(move || {
        let result = candidate_caller(
            &caller_pool,
            address,
            target_address,
            finish_tx,
            &retained_rx,
            fault_point,
        );
        if result.is_err() {
            caller_cancel.cancel();
        }
        result
    });
    let application = async {
        let application = fixture.application().await?;
        let generation = application
            .application_generation_for_test()
            .ok_or_else(|| diagnostic("missing real application generation"))?;
        require(
            application.experimental_session_id() == Some(SESSION),
            "driver claimed another session",
        )?;
        let result = fixture
            .driver
            .handle(
                Arc::clone(&fixture.service),
                application,
                cancellation.clone(),
            )
            .await;
        Ok::<_, io::Error>((generation, result))
    };
    let (caller, target, application, fault) = tokio::join!(
        caller,
        candidate_target(listener, continue_rx, finish_rx),
        application,
        cancel_candidate_head(
            &gate,
            continue_tx,
            retained_tx,
            &fixture.driver,
            &cancellation
        ),
    );
    gate.release();
    let close_pool = Arc::clone(&pool);
    let pool_cleanup = tokio::task::spawn_blocking(move || close_pool.shutdown()).await;
    let records = gate.records();
    let writes = gate.writes();
    eprintln!("H1_ASYNC_FENCING_WRITE_POINT round={round} point={fault_point:?} writes={writes:?}");
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    eprintln!(
        "H1_ASYNC_FENCING_HEAD_CANCEL round={round} feature=experimental-h1-async driver=H1AsyncApplicationDriver::handle session={SESSION} target={target_address} injection=real-H1-before-{fault_point:?} caller={caller:?} target_result={target:?} application={application:?} fault={fault:?} heads={records:?} metrics={metrics:?} pool_cleanup={pool_cleanup:?} cleanup={cleanup:?}"
    );
    let (snapshot, _) = cleanup?;
    let pool_cleanup = pool_cleanup.map_err(diagnostic)?;
    let pool_final = pool_cleanup.snapshot();
    require(
        pool_final.live_connections() == 0
            && pool_final.live_requests() == 0
            && pool_final.live_workers() == 0,
        "fencing pool owners remain",
    )?;
    fault?;
    let caller = caller.map_err(diagnostic)??;
    require(
        caller.pool_owner == Arc::as_ptr(&pool) as usize && caller.preflight_cancelled,
        "fencing pool identity/preflight mismatch",
    )?;
    validate_candidate_result(
        fault_point,
        snapshot,
        &caller,
        application?,
        &target?.1,
        &records,
        &writes,
    )
}

fn validate_candidate_result(
    fault_point: DownlinkWriteFault,
    snapshot: H1AsyncApplicationSnapshot,
    caller: &CandidateWireEvidence,
    application: (usize, ApplicationResult),
    actual_upload: &[u8],
    records: &[DownlinkHeadObservation],
    writes: &[crate::xhttp_h1_test_hooks::DownlinkWriteObservation],
) -> io::Result<bool> {
    let (generation, application) = application;
    require(
        application.map_err(diagnostic)? == XhttpVlessApplicationTermination::EndOfStream,
        "fencing driver terminal changed",
    )?;
    require(actual_upload == UPLOAD, "target payload changed")?;
    require(
        snapshot.target_connect_attempts == 1
            && snapshot.target_connect_completed == 1
            && snapshot.completed == 1
            && snapshot.failed == 0,
        "fencing redialed or restarted application",
    )?;
    require(
        identities_match(records, generation),
        "fencing application/sink/connection identity mismatch",
    )?;
    require(
        caller.initial == [b"\0\0".as_slice(), INITIAL].concat()
            && caller.replay == b"bcdefghi"
            && !caller.candidate.is_empty()
            && caller.candidate_prefix == expected_failed_prefix(fault_point)?,
        "fencing evidence incomplete",
    )?;
    match fault_point {
        DownlinkWriteFault::Head => require(writes.is_empty(), "head fault reached body writer")?,
        DownlinkWriteFault::BodyChunk(chunk) => {
            let expected = match chunk {
                1 => (9, 0),
                2 => (16, 14),
                3 => (21, 36),
                _ => return Err(diagnostic("invalid body fault fixture")),
            };
            require(
                writes.len() == 1
                    && writes[0].identity == records[1].identity
                    && writes[0].connection_id == records[1].connection_id
                    && writes[0].chunk == chunk
                    && writes[0].payload_len == expected.0
                    && writes[0].body_wire_bytes_before_chunk == expected.1,
                "body fault was not at the selected actual writer boundary",
            )?;
        }
    }
    Ok(caller.old_sink.as_deref() == Ok(AFTER_FAILURE))
}

fn expected_failed_prefix(fault: DownlinkWriteFault) -> io::Result<Vec<u8>> {
    use weneed_transport_core::downlink::RELIABLE_DOWNLINK_PREFACE;
    match fault {
        DownlinkWriteFault::Head | DownlinkWriteFault::BodyChunk(1) => Ok(Vec::new()),
        DownlinkWriteFault::BodyChunk(2) => Ok(RELIABLE_DOWNLINK_PREFACE.to_vec()),
        DownlinkWriteFault::BodyChunk(3) => {
            let hello = DownlinkFrame::new(DownlinkFrameType::Hello, 8, Vec::new())
                .map_err(diagnostic)?
                .encode()
                .map_err(diagnostic)?;
            Ok([RELIABLE_DOWNLINK_PREFACE.as_slice(), &hello].concat())
        }
        DownlinkWriteFault::BodyChunk(_) => Err(diagnostic("invalid staging fault")),
    }
}

fn failed_candidate_response(
    pool: &Pool,
    fault: DownlinkWriteFault,
) -> io::Result<(String, Vec<u8>)> {
    match get(pool, &attach_request(Some(3), Some(7), false)?) {
        Err(error) if fault == DownlinkWriteFault::Head => Ok((error.to_string(), Vec::new())),
        Err(error) => Err(diagnostic(format!(
            "body fault never received HTTP head: {error}"
        ))),
        Ok(response) => {
            require(
                fault != DownlinkWriteFault::Head && response.status() == 200,
                "candidate unexpectedly wrote HTTP head",
            )?;
            require(
                field(response.headers(), RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)
                    == Some(b"7".as_slice())
                    && field(
                        response.headers(),
                        RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
                    ) == Some(b"3".as_slice()),
                "body candidate prepare evidence changed",
            )?;
            let mut bytes = Vec::new();
            let Err(failure) = response.into_body().read_to_end(&mut bytes) else {
                return Err(diagnostic("selected body writer did not fail"));
            };
            Ok((failure.to_string(), bytes))
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_fenced_preface_hello_and_replay_write_failures_preserve_old_sink() {
    let mut results = Vec::new();
    for chunk in 1..=3 {
        results.push(candidate_case_at(chunk, DownlinkWriteFault::BodyChunk(chunk)).await);
    }
    eprintln!("H1_ASYNC_FENCING_BODY_BOUNDARIES {results:?}");
    assert!(
        results.iter().all(|result| matches!(result, Ok(true))),
        "staging writer boundary failed: {results:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_fenced_failed_candidate_head_preserves_old_sink_and_consumed_attempt_ack() {
    let mut results = Vec::new();
    for round in 1..=3 {
        results.push(candidate_case(round).await);
    }
    eprintln!("H1_ASYNC_FENCING_HEAD_CANCEL_REPEATS {results:?}");
    assert!(
        results.iter().all(|result| matches!(result, Ok(true))),
        "a response-head candidate failure must preserve the old sink; {results:?}"
    );
}

#[derive(Default, Debug)]
struct DeliveryCursor {
    delivered: Vec<u8>,
    duplicate_bytes: usize,
}

impl DeliveryCursor {
    fn observe(&mut self, offset: usize, bytes: &[u8]) -> io::Result<()> {
        require(offset <= self.delivered.len(), "application delivery gap")?;
        let duplicate = (self.delivered.len() - offset).min(bytes.len());
        require(
            self.delivered[offset..offset + duplicate] == bytes[..duplicate],
            "replay changed already delivered bytes",
        )?;
        self.duplicate_bytes += duplicate;
        self.delivered.extend_from_slice(&bytes[duplicate..]);
        Ok(())
    }
}

#[derive(Debug)]
enum TargetCommand {
    Send(&'static [u8]),
    FinishAfter(usize),
}

async fn commanded_target(
    listener: tokio::net::TcpListener,
    initial_upload: &'static [u8],
    banner: &'static [u8],
    mut commands: tokio::sync::mpsc::Receiver<TargetCommand>,
    received: Arc<AtomicUsize>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    bounded(async {
        let (mut socket, peer) = listener.accept().await?;
        let mut initial = vec![0; initial_upload.len()];
        socket.read_exact(&mut initial).await?;
        require(initial == initial_upload, "target initial upload changed")?;
        socket.write_all(banner).await?;
        received.store(initial.len(), Ordering::SeqCst);
        let (mut read, mut write) = socket.split();
        let input = async {
            let mut bytes = initial;
            let mut buffer = [0; 4096];
            loop {
                let count = read.read(&mut buffer).await?;
                if count == 0 {
                    return Ok::<_, io::Error>(bytes);
                }
                bytes.extend_from_slice(&buffer[..count]);
                received.fetch_add(count, Ordering::SeqCst);
            }
        };
        let output = async {
            loop {
                match commands.recv().await {
                    Some(TargetCommand::Send(bytes)) => write.write_all(bytes).await?,
                    Some(TargetCommand::FinishAfter(expected)) => {
                        while received.load(Ordering::SeqCst) < expected {
                            sleep(Duration::from_millis(1)).await;
                        }
                        write.shutdown().await?;
                        return Ok::<_, io::Error>(());
                    }
                    None => return Err(diagnostic("target command owner ended")),
                }
            }
        };
        let (input, output) = tokio::join!(input, output);
        output?;
        let input = input?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "logical application redialed target",
        )?;
        Ok((peer, input))
    })
    .await
}

fn target_command(
    target: &tokio::sync::mpsc::Sender<TargetCommand>,
    command: TargetCommand,
) -> io::Result<()> {
    target.blocking_send(command).map_err(diagnostic)
}

fn vless_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    wire_packet(
        Destination {
            port: target.port(),
            address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        },
        None,
        payload,
    )
}

fn establish_probe(
    pool: &Pool,
    address: SocketAddr,
    session: &str,
    target: SocketAddr,
    upload: &[u8],
    banner: &[u8],
    offer: bool,
) -> io::Result<PoolDownlink> {
    let mut downlink = PoolDownlink::attach_for(pool, session, None, None, offer)?;
    downlink.hello(0)?;
    post_for(pool, address, session, 0, &vless_packet(target, upload))?;
    require(
        downlink.data(0, 2 + banner.len())? == [b"\0\0".as_slice(), banner].concat(),
        "probe establishment bytes changed",
    )?;
    Ok(downlink)
}

fn reject_request(
    pool: &Pool,
    request: &Request<()>,
    expected_status: u16,
    echo: Option<u64>,
) -> io::Result<()> {
    use weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME;
    let response = get(pool, request)?;
    require(
        response.status() == expected_status,
        "wire rejection status changed",
    )?;
    let headers = response.headers();
    require(
        field(headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).is_none(),
        "rejection applied ACK",
    )?;
    require(
        field(headers, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)
            == (expected_status == 409).then_some(b"1".as_slice()),
        "rejection ACK capability evidence changed",
    )?;
    require(
        field(headers, RELIABLE_DOWNLINK_FENCING_HEADER_NAME) == echo.map(|_| b"1".as_slice()),
        "rejection fencing echo changed",
    )?;
    let expected = echo.map(|attempt| attempt.to_string());
    require(
        field(headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)
            == expected.as_deref().map(str::as_bytes),
        "rejection attempt echo changed",
    )?;
    require(
        response.into_body().read(&mut [0; 1])? == 0,
        "rejection body changed",
    )
}

fn malformed_requests()
-> io::Result<Vec<(String, Request<()>, crate::ReliableDownlinkRequestError)>> {
    use crate::ReliableDownlinkRequestError as E;
    use http::HeaderValue;
    use weneed_transport_core::downlink::{
        RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
    };
    let mut requests = Vec::new();
    for value in ["0", "03", "+3", "-3", "x", "", "18446744073709551616"] {
        let mut request = attach_request(Some(8), Some(3), false)?;
        request.headers_mut().insert(
            RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
            HeaderValue::from_str(value).map_err(diagnostic)?,
        );
        requests.push((
            format!("attempt={value:?}"),
            request,
            E::InvalidFencingAttemptValue,
        ));
    }
    for name in [
        RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
        RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    ] {
        let mut request = attach_request(Some(8), Some(3), false)?;
        request
            .headers_mut()
            .append(name, HeaderValue::from_static("1"));
        requests.push((
            format!("duplicate-{name}"),
            request,
            E::InvalidFencingAttemptCombination,
        ));
    }
    for value in [None, Some("2")] {
        let mut request = attach_request(Some(8), Some(3), false)?;
        request
            .headers_mut()
            .remove(RELIABLE_DOWNLINK_FENCING_HEADER_NAME);
        if let Some(value) = value {
            request.headers_mut().insert(
                RELIABLE_DOWNLINK_FENCING_HEADER_NAME,
                HeaderValue::from_static(value),
            );
        }
        requests.push((
            format!("attempt-fencing={value:?}"),
            request,
            E::InvalidFencingAttemptCombination,
        ));
    }
    requests.push((
        "initial-attempt".into(),
        attach_request(None, Some(3), false)?,
        E::FencingAttemptNotResume,
    ));
    requests.push((
        "resume-offer".into(),
        attach_request(Some(8), None, true)?,
        E::FencingOfferOnResume,
    ));
    for marker in [
        RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
    ] {
        let mut request = attach_request(Some(8), Some(3), false)?;
        request
            .headers_mut()
            .insert(marker, HeaderValue::from_static("1"));
        requests.push((
            format!("attempt-control-{marker}"),
            request,
            E::FencingAttemptNotResume,
        ));
    }
    let mut priority = attach_request(Some(8), Some(3), false)?;
    priority.headers_mut().insert(
        RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
        HeaderValue::from_static("0"),
    );
    priority.headers_mut().insert(
        RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
        HeaderValue::from_static("1"),
    );
    priority.headers_mut().insert(
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
        HeaderValue::from_static("1"),
    );
    requests.push((
        "conflicting-controls-before-bad-attempt".into(),
        priority,
        E::ConflictingControls,
    ));
    Ok(requests)
}

fn check_malformed(pool: &Pool) -> io::Result<Vec<String>> {
    let mut observed = Vec::new();
    for (label, request, expected) in malformed_requests()? {
        let typed = crate::classify_reliable_downlink_request(
            request.method(),
            request.headers(),
            true,
            false,
            true,
        );
        require(typed == Err(expected), "typed malformed priority changed")?;
        // Parser failures use h1_empty_response and strip every ACK/fencing
        // capability field. Actor state rejections use the distinct 409 echo.
        eprintln!("H1_ASYNC_FENCING_MALFORMED label={label} expected={typed:?}");
        reject_request(pool, &request, 400, None)
            .map_err(|error| diagnostic(format!("{label}: {error}")))?;
        observed.push(format!("{label}: {typed:?}, HTTP400"));
    }
    Ok(observed)
}

fn replay_attach(
    pool: &Pool,
    ack: Option<u64>,
    attempt: Option<u64>,
    offer: bool,
    cursor: &mut DeliveryCursor,
) -> io::Result<PoolDownlink> {
    let mut next = PoolDownlink::attach(pool, ack, attempt, offer)?;
    next.hello(cursor.delivered.len() as u64)?;
    let replay = next.data(0, cursor.delivered.len())?;
    cursor.observe(0, &replay)?;
    Ok(next)
}

#[derive(Debug)]
struct RecoveryEvidence {
    delivery: DeliveryCursor,
    malformed: Vec<String>,
    pool_owner: usize,
    dropped_tcp_leases: (usize, usize),
    sibling: Vec<u8>,
    uncertain: String,
}

fn recovery_caller(
    pool: &Arc<Pool>,
    address: SocketAddr,
    targets: [SocketAddr; 2],
    commands: &[tokio::sync::mpsc::Sender<TargetCommand>; 2],
    check_boundaries: bool,
) -> io::Result<RecoveryEvidence> {
    let scope = Arc::new(PacketAckScope::new());
    let mut main = PoolDownlink::attach(pool, None, None, false)?;
    main.hello(0)?;
    post_scoped(
        pool,
        address,
        SESSION,
        0,
        &vless_packet(targets[0], UPLOAD),
        Arc::clone(&scope),
    )?;
    require(
        main.data(0, 8)? == b"\0\0abcdef",
        "main establishment bytes changed",
    )?;
    let mut sibling = establish_probe(
        pool, address, SIBLING, targets[1], SIB_UPLOAD, b"SIB0", false,
    )?;
    let mut delivery = DeliveryCursor::default();
    delivery.observe(0, &[b"\0\0".as_slice(), INITIAL].concat())?;
    // A nonzero attempt without a prior offer is rejected before its high ACK.
    reject_request(pool, &attach_request(Some(8), Some(1), false)?, 409, None)?;
    let legacy = replay_attach(pool, Some(0), None, false, &mut delivery)?;
    drop(main);
    let offered = replay_attach(pool, None, None, true, &mut delivery)?;
    drop(legacy);
    let legacy_after_offer = replay_attach(pool, Some(0), None, false, &mut delivery)?;
    drop(offered);
    // Drop the actual product pool's body/socket lease. This is a physical
    // downlink loss; the application and target owners stay alive.
    let before = pool.snapshot().leased_connections();
    drop(legacy_after_offer);
    let after = pool.snapshot().leased_connections();
    require(
        before == after + 1,
        "old physical downlink lease was not retired",
    )?;
    main = replay_attach(pool, Some(0), Some(2), false, &mut delivery)?;
    for attempt in [None, Some(2), Some(1)] {
        reject_request(
            pool,
            &attach_request(Some(8), attempt, false)?,
            409,
            attempt,
        )?;
    }
    let malformed = if check_boundaries {
        check_malformed(pool)?
    } else {
        Vec::new()
    };
    let ambiguity_before = pool.snapshot().committed_ambiguities();
    let (result, outcome) =
        packet_operation(pool, address, SESSION, 1, UP_ONE, Arc::clone(&scope))?;
    require(
        matches!(outcome, Some(PacketHttpAttemptOutcome::Ambiguous(_)))
            && matches!(
                result,
                Err(PacketDriveError::Wait(PacketRetryWaitError::Cancelled))
            )
            && pool.snapshot().committed_ambiguities() == ambiguity_before + 1,
        "lost admitted Packet ACK did not remain an actual ambiguous transaction",
    )?;
    let uncertain = format!("underlying={outcome:?}; retry deliberately cancelled={result:?}");
    post_scoped(pool, address, SESSION, 1, UP_ONE, scope)?;
    target_command(&commands[0], TargetCommand::Send(b"g"))?;
    delivery.observe(8, &main.data(8, 1)?)?;
    let mut next = replay_attach(pool, Some(0), Some(3), false, &mut delivery)?;
    // New target bytes on the replacement prove it has committed before the
    // old body is dropped. No fourth parent connection is required.
    target_command(&commands[0], TargetCommand::Send(b"h"))?;
    delivery.observe(9, &next.data(9, 1)?)?;
    drop(main);
    post(pool, address, 1, UP_ONE)?;
    post(pool, address, 2, UP_TWO)?;
    target_command(
        &commands[0],
        TargetCommand::FinishAfter(UPLOAD.len() + UP_ONE.len() + UP_TWO.len()),
    )?;
    next.finish(10)?;
    post_for(pool, address, SIBLING, 1, SIB_ALIVE)?;
    target_command(&commands[1], TargetCommand::Send(b"SIB1"))?;
    target_command(
        &commands[1],
        TargetCommand::FinishAfter(SIB_UPLOAD.len() + SIB_ALIVE.len()),
    )?;
    let sibling_data = sibling.data(6, 4)?;
    sibling.finish(10)?;
    Ok(RecoveryEvidence {
        delivery,
        malformed,
        pool_owner: Arc::as_ptr(pool) as usize,
        dropped_tcp_leases: (before, after),
        sibling: sibling_data,
        uncertain,
    })
}

async fn identified_application(
    fixture: &Fixture,
    cancellation: CancellationToken,
) -> io::Result<(String, usize, ApplicationResult)> {
    let application = fixture.application().await?;
    let session = application
        .experimental_session_id()
        .ok_or_else(|| diagnostic("missing driver session"))?
        .to_owned();
    let generation = application
        .application_generation_for_test()
        .ok_or_else(|| diagnostic("missing application generation"))?;
    let result = fixture
        .driver
        .handle(Arc::clone(&fixture.service), application, cancellation)
        .await;
    Ok((session, generation, result))
}

async fn lose_admitted_packet(
    gate: &crate::xhttp_h1_test_hooks::PacketHeadGate,
    target_received: &AtomicUsize,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let result = bounded(async {
        let head = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(diagnostic("packet fault cancelled before admission")),
            head = gate.wait_entered() => head,
        };
        require(
            head.status == 200 && head.ack.as_deref() == Some("1"),
            "packet fault did not follow exact admission",
        )?;
        while target_received.load(Ordering::SeqCst) < UPLOAD.len() + UP_ONE.len() {
            sleep(Duration::from_millis(1)).await;
        }
        // Target read, server exact ACK admission, then loss of this actual
        // response before HTTP bytes: the caller must retain uncertainty.
        eprintln!(
            "H1_ASYNC_FENCING_PACKET_LOSS admitted={head:?} target_received={}",
            target_received.load(Ordering::SeqCst)
        );
        gate.disconnect();
        Ok(())
    })
    .await;
    gate.release();
    if result.is_err() {
        cancellation.cancel();
    }
    result
}

async fn recovery_case(round: usize) -> io::Result<()> {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let address = fixture.server.local_address();
    let observer = fixture
        .server
        .install_downlink_head_gate_for_test(SESSION, u64::MAX);
    let packet_gate = fixture.server.install_packet_head_gate_for_test(SESSION, 1);
    let pool = pool(address);
    let main = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sibling = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addresses = [main.local_addr()?, sibling.local_addr()?];
    let (main_tx, main_rx) = tokio::sync::mpsc::channel(4);
    let (sibling_tx, sibling_rx) = tokio::sync::mpsc::channel(4);
    let cancellation = CancellationToken::new();
    let main_received = Arc::new(AtomicUsize::new(0));
    let worker_pool = Arc::clone(&pool);
    let worker_cancel = cancellation.clone();
    let caller = tokio::task::spawn_blocking(move || {
        let result = recovery_caller(
            &worker_pool,
            address,
            addresses,
            &[main_tx, sibling_tx],
            round == 1,
        );
        if result.is_err() {
            worker_cancel.cancel();
        }
        result
    });
    let (caller, main, sibling, first, second, packet_fault) = tokio::join!(
        caller,
        commanded_target(main, UPLOAD, INITIAL, main_rx, Arc::clone(&main_received)),
        commanded_target(
            sibling,
            SIB_UPLOAD,
            b"SIB0",
            sibling_rx,
            Arc::new(AtomicUsize::new(0))
        ),
        identified_application(&fixture, cancellation.clone()),
        identified_application(&fixture, cancellation.clone()),
        lose_admitted_packet(&packet_gate, &main_received, &cancellation),
    );
    packet_gate.release();
    let close_pool = Arc::clone(&pool);
    let pool_cleanup = tokio::task::spawn_blocking(move || close_pool.shutdown()).await;
    let records = observer.records();
    let packets = packet_gate.records();
    eprintln!(
        "H1_ASYNC_FENCING_PACKET_RECORDS round={round} packets={packets:?} fault={packet_fault:?}"
    );
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    eprintln!(
        "H1_ASYNC_FENCING_RECOVERY round={round} feature=experimental-h1-async driver=H1AsyncApplicationDriver::handle targets={addresses:?} caller={caller:?} main={main:?} sibling={sibling:?} applications={first:?}/{second:?} heads={records:?} metrics={metrics:?} pool={pool_cleanup:?} cleanup={cleanup:?}"
    );
    let (snapshot, _) = cleanup?;
    let final_pool = pool_cleanup.map_err(diagnostic)?.snapshot();
    require(
        final_pool.live_connections() == 0
            && final_pool.live_requests() == 0
            && final_pool.live_workers() == 0,
        "recovery pool owners remain",
    )?;
    let caller = caller.map_err(diagnostic)??;
    packet_fault?;
    require(
        caller.pool_owner == Arc::as_ptr(&pool) as usize
            && caller.dropped_tcp_leases.0 == caller.dropped_tcp_leases.1 + 1,
        "recovery pool identity/loss missing",
    )?;
    validate_recovery_result(
        round,
        &caller,
        &records,
        &packets,
        &[main?, sibling?],
        &[first?, second?],
        snapshot,
    )
}

type IdentifiedApplication = (String, usize, ApplicationResult);

fn validate_recovery_result(
    round: usize,
    caller: &RecoveryEvidence,
    records: &[DownlinkHeadObservation],
    packets: &[crate::xhttp_h1_test_hooks::PacketHeadObservation],
    targets: &[(SocketAddr, Vec<u8>); 2],
    applications: &[IdentifiedApplication; 2],
    snapshot: H1AsyncApplicationSnapshot,
) -> io::Result<()> {
    require(
        !caller.uncertain.is_empty()
            && packets.len() == 3
            && packets.iter().all(|packet| {
                packet.session_id == SESSION
                    && packet.sequence == 1
                    && packet.status == 200
                    && packet.ack.as_deref() == Some("1")
                    && packet.payload_len == UP_ONE.len()
            }),
        "Packet ACK loss/retry observations missing",
    )?;
    require(
        caller.delivery.delivered == b"\0\0abcdefgh"
            && caller.delivery.duplicate_bytes == 41
            && caller.sibling == b"SIB1",
        "application delivery duplicated or lost bytes",
    )?;
    require(
        (round != 1 || caller.malformed.len() == 16) && (round == 1 || caller.malformed.is_empty()),
        "malformed boundary coverage changed",
    )?;
    require(
        targets[0].1 == [UPLOAD, UP_ONE, UP_TWO].concat()
            && targets[1].1 == [SIB_UPLOAD, SIB_ALIVE].concat(),
        "target upload duplicated or changed",
    )?;
    for (_, _, result) in applications {
        require(
            matches!(result, Ok(XhttpVlessApplicationTermination::EndOfStream)),
            "driver terminal changed",
        )?;
    }
    let generation = applications
        .iter()
        .find(|(session, _, _)| session == SESSION)
        .ok_or_else(|| diagnostic("main driver absent"))?
        .1;
    require(
        applications
            .iter()
            .any(|(session, other, _)| session == SIBLING && *other != generation),
        "sibling application identity absent",
    )?;
    require(
        records.len() == 6
            && records.iter().all(|record| {
                record.identity.application_generation == generation && record.status == 200
            })
            && records
                .windows(2)
                .all(|pair| pair[0].identity.sink_generation < pair[1].identity.sink_generation),
        "recovery changed application generation",
    )?;
    require(
        snapshot.target_connect_attempts == 2
            && snapshot.target_connect_completed == 2
            && snapshot.completed == 2
            && snapshot.failed == 0,
        "recovery redialed a target",
    )
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_fenced_recovery_and_rejections_preserve_business_and_same_pool_sibling() {
    let mut results = Vec::new();
    for round in 1..=3 {
        results.push(Box::pin(recovery_case(round)).await);
    }
    eprintln!("H1_ASYNC_FENCING_RECOVERY_REPEATS {results:?}");
    assert!(
        results.iter().all(Result::is_ok),
        "fenced recovery/rejection contract failed: {results:?}"
    );
}

struct GenerationCallerGates {
    pause_old: oneshot::Sender<()>,
    paused: sync_mpsc::Receiver<()>,
    drop_old: oneshot::Sender<()>,
    dropped: sync_mpsc::Receiver<()>,
}

struct GenerationDriverGates {
    pause_old: oneshot::Receiver<()>,
    paused: sync_mpsc::Sender<()>,
    drop_old: oneshot::Receiver<()>,
    dropped: sync_mpsc::Sender<()>,
}

fn generation_gates() -> (GenerationCallerGates, GenerationDriverGates) {
    let (pause_tx, pause_rx) = oneshot::channel();
    let (paused_tx, paused_rx) = sync_mpsc::channel();
    let (drop_tx, drop_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = sync_mpsc::channel();
    (
        GenerationCallerGates {
            pause_old: pause_tx,
            paused: paused_rx,
            drop_old: drop_tx,
            dropped: dropped_rx,
        },
        GenerationDriverGates {
            pause_old: pause_rx,
            paused: paused_tx,
            drop_old: drop_rx,
            dropped: dropped_tx,
        },
    )
}

#[derive(Debug)]
struct GenerationCallerEvidence {
    pool_owner: usize,
    new_delivery: DeliveryCursor,
    sibling_delivery: Vec<u8>,
}

fn generation_caller(
    pool: &Arc<Pool>,
    address: SocketAddr,
    targets: [SocketAddr; 3],
    commands: &[tokio::sync::mpsc::Sender<TargetCommand>; 2],
    gates: GenerationCallerGates,
) -> io::Result<GenerationCallerEvidence> {
    use weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME;
    let old = establish_probe(pool, address, SESSION, targets[0], UPLOAD, INITIAL, true)?;
    let mut old_fenced = PoolDownlink::attach(pool, Some(0), Some(1), false)?;
    old_fenced.hello(8)?;
    require(
        old_fenced.data(0, 8)? == b"\0\0abcdef",
        "old generation fenced replay changed",
    )?;
    drop(old);
    let mut sibling = establish_probe(
        pool, address, SIBLING, targets[2], SIB_UPLOAD, b"SIB0", false,
    )?;
    gates
        .pause_old
        .send(())
        .map_err(|()| diagnostic("old driver pause owner ended"))?;
    gates.paused.recv_timeout(IO_BUDGET).map_err(diagnostic)?;
    // The registry transition is caused only by this real protocol Close.
    // The old handle remains owned and is not polled again before its Drop.
    let mut close = attach_request(None, None, false)?;
    close.headers_mut().insert(
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
        http::HeaderValue::from_static("1"),
    );
    let response = get(pool, &close)?;
    require(response.status() == 200, "wire Close was rejected")?;
    require(
        response.into_body().read(&mut [0; 1])? == 0,
        "wire Close carried data",
    )?;
    old_fenced.finish(8)?;
    let new = establish_probe(
        pool, address, SESSION, targets[1], NEW_UPLOAD, b"NEW0", true,
    )?;
    let mut new_fenced = PoolDownlink::attach(pool, Some(0), Some(1), false)?;
    new_fenced.hello(6)?;
    let mut new_delivery = DeliveryCursor::default();
    new_delivery.observe(0, b"\0\0NEW0")?;
    new_delivery.observe(0, &new_fenced.data(0, 6)?)?;
    drop(new);
    // New generation authentication, target connect and real fenced replay
    // have happened before the exact old future is finally dropped.
    gates
        .drop_old
        .send(())
        .map_err(|()| diagnostic("old driver Drop owner ended"))?;
    gates.dropped.recv_timeout(IO_BUDGET).map_err(diagnostic)?;
    post(pool, address, 1, NEW_ALIVE)?;
    target_command(&commands[0], TargetCommand::Send(b"NEW1"))?;
    target_command(
        &commands[0],
        TargetCommand::FinishAfter(NEW_UPLOAD.len() + NEW_ALIVE.len()),
    )?;
    new_delivery.observe(6, &new_fenced.data(6, 4)?)?;
    new_fenced.finish(10)?;
    post_for(pool, address, SIBLING, 1, SIB_ALIVE)?;
    target_command(&commands[1], TargetCommand::Send(b"SIB1"))?;
    target_command(
        &commands[1],
        TargetCommand::FinishAfter(SIB_UPLOAD.len() + SIB_ALIVE.len()),
    )?;
    let sibling_delivery = sibling.data(6, 4)?;
    sibling.finish(10)?;
    Ok(GenerationCallerEvidence {
        pool_owner: Arc::as_ptr(pool) as usize,
        new_delivery,
        sibling_delivery,
    })
}

#[derive(Debug)]
struct GenerationDriverEvidence {
    old: usize,
    new: usize,
    sibling: usize,
    new_result: ApplicationResult,
    sibling_result: ApplicationResult,
}

async fn hold_old_driver_until_replacement(
    fixture: &Fixture,
    old: XhttpH1VlessApplication,
    cancellation: CancellationToken,
    gates: GenerationDriverGates,
    dropping_old: &AtomicBool,
) -> io::Result<(usize, usize, ApplicationResult)> {
    require(
        old.experimental_session_id() == Some(SESSION),
        "old application identity changed",
    )?;
    let old_generation = old
        .application_generation_for_test()
        .ok_or_else(|| diagnostic("old generation absent"))?;
    let mut old_run = Box::pin(fixture.driver.handle(
        Arc::clone(&fixture.service),
        old,
        cancellation.clone(),
    ));
    tokio::select! {
        result = &mut old_run => return Err(diagnostic(format!("old application ended before pause: {result:?}"))),
        pause = gates.pause_old => { pause.map_err(diagnostic)?; }
    }
    gates.paused.send(()).map_err(diagnostic)?;
    // Pausing polling retains the real handle and target socket. It does not
    // mutate a registry entry or manufacture a replacement generation.
    let new = fixture.application().await?;
    require(
        new.experimental_session_id() == Some(SESSION),
        "replacement used another session",
    )?;
    let new_generation = new
        .application_generation_for_test()
        .ok_or_else(|| diagnostic("new generation absent"))?;
    require(
        new_generation != old_generation,
        "wire Close did not replace the application generation",
    )?;
    let mut new_run = Box::pin(fixture.driver.handle(
        Arc::clone(&fixture.service),
        new,
        cancellation,
    ));
    tokio::select! {
        result = &mut new_run => return Err(diagnostic(format!("new application ended before old Drop: {result:?}"))),
        release = gates.drop_old => { release.map_err(diagnostic)?; }
    }
    dropping_old.store(true, Ordering::SeqCst);
    drop(old_run);
    gates.dropped.send(()).map_err(diagnostic)?;
    Ok((old_generation, new_generation, new_run.await))
}

async fn generation_drivers(
    fixture: &Fixture,
    cancellation: CancellationToken,
    gates: GenerationDriverGates,
    dropping_old: &AtomicBool,
) -> io::Result<GenerationDriverEvidence> {
    // Claim the first application before starting the sibling claimer, so a
    // scheduling race cannot assign the old-generation pause to the sibling.
    let old = fixture.application().await?;
    let (replacement, sibling) = tokio::join!(
        hold_old_driver_until_replacement(fixture, old, cancellation.clone(), gates, dropping_old),
        identified_application(fixture, cancellation),
    );
    let (old, new, new_result) = replacement?;
    let (session, sibling, sibling_result) = sibling?;
    require(
        session == SIBLING,
        "generation sibling claimer changed session",
    )?;
    Ok(GenerationDriverEvidence {
        old,
        new,
        sibling,
        new_result,
        sibling_result,
    })
}

async fn retained_old_target(
    listener: tokio::net::TcpListener,
    dropping_old: &AtomicBool,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    bounded(async {
        let (mut socket, peer) = listener.accept().await?;
        let mut initial = vec![0; UPLOAD.len()];
        socket.read_exact(&mut initial).await?;
        require(initial == UPLOAD, "old target initial data changed")?;
        socket.write_all(INITIAL).await?;
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).await?;
        require(
            dropping_old.load(Ordering::SeqCst),
            "old target owner ended before the delayed future Drop",
        )?;
        require(
            trailing.is_empty(),
            "new-generation bytes reached the old target",
        )?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "old generation target redialed",
        )?;
        Ok((peer, initial))
    })
    .await
}

async fn generation_case() -> io::Result<()> {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let address = fixture.server.local_address();
    let observer = fixture
        .server
        .install_downlink_head_gate_for_test(SESSION, u64::MAX);
    let pool = pool(address);
    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let new = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sibling = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addresses = [old.local_addr()?, new.local_addr()?, sibling.local_addr()?];
    let (new_tx, new_rx) = tokio::sync::mpsc::channel(4);
    let (sibling_tx, sibling_rx) = tokio::sync::mpsc::channel(4);
    let (caller_gates, driver_gates) = generation_gates();
    let cancellation = CancellationToken::new();
    let dropping_old = AtomicBool::new(false);
    let caller_cancel = cancellation.clone();
    let caller_pool = Arc::clone(&pool);
    let caller = tokio::task::spawn_blocking(move || {
        let result = generation_caller(
            &caller_pool,
            address,
            addresses,
            &[new_tx, sibling_tx],
            caller_gates,
        );
        if result.is_err() {
            caller_cancel.cancel();
        }
        result
    });
    let (caller, old, new, sibling, applications) = tokio::join!(
        caller,
        retained_old_target(old, &dropping_old),
        commanded_target(
            new,
            NEW_UPLOAD,
            b"NEW0",
            new_rx,
            Arc::new(AtomicUsize::new(0))
        ),
        commanded_target(
            sibling,
            SIB_UPLOAD,
            b"SIB0",
            sibling_rx,
            Arc::new(AtomicUsize::new(0))
        ),
        generation_drivers(&fixture, cancellation, driver_gates, &dropping_old),
    );
    let close_pool = Arc::clone(&pool);
    let pool_cleanup = tokio::task::spawn_blocking(move || close_pool.shutdown()).await;
    let records = observer.records();
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    eprintln!(
        "H1_ASYNC_FENCING_GENERATIONS feature=experimental-h1-async driver=H1AsyncApplicationDriver::handle session={SESSION} targets={addresses:?} caller={caller:?} old={old:?} new={new:?} sibling={sibling:?} applications={applications:?} heads={records:?} metrics={metrics:?} pool={pool_cleanup:?} cleanup={cleanup:?}"
    );
    let (snapshot, _) = cleanup?;
    let final_pool = pool_cleanup.map_err(diagnostic)?.snapshot();
    require(
        final_pool.live_connections() == 0
            && final_pool.live_requests() == 0
            && final_pool.live_workers() == 0,
        "generation pool owners remain",
    )?;
    let caller = caller.map_err(diagnostic)??;
    let applications = applications?;
    require(
        caller.pool_owner == Arc::as_ptr(&pool) as usize,
        "generation pool identity changed",
    )?;
    validate_generation_result(
        &caller,
        &applications,
        &[old?.1, new?.1, sibling?.1],
        &records,
        snapshot,
        dropping_old.load(Ordering::SeqCst),
    )
}

fn validate_generation_result(
    caller: &GenerationCallerEvidence,
    applications: &GenerationDriverEvidence,
    targets: &[Vec<u8>; 3],
    records: &[DownlinkHeadObservation],
    snapshot: H1AsyncApplicationSnapshot,
    dropped_old: bool,
) -> io::Result<()> {
    require(
        applications.old != applications.new
            && applications.old != applications.sibling
            && applications.new != applications.sibling,
        "application generations were not distinct",
    )?;
    require(
        matches!(
            applications.new_result,
            Ok(XhttpVlessApplicationTermination::EndOfStream)
        ) && matches!(
            applications.sibling_result,
            Ok(XhttpVlessApplicationTermination::EndOfStream)
        ),
        "late old Drop terminated a live application",
    )?;
    require(
        caller.new_delivery.delivered == b"\0\0NEW0NEW1"
            && caller.new_delivery.duplicate_bytes == 6
            && caller.sibling_delivery == b"SIB1",
        "generation business delivery changed",
    )?;
    require(
        targets[0] == UPLOAD
            && targets[1] == [NEW_UPLOAD, NEW_ALIVE].concat()
            && targets[2] == [SIB_UPLOAD, SIB_ALIVE].concat(),
        "generation target ownership/data changed",
    )?;
    require(
        records.len() == 4
            && records[..2]
                .iter()
                .all(|record| record.identity.application_generation == applications.old)
            && records[2..]
                .iter()
                .all(|record| record.identity.application_generation == applications.new),
        "wire/application generation binding changed",
    )?;
    require(
        records
            .iter()
            .all(|record| record.status == 200 && record.fencing.as_deref() == Some("1"))
            && records[1].attempt.as_deref() == Some("1")
            && records[3].attempt.as_deref() == Some("1"),
        "generation fenced wire evidence missing",
    )?;
    require(
        snapshot.target_connect_attempts == 3
            && snapshot.target_connect_completed == 3
            && snapshot.completed == 2
            && snapshot.failed == 0
            && dropped_old,
        "generation handle ownership mismatch",
    )
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_fenced_old_application_drop_preserves_reused_session_and_pool_sibling() {
    let result = Box::pin(generation_case()).await;
    eprintln!("H1_ASYNC_FENCING_GENERATION_RESULT {result:?}");
    result.unwrap();
}
